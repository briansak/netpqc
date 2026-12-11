"""Live scan progress as Server-Sent Events.

The runner commits after every host, so progress is read by polling the
database; no in-process queue is needed and the stream survives any number of
viewers. Events (``data`` is one line of JSON):

* ``progress``: scan status, host counters, current crawl wave, phase, the hosts
  and discovery methods in flight, and the steps being worked on right now (host,
  service, port, start time) plus the last few finished; sent when any of them
  changes.
* ``host``: one newly evaluated host (address, hostname, overall CNSA tier).
* ``done``: the scan finished (``completed`` or ``failed``); the stream ends.
* ``timeout``: the stream reached its maximum duration; clients may reconnect.
* ``error``: the scan disappeared.

A ``: keep-alive`` comment is sent when nothing else was sent for a while, so
proxies do not close an idle stream.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Callable
from datetime import datetime
from typing import Any

from pydantic import BaseModel
from sqlalchemy.orm import Session, selectinload
from starlette.concurrency import run_in_threadpool

from netpqc.api.report import vector_tiers
from netpqc.core.activity import board_for
from netpqc.db.models import CnsaTier, Scan, ScanHost, ScanStatus, ThreatVector
from netpqc.discovery.methods import normalize_methods
from netpqc.evaluators.cnsa2 import EXPOSURE_LABELS
from netpqc.reports.html import tier_presentation

RETRY_MS = 3000
POLL_SECONDS = 1.0
MAX_STREAM_SECONDS = 3600.0
HEARTBEAT_SECONDS = 15.0
MAX_IN_FLIGHT = 16
_FINAL = {ScanStatus.COMPLETED, ScanStatus.FAILED}


class HostProgress(BaseModel):
    address: str
    hostname: str | None
    cnsa_status: str | None
    tier_label: str
    tier_class: str
    hndl_exposure: str | None = None
    tnfl_exposure: str | None = None
    requires_isolation: bool = False
    error: str | None = None


class ActivityItem(BaseModel):
    """A step against one host: a discovery method, or evaluating its findings."""

    address: str
    service: str
    detail: str = ""
    started: float  # epoch seconds, for a live elapsed time in the browser


class RecentItem(ActivityItem):
    seconds: float
    outcome: str  # "done" or "failed"


class ScanProgress(BaseModel):
    scan_id: int
    status: ScanStatus
    host_count: int
    hosts_evaluated: int
    hosts_failed: int
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None = None
    hosts_reached: int = 0  # evaluated or failed
    # Seeds are wave 0; each LLDP crawl hop is the next wave.
    wave: int = 0
    # queued, collecting (the wave's hosts are probed concurrently), evaluating, or final.
    phase: str = "queued"
    in_flight: list[str] = []  # unfinished hosts of the current wave (first MAX_IN_FLIGHT)
    in_flight_count: int = 0
    methods_in_flight: list[str] = []
    activity: list[ActivityItem] = []  # steps in progress, oldest first
    activity_count: int = 0  # may exceed len(activity)
    recent: list[RecentItem] = []  # finished steps, newest first
    server_time: float = 0.0  # epoch seconds when read; lets the browser correct clock skew
    hosts: list[HostProgress] = []

    def counters(self) -> dict[str, Any]:
        # server_time changes on every read; it must not make every poll a new event.
        return self.model_dump(mode="json", exclude={"hosts", "server_time"})


def _exposure(tiers: dict[ThreatVector, CnsaTier], vector: ThreatVector) -> str | None:
    tier = tiers.get(vector)
    return EXPOSURE_LABELS[tier] if tier else None


def progress_from_scan(scan: Scan) -> ScanProgress:
    hosts = []
    for scan_host in scan.scan_hosts:
        if scan_host.evaluated_at is None and scan_host.error is None:
            continue
        status = scan_host.cnsa_status.value if scan_host.cnsa_status else None
        label, css = tier_presentation(status)
        vectors = vector_tiers(scan_host)
        hosts.append(
            HostProgress(
                address=scan_host.host.address,
                hostname=scan_host.host.hostname,
                cnsa_status=status,
                tier_label=label,
                tier_class=css,
                hndl_exposure=_exposure(vectors, ThreatVector.HNDL),
                tnfl_exposure=_exposure(vectors, ThreatVector.TNFL),
                requires_isolation=bool(scan_host.requires_isolation),
                error=scan_host.error,
            )
        )
    # The runner collects a whole wave concurrently, then stores its hosts one by
    # one: the lowest-depth unfinished hosts are the ones being worked on.
    pending = [sh for sh in scan.scan_hosts if sh.evaluated_at is None and sh.error is None]
    depths = [sh.depth or 0 for sh in scan.scan_hosts]
    wave = min((sh.depth or 0 for sh in pending), default=max(depths, default=0))
    current = [sh for sh in pending if (sh.depth or 0) == wave]
    methods: set[str] = set()
    for scan_host in current:
        try:
            methods |= normalize_methods(scan_host.discovery_methods or scan.discovery_methods)
        except ValueError:
            continue  # stored by a version with other method names
    if scan.status in _FINAL:
        phase = scan.status.value
    elif scan.status is ScanStatus.PENDING:
        phase = "queued"
    elif len(current) < sum(1 for d in depths if d == wave):
        phase = "evaluating"
    else:
        phase = "collecting"
    running = scan.status is ScanStatus.RUNNING
    return ScanProgress(
        scan_id=scan.id,
        status=scan.status,
        host_count=len(scan.scan_hosts),
        hosts_evaluated=sum(1 for sh in scan.scan_hosts if sh.evaluated_at is not None),
        hosts_failed=sum(1 for sh in scan.scan_hosts if sh.error),
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        error=scan.error,
        hosts_reached=len(scan.scan_hosts) - len(pending),
        wave=wave,
        phase=phase,
        in_flight=[sh.host.address for sh in current[:MAX_IN_FLIGHT]] if running else [],
        in_flight_count=len(current) if running else 0,
        methods_in_flight=sorted(methods) if running else [],
        hosts=hosts,
    )


def load_progress(session_factory: Callable[[], Session], scan_id: int) -> ScanProgress | None:
    """Read the scan in a short-lived session (blocking; run it in a thread)."""
    with session_factory() as session:
        scan = session.get(
            Scan,
            scan_id,
            options=[selectinload(Scan.scan_hosts).selectinload(ScanHost.host)],
        )
        if scan is None:
            return None
        progress = progress_from_scan(scan)
        board = board_for(scan_id) if scan.status is ScanStatus.RUNNING else None
        if board is not None:
            snapshot = board.snapshot()
            progress.activity = [
                ActivityItem(
                    address=s.address, service=s.service, detail=s.detail, started=s.started
                )
                for s in snapshot.active
            ]
            progress.activity_count = snapshot.active_count
            progress.recent = [
                RecentItem(
                    address=s.address,
                    service=s.service,
                    detail=s.detail,
                    started=s.started,
                    seconds=round(s.seconds, 1),
                    outcome=s.outcome,
                )
                for s in snapshot.recent
            ]
        progress.server_time = time.time()
        return progress


def format_event(event: str, data: dict[str, Any], event_id: str | None = None) -> str:
    lines = [f"event: {event}"]
    if event_id is not None:
        lines.append(f"id: {event_id}")
    # json.dumps escapes newlines, so data is always a single line.
    lines.append("data: " + json.dumps(data, separators=(",", ":"), default=str))
    return "\n".join(lines) + "\n\n"


async def scan_events(
    load: Callable[[], ScanProgress | None],
    *,
    poll_seconds: float = POLL_SECONDS,
    max_seconds: float = MAX_STREAM_SECONDS,
    heartbeat_seconds: float = HEARTBEAT_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> AsyncIterator[str]:
    """Poll ``load`` (in a worker thread) and yield SSE frames until the scan ends."""
    yield f"retry: {RETRY_MS}\n\n"
    started = last_sent = clock()
    sent_hosts: set[str] = set()
    last_counters: dict[str, Any] | None = None
    while True:
        progress = await run_in_threadpool(load)
        if progress is None:
            yield format_event("error", {"detail": "Scan not found"})
            return
        frames: list[str] = []
        counters = progress.counters()
        if counters != last_counters:
            payload = {**counters, "server_time": progress.server_time}
            frames.append(format_event("progress", payload, str(progress.hosts_evaluated)))
            last_counters = counters
        for host in progress.hosts:
            if host.address not in sent_hosts:
                sent_hosts.add(host.address)
                frames.append(format_event("host", host.model_dump(mode="json")))
        if progress.status in _FINAL:
            frames.append(
                format_event("done", {"status": progress.status.value, "error": progress.error})
            )
        now = clock()
        if frames:
            last_sent = now
            for frame in frames:
                yield frame
        if progress.status in _FINAL:
            return
        if now - started >= max_seconds:
            yield format_event("timeout", {"after_seconds": max_seconds})
            return
        if now - last_sent >= heartbeat_seconds:
            last_sent = now
            yield ": keep-alive\n\n"
        await asyncio.sleep(poll_seconds)
