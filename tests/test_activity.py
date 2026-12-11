"""Live activity board: which host and service each running scan is working on."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Sequence

import pytest

from netpqc.core.activity import MAX_RECENT, activity, board_for, scan_activity
from netpqc.core.observations import TlsProbeResult
from netpqc.db.models import ScanStatus
from netpqc.discovery import DiscoveryOrchestrator
from netpqc.discovery.methods import HostTarget, normalize_methods
from netpqc.ui.events import ActivityItem, ScanProgress, scan_events
from test_discovery_methods import NO_CREDS, FakeSshProbe, mock_factory


def test_no_board_is_a_noop() -> None:
    with activity("10.0.0.1", "TLS probe", "tcp/443") as step:
        step.fail()  # harmless


def test_steps_are_listed_then_finished() -> None:
    with scan_activity(7) as board:
        assert board_for(7) is board
        with activity("10.0.0.1", "TLS probe", "tcp/443"):
            now = board.snapshot()
            assert [(s.address, s.service, s.detail) for s in now.active] == [
                ("10.0.0.1", "TLS probe", "tcp/443")
            ]
            assert now.active_count == 1 and now.recent == []
        done = board.snapshot()
        assert done.active == [] and done.recent[0].outcome == "done"
    assert board_for(7) is None


def test_an_exception_marks_the_step_failed_and_propagates() -> None:
    with scan_activity(8) as board:
        with pytest.raises(RuntimeError), activity("10.0.0.1", "NETCONF"):
            raise RuntimeError("boom")
        with activity("10.0.0.2", "SNMP") as step:
            step.fail()
        outcomes = {s.address: s.outcome for s in board.snapshot().recent}
    assert outcomes == {"10.0.0.1": "failed", "10.0.0.2": "failed"}


def test_recent_is_bounded_and_newest_first() -> None:
    with scan_activity(9) as board:
        for n in range(MAX_RECENT + 5):
            with activity(f"10.0.0.{n}", "x"):
                pass
        recent = board.snapshot().recent
    assert len(recent) == MAX_RECENT and recent[0].address == f"10.0.0.{MAX_RECENT + 4}"


def test_scans_do_not_see_each_others_steps() -> None:
    boards: dict[int, object] = {}
    ready, release = threading.Barrier(3), threading.Event()

    def run(scan_id: int) -> None:
        with scan_activity(scan_id) as board:
            with activity(f"10.0.0.{scan_id}", "TLS probe"):
                boards[scan_id] = board
                ready.wait(timeout=5)
                release.wait(timeout=5)

    threads = [threading.Thread(target=run, args=(n,)) for n in (1, 2)]
    for thread in threads:
        thread.start()
    ready.wait(timeout=5)
    for scan_id in (1, 2):
        board = board_for(scan_id)
        assert board is not None
        assert [s.address for s in board.snapshot().active] == [f"10.0.0.{scan_id}"]
    release.set()
    for thread in threads:
        thread.join()


class _Tls:
    """A probe that records what the board shows while it is running."""

    def __init__(self, scan_id: int, seen: list[list[tuple[str, str, str]]]) -> None:
        self.scan_id, self.seen = scan_id, seen

    def probe_ports(
        self, address: str, ports: Sequence[int], server_name: str | None = None
    ) -> list[TlsProbeResult]:
        board = board_for(self.scan_id)
        assert board is not None
        self.seen.append([(s.address, s.service, s.detail) for s in board.snapshot().active])
        return [TlsProbeResult(port=443, versions=["TLSv1.3"], groups=["secp384r1"])]


def test_orchestrator_reports_each_method_from_worker_threads() -> None:
    seen: list[list[tuple[str, str, str]]] = []
    orchestrator = DiscoveryOrchestrator(
        NO_CREDS,
        collector_factory=mock_factory,
        ssh_prober=FakeSshProbe(),
        tls_prober=_Tls(5, seen),  # type: ignore[arg-type]
    )
    target = HostTarget("192.0.2.1", None, normalize_methods(["ssh_probe", "tls_probe"]))
    with scan_activity(5) as board:
        results = orchestrator.collect_targets([target])  # asyncio.run + to_thread
        recent = board.snapshot().recent
    assert not isinstance(results["192.0.2.1"], Exception)
    assert seen == [[("192.0.2.1", "TLS probe", "tcp/443, tcp/8443, tcp/6443, tcp/9443")]]
    assert [(s.service, s.outcome) for s in reversed(recent)] == [
        ("SSH banner probe", "done"),
        ("TLS probe", "done"),
    ]


def test_a_recorded_method_failure_marks_the_step_failed() -> None:
    orchestrator = DiscoveryOrchestrator(
        NO_CREDS, collector_factory=mock_factory, ssh_prober=FakeSshProbe()
    )
    target = HostTarget("192.0.2.1", None, normalize_methods(["ssh_probe", "netconf"]))
    with scan_activity(6) as board:
        orchestrator.collect_target(target)
        outcomes = {s.service: s.outcome for s in board.snapshot().recent}
    assert outcomes == {"SSH banner probe": "done", "NETCONF": "failed"}  # no credentials


def test_activity_changes_are_streamed_but_the_clock_is_not() -> None:
    base = ScanProgress.model_validate(
        {
            "scan_id": 1, "status": "running", "host_count": 1, "hosts_evaluated": 0,
            "hosts_failed": 0, "started_at": None, "finished_at": None,
        }
    )  # fmt: skip
    step = ActivityItem(address="10.0.0.1", service="TLS probe", detail="tcp/443", started=1.0)
    first = base.model_copy(update={"activity": [step], "activity_count": 1, "server_time": 10.0})
    tick = first.model_copy(update={"server_time": 11.0})  # same step, later clock
    nxt = first.model_copy(update={"activity": [], "activity_count": 0, "server_time": 12.0})
    states = iter([first, tick, nxt, nxt.model_copy(update={"status": ScanStatus.COMPLETED})])

    async def run() -> list[str]:
        return [f async for f in scan_events(lambda: next(states), poll_seconds=0)]

    frames = asyncio.run(run())
    progress = [f for f in frames if f.startswith("event: progress")]
    assert len(progress) == 3  # first, step finished, completed — not the clock tick
    assert '"activity":[{"address":"10.0.0.1"' in progress[0]
    assert '"server_time":10.0' in progress[0]
