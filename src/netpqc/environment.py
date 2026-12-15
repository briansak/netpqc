"""Environments: one picture of a network from many scans.

A scan records what it saw of each host. An environment is a group of scans, and its
report joins them. For each host, every part of the snapshot (the platform, the SSH and
TLS probes, IKE, certificates, configuration, ...) comes from the newest scan that observed
that part, and the host is rated again with the current rules. Nothing expires: each part
keeps the time it was observed and the scan it came from, so older data shows its age.

Nothing here is stored. The environment report is computed from the member scans each time,
and the ``Scan`` built for it is transient: it is never added to a session.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Callable, Hashable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, TypeVar

from pydantic import ValidationError

from netpqc.collectors.base import PlatformInfo
from netpqc.db.models import EvalStandard, FindingCategory, Host, Scan, ScanHost, ScanStatus
from netpqc.evaluators import HostSnapshot, pillar_statuses
from netpqc.rules import RulesRegistry
from netpqc.runner import HostEvaluation, build_finding, evaluate_result, failure_findings

T = TypeVar("T")

# Vendors the discovery code uses when it could not tell what a device is.
UNKNOWN_VENDORS = frozenset({"", "unknown"})
NO_DATA_MESSAGE = "No scan collected data from this host"


@dataclass(frozen=True)
class Observation:
    """One scan's snapshot of a host, and when it was rated."""

    snapshot: HostSnapshot
    scan_id: int
    observed_at: datetime


@dataclass(frozen=True)
class PartSource:
    """Where one part of a merged host came from."""

    component: str
    scan_id: int
    observed_at: datetime


@dataclass(frozen=True)
class MergedHost:
    snapshot: HostSnapshot
    parts: list[PartSource]


def _present(value: object) -> bool:
    return value is not None


def _informative(platform: PlatformInfo) -> bool:
    return platform.vendor.lower() not in UNKNOWN_VENDORS


def merge_snapshots(observations: Sequence[Observation]) -> MergedHost:
    """Join the observations of one host into one snapshot.

    ``observations`` are newest first. A single-valued part (the platform, the crypto
    configuration, the boot state, one probe result) is taken whole from the newest
    observation that has it, so its fields stay consistent with each other. A list part
    (TLS endpoints, certificates, protocol configuration, neighbors) is the union of the
    observations, where the newest entry for the same key wins. The platform prefers a
    scan that identified the vendor. Notes are kept from every scan, and each source is
    the newest one that reported it.
    """
    if not observations:
        raise ValueError("merge_snapshots needs at least one observation")
    parts: list[PartSource] = []
    seen_parts: set[tuple[str, int]] = set()

    def credit(component: str, obs: Observation) -> None:
        if (component, obs.scan_id) not in seen_parts:
            seen_parts.add((component, obs.scan_id))
            parts.append(PartSource(component, obs.scan_id, obs.observed_at))

    def single(component: str, getter: Callable[[HostSnapshot], T | None]) -> T | None:
        for obs in observations:
            value = getter(obs.snapshot)
            if value is not None:
                credit(component, obs)
                return value
        return None

    def union(
        component: str,
        getter: Callable[[HostSnapshot], Iterable[T]],
        key: Callable[[T], Hashable],
    ) -> list[T]:
        items: dict[Hashable, T] = {}
        for obs in observations:
            for item in getter(obs.snapshot):
                if key(item) not in items:
                    items[key(item)] = item
                    credit(component, obs)
        return list(items.values())

    platform = single("platform", lambda s: s.platform if _informative(s.platform) else None)
    if platform is None:  # no scan named the vendor: keep the newest identity
        platform = observations[0].snapshot.platform
        credit("platform", observations[0])

    crypto_obs = next((o for o in observations if o.snapshot.crypto is not None), None)
    crypto = None
    tls_collected = any(o.snapshot.tls_collected for o in observations)
    ipsec_collected = any(o.snapshot.ipsec_collected for o in observations)
    if crypto_obs is not None:
        crypto = crypto_obs.snapshot.crypto
        credit("crypto", crypto_obs)
        # The "collected" flags say whether an empty list means "none"; they travel with the
        # crypto configuration they describe.
        tls_collected = crypto_obs.snapshot.tls_collected
        ipsec_collected = crypto_obs.snapshot.ipsec_collected

    notes: list[str] = []
    sources: dict[str, str] = {}
    for obs in observations:
        notes.extend(note for note in obs.snapshot.notes if note not in notes)
        for name, value in obs.snapshot.sources.items():
            sources.setdefault(name, value)

    snapshot = HostSnapshot(
        platform=platform,
        crypto=crypto,
        boot=single("boot", lambda s: s.boot),
        tls_collected=tls_collected,
        ipsec_collected=ipsec_collected,
        neighbors=union(
            "neighbors",
            lambda s: s.neighbors,
            lambda n: (n.protocol, n.device_id, n.local_interface),
        ),
        ssh_probe=single("ssh_probe", lambda s: s.ssh_probe),
        tls_probes=union("tls_probes", lambda s: s.tls_probes, lambda p: p.port),
        ct=single("ct", lambda s: s.ct),
        ike_probe=single("ike_probe", lambda s: s.ike_probe),
        redfish=single("redfish", lambda s: s.redfish),
        certificates=union("certificates", lambda s: s.certificates, lambda c: c.model_dump_json()),
        protocol_configs=union(
            "protocol_configs", lambda s: s.protocol_configs, lambda c: (c.protocol, c.service)
        ),
        sources=sources,
        notes=notes,
    )
    return MergedHost(snapshot=snapshot, parts=parts)


@dataclass(frozen=True)
class ScanRow:
    """One scan's record of one host, with the time it was rated."""

    scan: Scan
    scan_host: ScanHost
    observed_at: datetime


@dataclass
class AssembledHost:
    """A host of the environment, as a transient ScanHost that is never stored."""

    scan_host: ScanHost
    parts: list[PartSource]
    scan_ids: list[int]
    # The newest scan's error when that scan failed but an older one collected data.
    latest_error: str | None


@dataclass
class EnvironmentView:
    hosts: list[AssembledHost]
    standard: EvalStandard | None
    targets: list[str]
    discovery_methods: list[str]
    collection_mode: str | None
    scan_count: int
    newest_observed_at: datetime | None


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _address_key(address: str) -> tuple[int, Any]:
    try:
        return (0, int(ipaddress.ip_address(address)))
    except ValueError:
        return (1, address)


def _rows_by_host(scans: Sequence[Scan]) -> dict[str, list[ScanRow]]:
    """Every rated record of each host, newest first. Unrated (pending) records are skipped."""
    grouped: dict[str, list[ScanRow]] = defaultdict(list)
    for scan in scans:
        for scan_host in scan.scan_hosts:
            if scan_host.evaluated_at is None:
                continue
            observed = _aware(scan_host.evaluated_at)
            grouped[scan_host.host.address].append(ScanRow(scan, scan_host, observed))
    for rows in grouped.values():
        rows.sort(key=lambda row: (row.observed_at, row.scan.id), reverse=True)
    return grouped


def _assemble_host(
    rows: list[ScanRow], registry: RulesRegistry, standard: EvalStandard | None
) -> AssembledHost:
    newest = rows[0]
    stored = newest.scan_host
    observations: list[Observation] = []
    for row in rows:
        if not row.scan_host.snapshot:
            continue
        try:
            snapshot = HostSnapshot.model_validate(row.scan_host.snapshot)
        except ValidationError:
            continue  # stored by an incompatible version: this scan's data is not used
        observations.append(Observation(snapshot, row.scan.id, row.observed_at))

    label = f"Environment: host {stored.host.address}"
    if observations:
        merged = merge_snapshots(observations)
        evaluation = evaluate_result(merged.snapshot, registry, standard, label)
        snapshot_json: dict[str, Any] | None = merged.snapshot.model_dump(mode="json")
        parts = merged.parts
    else:
        message = stored.error or NO_DATA_MESSAGE
        evaluation = HostEvaluation(drafts=failure_findings(message), error=message)
        snapshot_json = None
        parts = []

    latest_error = None if stored.snapshot else stored.error
    scan_host = _transient_scan_host(stored, evaluation, snapshot_json, newest.observed_at)
    scan_ids = sorted({row.scan.id for row in rows}, reverse=True)
    return AssembledHost(scan_host, parts, scan_ids, latest_error)


def _transient_scan_host(
    stored: ScanHost,
    evaluation: HostEvaluation,
    snapshot: dict[str, Any] | None,
    evaluated_at: datetime,
) -> ScanHost:
    source_host = stored.host
    host = Host(
        address=source_host.address,
        hostname=source_host.hostname,
        vendor=source_host.vendor,
        model=source_host.model,
        os_name=source_host.os_name,
        os_version=source_host.os_version,
        serial_number=source_host.serial_number,
    )
    statuses = pillar_statuses(evaluation.drafts)
    scan_host = ScanHost(
        host=host,
        vendor_hint=stored.vendor_hint,
        discovery_methods=stored.discovery_methods,
        discovered_via=stored.discovered_via,
        depth=stored.depth or 0,
        inventory=stored.inventory,
        snapshot=snapshot,
        matrix=evaluation.matrix,
        cnsa_status=evaluation.cnsa_status,
        requires_isolation=evaluation.requires_isolation,
        isolation_reasons=evaluation.isolation_reasons,
        transport_status=statuses[FindingCategory.TRANSPORT],
        platform_status=statuses[FindingCategory.PLATFORM],
        error=evaluation.error,
        evaluated_at=evaluated_at,
    )
    scan_host.findings = [
        build_finding(draft) for draft in [*evaluation.drafts, *evaluation.matrix_drafts]
    ]
    return scan_host


def assemble_environment(scans: Sequence[Scan], registry: RulesRegistry) -> EnvironmentView:
    """The combined view of ``scans`` (the member scans of one environment)."""
    newest_first = sorted(scans, key=lambda s: (_aware(s.created_at), s.id), reverse=True)
    standard = next((s.eval_standard for s in newest_first if s.eval_standard), None)
    modes = {s.collection_mode for s in scans if s.collection_mode}
    targets: list[str] = []
    methods: list[str] = []
    for scan in newest_first:
        targets.extend(t for t in scan.targets if t not in targets)
        methods.extend(m for m in scan.discovery_methods or [] if m not in methods)

    grouped = _rows_by_host(scans)
    hosts = [
        _assemble_host(grouped[address], registry, standard)
        for address in sorted(grouped, key=_address_key)
    ]
    observed = [row.observed_at for rows in grouped.values() for row in rows[:1]]
    return EnvironmentView(
        hosts=hosts,
        standard=standard,
        targets=targets,
        discovery_methods=methods,
        collection_mode=(modes.pop() if len(modes) == 1 else "mixed" if modes else None),
        scan_count=len(scans),
        newest_observed_at=max(observed, default=None),
    )


def transient_scan(view: EnvironmentView, *, environment_id: int, created_at: datetime) -> Scan:
    """A Scan that stands for the environment in the report code. Never added to a session."""
    scan = Scan(
        id=environment_id,
        environment_id=environment_id,
        targets=view.targets,
        collection_mode=view.collection_mode,
        discovery_methods=view.discovery_methods or None,
        eval_standard=view.standard,
        status=ScanStatus.COMPLETED,
        created_at=created_at,
        finished_at=view.newest_observed_at,
    )
    scan.scan_hosts = [host.scan_host for host in view.hosts]
    return scan


__all__ = [
    "AssembledHost",
    "EnvironmentView",
    "MergedHost",
    "Observation",
    "PartSource",
    "UNKNOWN_VENDORS",
    "assemble_environment",
    "merge_snapshots",
    "transient_scan",
]
