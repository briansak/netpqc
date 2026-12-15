"""Runs a scan: collect a snapshot per host, evaluate it, store the findings.

The snapshot source is chosen per scan by ``select_snapshot_source``:

- NETPQC_USE_MOCK=true: ``MockSnapshotSource`` (canned Cisco output, no network).
- Otherwise, if any device credentials are configured: ``DiscoveryOrchestrator``
  (live, read-only collection with concurrency and timeouts).
- Otherwise: ``MockSnapshotSource``, with a warning. The scan's
  ``collection_mode`` and each snapshot's notes say the data is mock.

All hosts are collected first (concurrently for batch sources), then evaluated
and stored one at a time on the scan's database session. A failure on one host
is recorded on that host as two unknown findings and does not stop the scan.
Only an unexpected error outside the per-host handling, such as a database
failure, marks the whole scan as failed.

Each host gets the rules-based transport/platform findings (``evaluate_host``,
whose gates decide the two pillar statuses). The risk matrix
(``evaluate_matrix``) is always computed and stored on the ScanHost (CNSA 2.0
unless the scan says otherwise); one finding per matrix pillar is added only
when the scan sets ``eval_standard``. Matrix findings never change the gated
pillar statuses.

With ``lldp_crawl``, hosts are collected in waves: neighbors of one wave whose
management IP is inside the crawl allowlist become the next wave, up to
``lldp_max_depth`` hops and ``MAX_HOSTS_PER_SCAN`` hosts in total.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

from sqlalchemy import select
from sqlalchemy.orm import Session

from netpqc.collectors import CiscoCollector, DeviceCredentials
from netpqc.core.activity import activity, scan_activity
from netpqc.core.observations import SOURCE_MOCK
from netpqc.core.vault import (
    CredentialProvider,
    FixedCredentialProvider,
    PerTargetCredentialProvider,
    build_credential_provider,
)
from netpqc.db.models import (
    CnsaTier,
    EvalStandard,
    Finding,
    FindingCategory,
    Host,
    PQCStatus,
    Scan,
    ScanHost,
    ScanStatus,
)
from netpqc.discovery import DiscoveryOrchestrator, DiscoverySettings, load_snmp_client
from netpqc.discovery.fingerprint import SnmpClient
from netpqc.discovery.lldp import CrawlPolicy
from netpqc.discovery.methods import (
    CREDENTIAL_METHODS,
    MAX_HOSTS_PER_SCAN,
    HostTarget,
    normalize_methods,
)
from netpqc.discovery.snmp import SnmpSettings, client_for
from netpqc.evaluators import (
    FindingDraft,
    HostSnapshot,
    collect_host_snapshot,
    evaluate_host,
    pillar_statuses,
)
from netpqc.evaluators.advisory import assess_containment, isolation_finding
from netpqc.evaluators.cnsa2 import evaluate_matrix
from netpqc.rules import RulesRegistry

logger = logging.getLogger(__name__)

# Vendor the mock source assumes when the request gives no hint.
DEFAULT_VENDOR = "cisco"
_MAX_ERROR_LENGTH = 500
MOCK_NOTE = "Mock data from collectors/_cisco_samples.py; no device was contacted."

HostResult = HostSnapshot | Exception


class SnapshotSource(Protocol):
    """Produces the collector snapshot for one host."""

    def collect(self, address: str, vendor: str | None) -> HostSnapshot: ...


@runtime_checkable
class BatchSnapshotSource(Protocol):
    """A source that collects many hosts at once (for example concurrently)."""

    def collect(self, address: str, vendor: str | None) -> HostSnapshot: ...

    def collect_many(self, hosts: Sequence[tuple[str, str | None]]) -> dict[str, HostResult]: ...


@runtime_checkable
class PlannedSnapshotSource(Protocol):
    """A source that runs a per-host discovery plan (methods), like the orchestrator."""

    def collect(self, address: str, vendor: str | None) -> HostSnapshot: ...

    def collect_targets(self, targets: Sequence[HostTarget]) -> dict[str, HostResult]: ...


class MockSnapshotSource:
    """Canned Cisco output for every host; no network access."""

    mode = "mock"

    def collect(self, address: str, vendor: str | None) -> HostSnapshot:
        vendor = vendor or DEFAULT_VENDOR
        if vendor != CiscoCollector.vendor:
            raise ValueError(f"No mock collector output for vendor {vendor!r}")
        credentials = DeviceCredentials(username="mock", password="mock")
        with CiscoCollector(address, credentials, mock=True) as collector:
            snapshot = collect_host_snapshot(collector)
        sources = dict.fromkeys(("platform", "ssh", "boot", "neighbors"), SOURCE_MOCK)
        return snapshot.model_copy(
            update={"notes": [MOCK_NOTE, *snapshot.notes], "sources": sources}
        )


def use_mock(environ: Mapping[str, str] | None = None) -> bool:
    env = os.environ if environ is None else environ
    return env.get("NETPQC_USE_MOCK", "").strip().lower() in {"1", "true", "yes", "on"}


def select_snapshot_source(
    environ: Mapping[str, str] | None = None,
    credentials: CredentialProvider | None = None,
    methods: frozenset[str] = frozenset(),
    snmp: SnmpClient | None = None,
) -> SnapshotSource:
    """Mock if requested, or if no credentials exist and every method needs them.

    Credential-less methods (``ssh_probe``, ``tls_probe``, ``snmp``, ``ct_logs``)
    run live without device credentials.
    """
    env = os.environ if environ is None else environ
    if use_mock(env):
        return MockSnapshotSource()
    provider = credentials or build_credential_provider(environ=env)
    credential_free = methods - CREDENTIAL_METHODS - {"lldp_crawl"}
    if not provider.available() and not credential_free:
        logger.warning("No device credentials configured; using mock data for this scan")
        return MockSnapshotSource()
    # SNMP is optional: None unless netpqc[snmp] is installed and configured.
    return DiscoveryOrchestrator(
        provider, DiscoverySettings.from_env(env), snmp=snmp or load_snmp_client(env)
    )


def _now() -> datetime:
    return datetime.now(UTC)


def _describe(exc: Exception) -> str:
    return f"{type(exc).__name__}: {exc}"[:_MAX_ERROR_LENGTH]


def failure_findings(error: str) -> list[FindingDraft]:
    """Unknown findings for both pillars when a host could not be evaluated."""
    return [
        FindingDraft(
            category=category,
            protocol="scan",
            pqc_status=PQCStatus.UNKNOWN,
            title="Host could not be evaluated",
            description=f"Collection or evaluation failed, so readiness is unknown. {error}",
            recommendation=(
                "Check reachability, the read-only credentials and the vendor hint "
                "for this host, then scan it again."
            ),
            evidence={"error": error},
        )
        for category in FindingCategory
    ]


def collect_all(
    source: SnapshotSource, hosts: Sequence[tuple[str, str | None]]
) -> dict[str, HostResult]:
    """Snapshot or exception per address. Never raises for a single host."""
    if isinstance(source, BatchSnapshotSource):
        return source.collect_many(hosts)
    results: dict[str, HostResult] = {}
    for address, vendor in hosts:
        try:
            with activity(address, "Collecting"):
                results[address] = source.collect(address, vendor)
        except Exception as exc:
            results[address] = exc
    return results


def collect_hosts(source: SnapshotSource, targets: Sequence[HostTarget]) -> dict[str, HostResult]:
    """Like ``collect_all`` with a discovery plan per host, if the source supports plans."""
    if isinstance(source, PlannedSnapshotSource):
        return source.collect_targets(targets)
    return collect_all(source, [(t.address, t.vendor) for t in targets])


# Which snapshot component each rules-based finding protocol was evaluated from.
_PROTOCOL_COMPONENT = {
    "ssh": "ssh",
    "tls": "tls_config",
    "ipsec": "ipsec",
    "platform": "boot",
    "secure_boot": "boot",
    "hardware": "platform",
    "rules": "platform",
}


def _with_source(draft: FindingDraft, sources: Mapping[str, str]) -> FindingDraft:
    if draft.source is not None:
        return draft
    component = _PROTOCOL_COMPONENT.get(draft.protocol, "platform")
    source = sources.get(component) or sources.get("platform")
    return draft.model_copy(update={"source": source}) if source else draft


@dataclass(frozen=True)
class HostEvaluation:
    """What evaluating one snapshot produced. Storing it is up to the caller.

    ``drafts`` are the rules-based findings that gate the pillars; ``matrix_drafts`` the
    risk-matrix and isolation findings (only with a standard). ``matrix_ok`` is False when
    the risk matrix could not be built: then the snapshot is not stored with the host.
    """

    drafts: list[FindingDraft]
    matrix_drafts: list[FindingDraft] = field(default_factory=list)
    error: str | None = None
    matrix_ok: bool = False
    matrix: dict[str, Any] | None = None
    cnsa_status: CnsaTier = CnsaTier.UNKNOWN
    requires_isolation: bool = False
    isolation_reasons: list[str] | None = None


def evaluate_result(
    result: HostSnapshot,
    registry: RulesRegistry,
    standard: EvalStandard | None,
    label: str,
) -> HostEvaluation:
    """Rate one collected snapshot. Never raises: a failure is reported in the result.

    ``label`` names the host in log lines (for example "Scan 3: host 10.0.0.1").
    """
    try:
        drafts = [_with_source(d, result.sources) for d in evaluate_host(result, registry)]
    except Exception as exc:  # one bad host must not fail the scan
        logger.exception("%s: evaluating failed", label)
        error = _describe(exc)
        return HostEvaluation(drafts=failure_findings(error), error=error)
    try:
        evaluation = evaluate_matrix(
            result,
            standard or EvalStandard.CNSA_2_0,
            rules=registry.select_platform(result.platform),
        )
    except Exception:  # keep the rules-based findings
        logger.exception("%s: risk matrix failed", label)
        return HostEvaluation(drafts=drafts)
    matrix_drafts = list(evaluation.findings) if standard is not None else []
    containment = assess_containment(result.platform, registry)
    if containment.requires_isolation and standard is not None:
        # Kept out of the rules-based drafts: it must not change the gated pillars.
        matrix_drafts.append(isolation_finding(containment))
    return HostEvaluation(
        drafts=drafts,
        matrix_drafts=matrix_drafts,
        matrix_ok=True,
        matrix=evaluation.matrix.model_dump(mode="json"),
        cnsa_status=evaluation.matrix.cnsa_approval,
        requires_isolation=containment.requires_isolation,
        isolation_reasons=containment.reasons or None,
    )


def build_finding(draft: FindingDraft) -> Finding:
    """A Finding row for ``draft``, without its scan or host (the caller links them)."""
    return Finding(
        category=draft.category,
        protocol=draft.protocol,
        severity=draft.severity,  # derived from pqc_status, never chosen
        pqc_status=draft.pqc_status,
        title=draft.title,
        description=draft.description,
        algorithm=draft.algorithm,
        recommendation=draft.recommendation,
        evidence=draft.model_dump(mode="json")["evidence"],
        source=draft.source,
        matrix_pillar=draft.matrix_pillar,
        threat_vector=draft.threat_vector,
        csa_action_reference=draft.csa_action_reference[:160] or None,
        finding_code=draft.finding_code,
    )


def _process_host(
    db: Session,
    scan_host: ScanHost,
    registry: RulesRegistry,
    result: HostResult,
    standard: EvalStandard | None = None,
) -> None:
    host = scan_host.host
    scan_host.cnsa_status = CnsaTier.UNKNOWN
    if isinstance(result, Exception):
        # Logged without a traceback: collection errors are already sanitized.
        logger.warning("Scan %s: host %s failed: %s", scan_host.scan_id, host.address, result)
        scan_host.error = _describe(result)
        drafts = failure_findings(scan_host.error)
        matrix_drafts: list[FindingDraft] = []
    else:
        evaluation = evaluate_result(
            result, registry, standard, f"Scan {scan_host.scan_id}: host {host.address}"
        )
        scan_host.error = evaluation.error
        drafts, matrix_drafts = evaluation.drafts, evaluation.matrix_drafts
        if evaluation.matrix_ok:
            scan_host.matrix = evaluation.matrix
            scan_host.cnsa_status = evaluation.cnsa_status
            scan_host.requires_isolation = evaluation.requires_isolation
            scan_host.isolation_reasons = evaluation.isolation_reasons
            scan_host.snapshot = result.model_dump(mode="json")
            info = result.platform
            host.hostname = info.hostname
            host.vendor = info.vendor
            host.model = info.model
            host.os_name = info.os_name
            host.os_version = info.os_version
            host.serial_number = info.serial_number
            host.last_seen = _now()

    for draft in [*drafts, *matrix_drafts]:
        finding = build_finding(draft)
        finding.scan_id = scan_host.scan_id
        finding.host_id = host.id
        finding.scan_host = scan_host
        db.add(finding)
    # Gated pillars come from the rules-based findings only.
    statuses = pillar_statuses(drafts)
    scan_host.transport_status = statuses[FindingCategory.TRANSPORT]
    scan_host.platform_status = statuses[FindingCategory.PLATFORM]
    scan_host.evaluated_at = _now()


def _scan_credentials(
    credentials: DeviceCredentials | None,
    host_credentials: Sequence[tuple[str, DeviceCredentials]] | None,
) -> CredentialProvider | None:
    """The logins typed in for this scan, or None to use the configured providers.

    ``host_credentials`` (a host or range each) win for the hosts they match; every other
    host gets the scan-wide login, or the configured providers when none was typed in.
    """
    scan_wide = FixedCredentialProvider(credentials) if credentials else None
    if not host_credentials:
        return scan_wide
    return PerTargetCredentialProvider(host_credentials, scan_wide or build_credential_provider())


def run_scan(
    scan_id: int,
    *,
    session_factory: Callable[[], Session],
    registry: RulesRegistry,
    source: SnapshotSource | None = None,
    credentials: DeviceCredentials | None = None,
    host_credentials: Sequence[tuple[str, DeviceCredentials]] | None = None,
    snmp: SnmpSettings | None = None,
) -> None:
    """Collect, evaluate and store every host in a scan. Safe as a background task.

    ``source`` defaults to ``select_snapshot_source()``, evaluated per scan so
    credentials added after startup are picked up. ``credentials`` is a login
    typed in for this scan only: it is used instead of the configured providers,
    kept in memory, and never stored. ``host_credentials`` gives particular hosts or
    ranges their own login, on top of that. ``snmp`` likewise replaces the SNMP settings
    from the environment.
    """
    with session_factory() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            logger.error("Scan %s not found", scan_id)
            return
        scan.status = ScanStatus.RUNNING
        scan.started_at = _now()
        db.commit()

        try:
            methods = _scan_methods(scan)
            provider = _scan_credentials(credentials, host_credentials)
            active = source or select_snapshot_source(
                methods=methods, credentials=provider, snmp=client_for(snmp)
            )
            scan.collection_mode = getattr(active, "mode", "custom")
            db.commit()
            with scan_activity(scan_id):
                _run_waves(db, scan, active, registry)
        except Exception as exc:
            logger.exception("Scan %s failed", scan_id)
            db.rollback()
            scan.status = ScanStatus.FAILED
            scan.error = _describe(exc)
        else:
            scan.status = ScanStatus.COMPLETED
        scan.finished_at = _now()
        db.commit()


def _host_methods(scan: Scan, scan_host: ScanHost) -> frozenset[str]:
    return normalize_methods(scan_host.discovery_methods or scan.discovery_methods)


def _scan_methods(scan: Scan) -> frozenset[str]:
    methods: set[str] = set(normalize_methods(scan.discovery_methods))
    for scan_host in scan.scan_hosts:
        methods |= _host_methods(scan, scan_host)
    return frozenset(methods)


def _crawl_policy(scan: Scan) -> CrawlPolicy | None:
    if not scan.lldp_max_depth:
        return None
    return CrawlPolicy.from_targets(
        scan.lldp_max_depth, scan.targets, scan.crawl_allowlist or [], MAX_HOSTS_PER_SCAN
    )


def _add_neighbor_hosts(
    db: Session,
    scan: Scan,
    parent: ScanHost,
    snapshot: HostSnapshot,
    policy: CrawlPolicy,
    seen: set[str],
) -> list[ScanHost]:
    added = []
    candidates = policy.candidates(
        parent.host.address, snapshot.neighbors, parent.depth, seen, len(scan.scan_hosts)
    )
    for candidate in candidates:
        host = db.scalar(select(Host).where(Host.address == candidate.address))
        if host is None:
            host = Host(address=candidate.address)
            db.add(host)
        scan_host = ScanHost(
            scan=scan,
            host=host,
            vendor_hint=candidate.vendor,
            discovery_methods=parent.discovery_methods,
            discovered_via=f"lldp:{parent.host.address}"[:300],
            depth=candidate.depth,
        )
        db.add(scan_host)
        added.append(scan_host)
    if added:
        logger.info(
            "Scan %s: LLDP crawl adds %d neighbor(s) of %s at depth %d",
            scan.id,
            len(added),
            parent.host.address,
            added[0].depth,
        )
    return added


def _run_waves(db: Session, scan: Scan, source: SnapshotSource, registry: RulesRegistry) -> None:
    """Collect and store the seeds, then each LLDP crawl wave in turn."""
    standard = scan.eval_standard
    policy = _crawl_policy(scan)
    seen = {sh.host.address for sh in scan.scan_hosts}
    wave = list(scan.scan_hosts)
    while wave:
        targets = [
            HostTarget(sh.host.address, sh.vendor_hint, _host_methods(scan, sh)) for sh in wave
        ]
        results = collect_hosts(source, targets)
        next_wave: list[ScanHost] = []
        for scan_host, target in zip(wave, targets, strict=True):
            result = results.get(target.address)
            if result is None:
                result = RuntimeError("Snapshot source returned no result for this host")
            with activity(target.address, "Evaluating findings"):
                _process_host(db, scan_host, registry, result, standard)
            if (
                policy is not None
                and "lldp_crawl" in target.methods
                and isinstance(result, HostSnapshot)
            ):
                next_wave += _add_neighbor_hosts(db, scan, scan_host, result, policy, seen)
            db.commit()  # results become visible host by host
        wave = next_wave
