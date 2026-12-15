"""Scan reports: fleet summary plus per-host findings, as JSON or CSV.

Built only from stored rows (scan, hosts, findings); nothing is re-evaluated,
so a report always matches what GET /scans/{id} shows.
"""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from datetime import UTC, datetime

from pydantic import ValidationError

from netpqc.api.schemas import (
    NOT_EVALUATED,
    CertificateTelemetry,
    ChainCertificateTelemetry,
    EnvironmentReport,
    FleetSummary,
    HostTelemetry,
    IkeTelemetry,
    LinuxTelemetry,
    PillarSummary,
    ReportAssessment,
    ReportFinding,
    ReportHost,
    ReportPillar,
    ReportSignedComponent,
    ScanReport,
    ScanSummary,
    SshHostKeyTelemetry,
    SshTelemetry,
    TlsTelemetry,
)
from netpqc.core.observations import CertificateInfo, HostKeyInfo, IkeProbeResult, chain_role
from netpqc.db.models import (
    CnsaTier,
    FindingCategory,
    MatrixPillar,
    PQCStatus,
    Scan,
    ScanHost,
    Severity,
    ThreatVector,
)
from netpqc.discovery.ssh_prober import describe_host_key
from netpqc.evaluators.cnsa2 import (
    EXPOSED_TIERS,
    EXPOSURE_LABELS,
    RATED_VECTORS,
    RiskMatrix,
    threat_vector_tiers,
)
from netpqc.evaluators.coverage import COVERAGE_LABELS, coverage_for
from netpqc.evaluators.host import HostSnapshot
from netpqc.evaluators.support import SUPPORT_FIX, SUPPORT_LABELS

# Matrix pillars reported per host, besides the overall cnsa_approval_status.
_PILLAR_COLUMNS = [p for p in MatrixPillar if p is not MatrixPillar.CNSA_APPROVAL]

CSV_COLUMNS = [
    "scan_id",
    "address",
    "hostname",
    "vendor",
    "model",
    "os_name",
    "os_version",
    "transport_status",
    "platform_status",
    "cnsa_approval_status",
    "support",
    "support_details",
    *(f"{p.value}_status" for p in _PILLAR_COLUMNS),
    "ssh_kex_algorithms",
    "tls_probed_groups",
    "host_key_details",
    "cert_key_details",
    "ike_details",
    "management_details",
    "protocol_details",
    "protocol_versions",
    "hndl_exposure",
    "tnfl_exposure",
    "requires_isolation",
    "isolation_reasons",
    "sources",
    "coverage",
    "discovered_via",
    "inventory",
    "host_error",
    "category",
    "protocol",
    "pqc_status",
    "severity",
    "title",
    "description",
    "algorithm",
    "remediation",
    "source",
    "matrix_pillar",
    "threat_vector",
    "csa_action_reference",
    "finding_code",
    "evidence",
]
_FINDING_COLUMN_COUNT = 14

# Spreadsheets run cells starting with these as formulas. Device output
# (hostnames, banners, evidence) is untrusted, so such cells are quoted.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _pillar_status(scan_host: ScanHost, category: FindingCategory) -> PQCStatus | None:
    if category is FindingCategory.TRANSPORT:
        return scan_host.transport_status
    return scan_host.platform_status


def _matrix(scan_host: ScanHost) -> RiskMatrix | None:
    if not scan_host.matrix:
        return None
    try:
        return RiskMatrix.model_validate(scan_host.matrix)
    except ValidationError:
        return None  # stored by an incompatible version; the report shows no matrix


def _snapshot(scan_host: ScanHost) -> HostSnapshot | None:
    if not scan_host.snapshot:
        return None
    try:
        return HostSnapshot.model_validate(scan_host.snapshot)
    except ValidationError:
        return None  # stored by an incompatible version: no telemetry


_MAX_ITEMS = 64  # per telemetry list; the full lists stay in the database


def _items(values: list[str]) -> list[str]:
    return values[:_MAX_ITEMS]


def _public_key(cert: CertificateInfo) -> str:
    algorithm = cert.public_key_algorithm.upper()
    if cert.curve:
        return f"{algorithm} {cert.curve}"
    return f"{algorithm}-{cert.key_bits}" if cert.key_bits else algorithm


def _certificate(cert: CertificateInfo, where: str) -> CertificateTelemetry:
    return CertificateTelemetry(
        where=where,
        subject=cert.subject,
        issuer=cert.issuer,
        public_key=_public_key(cert),
        signature_algorithm=cert.signature_algorithm,
        not_before=cert.not_before,
        not_after=cert.not_after,
        dns_names=_items(cert.dns_names),
        sct_count=cert.sct_count,
        self_signed=cert.self_signed,
    )


def _chain(chain: list[CertificateInfo]) -> list[ChainCertificateTelemetry]:
    return [
        ChainCertificateTelemetry(
            role=chain_role(chain, index),
            subject=cert.subject,
            issuer=cert.issuer,
            public_key=_public_key(cert),
            signature_algorithm=cert.signature_algorithm,
            not_after=cert.not_after,
            key_algorithm=cert.public_key_algorithm,
            curve=cert.curve,
            key_bits=cert.key_bits,
            signature_hash=cert.signature_hash,
        )
        for index, cert in enumerate(chain)
    ]


def _host_key(key: HostKeyInfo) -> SshHostKeyTelemetry:
    return SshHostKeyTelemetry(
        algorithm=key.algorithm, description=describe_host_key(key), fingerprint=key.fingerprint
    )


def _ike(probe: IkeProbeResult) -> IkeTelemetry:
    selected = None
    if probe.selected is not None:
        chosen = probe.selected
        key_exchange = " + ".join(
            [
                k
                for k in [chosen.key_exchange, *chosen.additional_key_exchanges]
                if k and k != "none"
            ]
        )
        parts = [chosen.encryption, chosen.prf, chosen.integrity, key_exchange or None]
        selected = " / ".join(p for p in parts if p) or None
    return IkeTelemetry(
        port=probe.port,
        ike_version=probe.ike_version,
        selected=selected,
        accepted_groups=_items(probe.accepted_groups),
        rejected_groups=_items(probe.rejected_groups),
        additional_key_exchanges=_items(probe.accepted_additional_key_exchanges),
        additional_key_exchange_required=probe.additional_key_exchange_required,
        accepted_encryption=_items(probe.accepted_encryption),
        accepted_prf=_items(probe.accepted_prf),
        accepted_integrity=_items(probe.accepted_integrity),
        notifications=_items(probe.notifications),
        vendor=probe.vendor,
        notes=_items(probe.notes),
        transcript=probe.transcript,
    )


def host_telemetry(snapshot: HostSnapshot | None) -> HostTelemetry | None:
    """Probe answers and certificates from a snapshot; None if nothing was observed."""
    if snapshot is None:
        return None
    tls = [
        TlsTelemetry(
            port=p.port,
            server_name=p.server_name,
            versions=p.versions,
            groups=_items(p.groups),
            groups_tested=len(p.groups_tested),
            negotiated_cipher=p.negotiated_cipher,
            cipher_suites=p.cipher_suites,
            certificate=_certificate(p.certificate, f"tls tcp/{p.port}") if p.certificate else None,
            chain_length=len(p.chain),
            chain_status=p.chain_status,
            chain=_chain(p.chain) if p.chain_status not in (None, "not_visible") else [],
            notes=_items(p.notes),
            transcript=p.transcript,
        )
        for p in snapshot.tls_probes
    ]
    ssh = None
    if (probe := snapshot.ssh_probe) is not None:
        ssh = SshTelemetry(
            port=probe.port,
            banner=probe.banner,
            kex_algorithms=_items(probe.kex_algorithms),
            host_key_algorithms=_items(probe.host_key_algorithms),
            encryption_algorithms=_items(probe.encryption_algorithms),
            mac_algorithms=_items(probe.mac_algorithms),
            host_keys=[_host_key(k) for k in probe.host_keys],
            notes=_items(probe.notes),
            transcript=probe.transcript,
        )
    certificates = [_certificate(c, "config") for c in snapshot.certificates]
    if snapshot.redfish is not None:
        certificates += [
            _certificate(c.certificate, f"bmc {c.usage}")
            for c in snapshot.redfish.certificates
            if c.certificate is not None
        ]
    ike = _ike(snapshot.ike_probe) if snapshot.ike_probe is not None else None
    linux = _linux(snapshot)
    if not (tls or ssh or ike or certificates or linux):
        return None
    return HostTelemetry(
        tls=tls,
        ssh=ssh,
        ike=ike,
        certificates=certificates[:_MAX_ITEMS],
        linux=linux,
    )


def _linux(snapshot: HostSnapshot) -> LinuxTelemetry | None:
    """What an authenticated Linux login read; None when this host was not logged into."""
    if snapshot.platform.vendor != "linux":
        return None
    crypto = snapshot.crypto
    boot = snapshot.boot
    return LinuxTelemetry(
        distribution=snapshot.platform.distribution,
        packages=dict(snapshot.platform.packages),
        listening_tcp_ports=crypto.listening_tcp_ports if crypto else [],
        listening_tcp_collected=bool(crypto and crypto.listening_tcp_collected),
        secure_boot_enabled=boot.secure_boot_enabled if boot else None,
    )


def _sources(scan_host: ScanHost) -> dict[str, str]:
    sources = (scan_host.snapshot or {}).get("sources")
    if not isinstance(sources, dict):
        return {}
    return {str(k): str(v) for k, v in sources.items()}


def _signed_components(
    scan_host: ScanHost, matrix: RiskMatrix | None
) -> list[ReportSignedComponent]:
    """One row per signed part read from the device, with its rating when the matrix has one."""
    snapshot = _snapshot(scan_host)
    if snapshot is None or snapshot.boot is None:
        return []
    rated = (
        {a.name: a for a in matrix.software_signing.assessments}
        if matrix and matrix.software_signing
        else {}
    )
    rows = []
    for component in snapshot.boot.components:
        assessment = rated.get(component.name)
        rows.append(
            ReportSignedComponent(
                name=component.name,
                image_type=component.image_type,
                signature_algorithm=component.signature_algorithm,
                variant=component.variant,
                hash_algorithm=component.hash_algorithm,
                signer=component.signer,
                tier=assessment.tier if assessment else None,
                note=assessment.note if assessment else None,
            )
        )
    return rows


def vector_tiers(scan_host: ScanHost) -> dict[ThreatVector, CnsaTier]:
    """Worst tier per threat vector, recomputed so pre-0005 matrices are covered."""
    matrix = _matrix(scan_host)
    return threat_vector_tiers(matrix) if matrix else {}


def _exposure(tiers: dict[ThreatVector, CnsaTier], vector: ThreatVector) -> str | None:
    tier = tiers.get(vector)
    return EXPOSURE_LABELS[tier] if tier else None


def _coverage_summary(
    hosts: list[ReportHost],
) -> tuple[dict[str, int], dict[str, dict[str, int]]]:
    levels = list(COVERAGE_LABELS)
    total = Counter(h.coverage.level for h in hosts if h.coverage)
    by_vendor: dict[str, Counter[str]] = {}
    for host in hosts:
        if host.coverage:
            vendor = host.vendor if host.vendor and host.vendor != "unknown" else "unidentified"
            by_vendor.setdefault(vendor, Counter())[host.coverage.level] += 1
    return (
        {level: total[level] for level in levels},
        {v: {level: c[level] for level in levels} for v, c in sorted(by_vendor.items())},
    )


def _report_host(scan_host: ScanHost) -> ReportHost:
    host = scan_host.host
    matrix = _matrix(scan_host)
    vectors = vector_tiers(scan_host)
    return ReportHost(
        address=host.address,
        hostname=host.hostname,
        vendor=host.vendor,
        model=host.model,
        os_name=host.os_name,
        os_version=host.os_version,
        transport_status=scan_host.transport_status,
        platform_status=scan_host.platform_status,
        cnsa_approval_status=scan_host.cnsa_status,
        support=matrix.support if matrix else None,
        matrix_pillars=(
            {p: r.tier for p, r in matrix.pillars.items() if p is not MatrixPillar.CNSA_APPROVAL}
            if matrix
            else {}
        ),
        ssh_kex_algorithms=matrix.ssh_kex_algorithms if matrix else [],
        tls_probed_groups=matrix.tls_probed_groups if matrix else [],
        host_key_details=matrix.host_key_details if matrix else [],
        cert_key_details=matrix.cert_key_details if matrix else [],
        ike_details=matrix.ike_details if matrix else [],
        management_details=matrix.management_details if matrix else [],
        protocol_details=matrix.protocol_details if matrix else [],
        protocol_versions=matrix.protocol_versions if matrix else [],
        hndl_exposure=_exposure(vectors, ThreatVector.HNDL),
        tnfl_exposure=_exposure(vectors, ThreatVector.TNFL),
        requires_isolation=bool(scan_host.requires_isolation),
        isolation_reasons=scan_host.isolation_reasons or [],
        sources=_sources(scan_host),
        discovered_via=scan_host.discovered_via,
        inventory=scan_host.inventory,
        pillar_details=(
            {
                p: ReportPillar(
                    tier=r.tier,
                    source=r.source,
                    assessments=[ReportAssessment(**a.model_dump()) for a in r.assessments],
                    remediation=r.remediation,
                    notes=r.notes,
                    support=r.support,
                    support_groups=r.support_groups,
                )
                for p, r in matrix.pillars.items()
            }
            if matrix
            else {}
        ),
        config_protocols=(
            ReportPillar(
                tier=matrix.protocols.tier,
                source=matrix.protocols.source,
                assessments=[
                    ReportAssessment(**a.model_dump()) for a in matrix.protocols.assessments
                ],
                remediation=matrix.protocols.remediation,
                notes=matrix.protocols.notes,
            )
            if matrix and matrix.protocols
            else None
        ),
        symmetric=(
            ReportPillar(
                tier=matrix.symmetric.tier,
                source=matrix.symmetric.source,
                assessments=[
                    ReportAssessment(**a.model_dump()) for a in matrix.symmetric.assessments
                ],
                remediation=matrix.symmetric.remediation,
                notes=matrix.symmetric.notes,
                support=matrix.symmetric.support,
                support_groups=matrix.symmetric.support_groups,
            )
            if matrix and matrix.symmetric
            else None
        ),
        software_signing=(
            ReportPillar(
                tier=matrix.software_signing.tier,
                source=matrix.software_signing.source,
                assessments=[
                    ReportAssessment(**a.model_dump()) for a in matrix.software_signing.assessments
                ],
                remediation=matrix.software_signing.remediation,
                notes=matrix.software_signing.notes,
            )
            if matrix and matrix.software_signing
            else None
        ),
        signed_components=_signed_components(scan_host, matrix),
        telemetry=host_telemetry(_snapshot(scan_host)),
        coverage=coverage_for(scan_host),
        evaluated_at=scan_host.evaluated_at,
        error=scan_host.error,
        findings=[
            ReportFinding(
                category=f.category,
                protocol=f.protocol,
                pqc_status=f.pqc_status,
                severity=f.severity,
                title=f.title,
                description=f.description,
                algorithm=f.algorithm,
                remediation=f.recommendation,
                evidence=f.evidence,
                source=f.source,
                matrix_pillar=f.matrix_pillar,
                threat_vector=f.threat_vector,
                csa_action_reference=f.csa_action_reference,
                finding_code=f.finding_code,
            )
            for f in scan_host.findings
        ],
    )


def _pillar_summary(scan: Scan, category: FindingCategory) -> PillarSummary:
    host_counts = Counter(
        (status.value if (status := _pillar_status(sh, category)) else NOT_EVALUATED)
        for sh in scan.scan_hosts
    )
    findings = [f for sh in scan.scan_hosts for f in sh.findings if f.category is category]
    status_counts = Counter(f.pqc_status.value for f in findings)
    severity_counts = Counter(f.severity.value for f in findings)
    return PillarSummary(
        hosts_by_status={
            key: host_counts[key] for key in [*(s.value for s in PQCStatus), NOT_EVALUATED]
        },
        findings_by_status={s.value: status_counts[s.value] for s in PQCStatus},
        findings_by_severity={s.value: severity_counts[s.value] for s in Severity},
    )


def _matrix_summary(scan: Scan) -> dict[MatrixPillar, dict[str, int]]:
    """Hosts per tier for each pillar; cnsa_approval is the stored overall rating."""
    counts: dict[MatrixPillar, Counter[str]] = {p: Counter() for p in MatrixPillar}
    for scan_host in scan.scan_hosts:
        overall = scan_host.cnsa_status
        counts[MatrixPillar.CNSA_APPROVAL][overall.value if overall else NOT_EVALUATED] += 1
        matrix = _matrix(scan_host)
        for pillar in _PILLAR_COLUMNS:
            result = matrix.pillars.get(pillar) if matrix else None
            counts[pillar][result.tier.value if result else NOT_EVALUATED] += 1
    keys = [*(t.value for t in CnsaTier), NOT_EVALUATED]
    return {pillar: {key: counter[key] for key in keys} for pillar, counter in counts.items()}


def _vector_summary(
    per_host: list[dict[ThreatVector, CnsaTier]],
) -> dict[ThreatVector, dict[str, int]]:
    keys = [*(t.value for t in CnsaTier), NOT_EVALUATED]
    summary: dict[ThreatVector, dict[str, int]] = {}
    for vector in RATED_VECTORS:
        counter = Counter(
            (tier.value if (tier := tiers.get(vector)) else NOT_EVALUATED) for tiers in per_host
        )
        summary[vector] = {key: counter[key] for key in keys}
    return summary


def build_report(scan: Scan, summary: ScanSummary) -> ScanReport:
    """Report for a scan loaded with its scan_hosts, hosts and findings."""
    scan_hosts = scan.scan_hosts
    per_host = [vector_tiers(sh) for sh in scan_hosts]

    def exposed(vector: ThreatVector) -> int:
        return sum(1 for tiers in per_host if tiers.get(vector) in EXPOSED_TIERS)

    hosts = [_report_host(sh) for sh in scan_hosts]
    coverage, coverage_by_vendor = _coverage_summary(hosts)
    return ScanReport(
        scan=summary,
        generated_at=datetime.now(UTC),
        summary=FleetSummary(
            coverage=coverage,
            coverage_by_vendor=coverage_by_vendor,
            host_count=len(scan_hosts),
            hosts_evaluated=sum(1 for sh in scan_hosts if sh.evaluated_at is not None),
            hosts_failed=sum(1 for sh in scan_hosts if sh.error),
            pillars={category: _pillar_summary(scan, category) for category in FindingCategory},
            matrix=_matrix_summary(scan),
            hndl_exposed_hosts_count=exposed(ThreatVector.HNDL),
            tnfl_exposed_hosts_count=exposed(ThreatVector.TNFL),
            containment_candidates_count=sum(1 for sh in scan_hosts if sh.requires_isolation),
            threat_vectors=_vector_summary(per_host),
        ),
        hosts=hosts,
    )


def _support_details(host: ReportHost) -> list[str]:
    """Each choice that is not enforced, as "label: status (fix)", for the CSV."""
    pillars = [*host.pillar_details.values(), *([host.symmetric] if host.symmetric else [])]
    lines = (
        f"{g.label}: {SUPPORT_LABELS[g.status]} ({SUPPORT_FIX[g.status]})"
        for pillar in pillars
        for g in pillar.support_groups
        if g.status != "enforced"
    )
    return list(dict.fromkeys(lines))


def _cell(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        value = "; ".join(str(v) for v in value)
    elif isinstance(value, dict):
        value = "; ".join(f"{k}={v}" for k, v in sorted(value.items()))
    text = str(value)
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text


def report_to_csv(report: ScanReport) -> str:
    """One row per finding; hosts without findings get one row with empty finding columns.

    The fleet summary is not repeated in the CSV; use the JSON format for it. The first
    column is ``scan_id``, or ``environment_id`` for an environment's report.
    """
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    columns = list(CSV_COLUMNS)
    if isinstance(report, EnvironmentReport):
        columns[0] = "environment_id"
    writer.writerow(columns)
    for host in report.hosts:
        host_cells = [
            report.scan.id,
            host.address,
            host.hostname,
            host.vendor,
            host.model,
            host.os_name,
            host.os_version,
            host.transport_status,
            host.platform_status,
            host.cnsa_approval_status,
            host.support,
            _support_details(host),
            *(host.matrix_pillars.get(p) for p in _PILLAR_COLUMNS),
            host.ssh_kex_algorithms,
            host.tls_probed_groups,
            host.host_key_details,
            host.cert_key_details,
            host.ike_details,
            host.management_details,
            host.protocol_details,
            host.protocol_versions,
            host.hndl_exposure,
            host.tnfl_exposure,
            host.requires_isolation,
            host.isolation_reasons,
            host.sources,
            host.coverage.level if host.coverage else None,
            host.discovered_via,
            {k: _cell(v) for k, v in (host.inventory or {}).items() if v not in (None, [], False)},
            host.error,
        ]
        finding_rows: list[list[object]] = [
            [
                f.category,
                f.protocol,
                f.pqc_status,
                f.severity,
                f.title,
                f.description,
                f.algorithm,
                f.remediation,
                f.source,
                f.matrix_pillar,
                f.threat_vector,
                f.csa_action_reference,
                f.finding_code,
                json.dumps(f.evidence, sort_keys=True) if f.evidence is not None else None,
            ]
            for f in host.findings
        ] or [[None] * _FINDING_COLUMN_COUNT]
        for finding_cells in finding_rows:
            writer.writerow([_cell(v) for v in [*host_cells, *finding_cells]])
    return buffer.getvalue()
