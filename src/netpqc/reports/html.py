"""NetPQC HTML report: executive posture cards and the pillar posture rails.

``render_report_fragment`` renders the report body (``ui/templates/report_body.html``);
the dashboard loads it for the selected scan. ``render_report_html`` wraps it in
a self-contained single-file document: the stylesheet, SVG icons and
the matrix script are inlined, and a Content-Security-Policy allows exactly
those two inline blocks (by SHA-256 hash) and nothing else. Search, filters,
sorting and row drill-downs work offline, without a server.

This module turns a ``ScanReport`` into a typed view (labels, tiers, sort ranks,
remediation steps); the Jinja2 templates only lay it out, with autoescaping on
for everything that came from the devices.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from markupsafe import Markup

from netpqc.api.schemas import (
    NOT_EVALUATED,
    CertificateTelemetry,
    EnvironmentHost,
    EnvironmentOut,
    EnvironmentReport,
    HostTelemetry,
    ReportFinding,
    ReportHost,
    ScanReport,
    ScanSummary,
)
from netpqc.db.models import CnsaTier, EvalStandard, MatrixPillar, PQCStatus
from netpqc.discovery.methods import DEFAULT_METHODS
from netpqc.evaluators.advisory import ISOLATION_CODE, Containment, isolation_finding
from netpqc.evaluators.cnsa2 import PREFERENCE_CODE
from netpqc.evaluators.coverage import COVERAGE_LABELS, CoverageLevel
from netpqc.reports.insights import (
    Grader,
    Headline,
    ProbeCard,
    ReadinessCard,
    SupportView,
    TranscriptView,
    headline,
    probe_cards,
    readiness_cards,
    scan_standard,
    standard_name,
    support_views,
    transcripts,
)
from netpqc.standards import Catalog, default_catalog
from netpqc.ui.templating import render, static_asset, static_data_uri

__all__ = [
    "HtmlDocument",
    "csp_hash",
    "render_environment_manage",
    "render_report_fragment",
    "render_report_html",
    "static_asset",
    "tier_presentation",
]

# Labels for the parts of a host's snapshot, as the environment's data-sources table shows them.
PART_LABELS = {
    "platform": "Identity and platform",
    "crypto": "Cipher configuration",
    "boot": "Boot integrity",
    "neighbors": "Neighbors",
    "ssh_probe": "SSH probe",
    "tls_probes": "TLS endpoints",
    "ct": "Certificate transparency",
    "ike_probe": "IKEv2 probe",
    "redfish": "Redfish",
    "certificates": "Device certificates",
    "protocol_configs": "Protocol configuration",
}

# tier value -> (label, css slug, risk rank used for sorting; higher is worse)
TIERS: dict[str, tuple[str, str, int]] = {
    CnsaTier.COMPLIANT.value: ("Compliant", "compliant", 1),
    CnsaTier.TRANSITION.value: ("Transition", "transition", 2),
    CnsaTier.LEGACY.value: ("Legacy", "legacy", 3),
    CnsaTier.UNKNOWN.value: ("Unknown", "unknown", 4),
    CnsaTier.EXPOSED.value: ("Exposed", "exposed", 5),
    CnsaTier.NOT_APPLICABLE.value: ("N/A", "na", 0),
    NOT_EVALUATED: ("Not evaluated", "none", -1),
}
# Heatmap cell symbols per tier slug, so the matrix reads without color too.
SYMBOLS = {"compliant": "✓", "transition": "◐", "legacy": "▽", "exposed": "✕",
           "unknown": "?", "na": "–", "none": "·"}  # fmt: skip
LEGEND = [
    ("exposed", "Not approved: quantum-vulnerable or weak algorithm offered"),
    ("legacy", "CNSA 1.0 only: approved today, not post-quantum"),
    ("transition", "Transition: hybrid or pre-standard PQ next to weaker options"),
    ("compliant", "Compliant: only algorithms the standard approves"),
    ("unknown", "Unknown: unrecognized algorithm or not observable"),
    ("na", "N/A: service disabled or not probed"),
    ("none", "Not evaluated: host pending or unreachable"),
]
# hndl_exposure / tnfl_exposure label -> tier value
EXPOSURE_TIERS = {
    "none": CnsaTier.COMPLIANT.value,
    "low": CnsaTier.TRANSITION.value,
    "legacy_cnsa1": CnsaTier.LEGACY.value,
    "high": CnsaTier.EXPOSED.value,
    "unknown": CnsaTier.UNKNOWN.value,
    "not_applicable": CnsaTier.NOT_APPLICABLE.value,
}
# Matrix columns after "Device / Host".
PILLAR_COLUMNS: list[tuple[MatrixPillar, str]] = [
    (MatrixPillar.CNSA_APPROVAL, "CNSA Approval"),
    (MatrixPillar.SSH_KEX, "SSH Key Exchange"),
    (MatrixPillar.HTTPS_KEX, "HTTPS Key Exchange"),
    (MatrixPillar.IKE_KEX, "IPsec / IKE"),
    (MatrixPillar.HOST_KEY, "Host Key Size"),
    (MatrixPillar.CERT_KEY, "Certificate Key Size"),
]
PILLAR_TITLES = dict(PILLAR_COLUMNS)
_QUANTUM_VULNERABLE = {CnsaTier.LEGACY.value, CnsaTier.EXPOSED.value}
_NEEDS_WORK = {CnsaTier.EXPOSED, CnsaTier.LEGACY, CnsaTier.TRANSITION, CnsaTier.UNKNOWN}
_SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
_VENDOR_NAMES = {
    "cisco": "Cisco", "juniper": "Juniper", "paloalto": "Palo Alto", "fortinet": "Fortinet",
    "arista": "Arista", "linux": "Linux", "hpe": "HPE", "aruba": "Aruba", "dell": "Dell",
    "f5": "F5", "checkpoint": "Check Point", "huawei": "Huawei", "extreme": "Extreme",
    "nokia": "Nokia", "unidentified": "Unidentified",
}  # fmt: skip
_MAX_TAGS = 3
_MAX_STEPS = 12
_MAX_EVIDENCE = 4000
_MAX_TARGETS_SHOWN = 12
_EXPIRY_WARNING_DAYS = 30


def tier_presentation(value: str | None) -> tuple[str, str]:
    """(label, badge css class) for a tier value; used by the live progress stream."""
    label, slug, _ = TIERS.get(value or NOT_EVALUATED, (value or "", "unknown", 4))
    return label, f"t-{slug}"


# -- view model -------------------------------------------------------------------------


@dataclass(frozen=True)
class Badge:
    label: str
    slug: str  # css: t-<slug>
    rank: int
    title: str

    @classmethod
    def of(cls, tier: str | None, label: str | None = None) -> Badge:
        key = tier or NOT_EVALUATED
        name, slug, rank = TIERS.get(key, (key, "unknown", 4))
        return cls(label or name, slug, rank, key)


@dataclass(frozen=True)
class Cell:
    pillar: str
    badge: Badge
    algorithm: str | None  # the assessment that set the tier
    more: int  # other assessments, listed in the title
    title: str
    target: str  # drill-down element id the cell opens

    @property
    def symbol(self) -> str:
        return SYMBOLS.get(self.badge.slug, "?")


@dataclass(frozen=True)
class Step:
    text: str
    label: str
    vector: str | None
    action: str | None
    badge: Badge | None = None


@dataclass(frozen=True)
class PillarView:
    title: str
    badge: Badge
    items: list[tuple[str, Badge, str | None]]  # name, tier, note
    notes: list[str]
    source: str | None


@dataclass(frozen=True)
class CertificateView:
    cert: CertificateTelemetry
    expiry: str
    expiry_slug: str  # compliant, legacy (expiring soon), exposed (expired), na


@dataclass(frozen=True)
class FindingView:
    finding: ReportFinding
    evidence: str | None


@dataclass(frozen=True)
class ProvenanceView:
    """One part of an environment host: where it came from and how old it is."""

    label: str
    scan_id: int
    observed: str
    age: str


@dataclass(frozen=True)
class HostRow:
    ident: str
    host: ReportHost
    platform: list[str]
    cells: list[Cell]
    statuses: dict[str, str]  # pillar -> slug, for the filters
    hndl: Badge
    tnfl: Badge
    vectors: list[str]  # exposed vectors: "HNDL", "TNFL"
    search: str
    steps: list[Step]
    pillars: list[PillarView]
    telemetry: HostTelemetry | None
    certificates: list[CertificateView]
    findings: list[FindingView]
    cards: list[ProbeCard]
    transcripts: list[TranscriptView]
    ports: list[str]  # "tcp/22", "tcp/443", "udp/500"
    rescan_methods: list[str]
    # (label, tooltip) when the verdict rests on less than a device login, else None
    coverage_chip: tuple[str, str] | None = None
    # (chip label, tooltip): post-quantum supported but not what clients negotiate
    notices: list[tuple[str, str]] = field(default_factory=list)
    # Every classified choice (cipher suites, versions, key exchange), upgrades first.
    support: list[SupportView] = field(default_factory=list)
    # (slug, label, tooltip) of the host's worst support, None when nothing needs a fix.
    support_chips: list[tuple[str, str, str]] = field(default_factory=list)
    # Nothing was collected from the host: it is listed in the collapsed group at the end.
    silent: bool = False
    # Environments only: where each part of the host came from, newest first.
    provenance: list[ProvenanceView] = field(default_factory=list)
    # Environments only: the newest scan's error when that scan failed but older data is used.
    latest_error: str | None = None


@dataclass(frozen=True)
class Segment:
    label: str
    slug: str
    count: int
    pct: int
    dash: str  # stroke-dasharray on a pathLength=100 arc
    offset: str


@dataclass(frozen=True)
class VectorCard:
    count: int
    pct: int
    breakdown: list[tuple[str, int]]
    identified: int = 0  # hosts the share is taken of


@dataclass(frozen=True)
class CoverageRow:
    vendor: str
    counts: list[int]  # per level, in COVERAGE_ORDER
    total: int


@dataclass(frozen=True)
class CoverageCard:
    """Fleet view of how deeply hosts were assessed, per vendor."""

    levels: list[tuple[CoverageLevel, str, int]]  # level, label, hosts
    rows: list[CoverageRow]
    caveat: str | None  # set when some hosts rest on the wire alone or were not assessed


@dataclass(frozen=True)
class ReportView:
    report: ScanReport
    ident: str
    standard: str
    advisory_id: str
    targets: str
    posture: list[Segment]
    compliant_pct: int
    identified: int  # hosts that returned data; the silent ones are folded away
    cipher_posture: list[Segment]
    cipher_supported_pct: int  # enforced plus supported-not-enforced, of the identified hosts
    hndl: VectorCard
    tnfl: VectorCard
    isolation: list[ReportHost]
    rows: list[HostRow]
    pills: list[tuple[str, str, int]]  # filter value, label, hosts (CNSA approval)
    headline: Headline
    readiness: list[ReadinessCard]
    coverage: CoverageCard | None = None
    # Hosts that returned no data, collapsed into one line after the others.
    silent_count: int = 0
    silent_summary: str = ""
    columns: list[tuple[str, str]] = field(
        default_factory=lambda: [(p.value, t) for p, t in PILLAR_COLUMNS]
    )
    legend: list[tuple[str, str, str]] = field(
        default_factory=lambda: [(slug, SYMBOLS[slug], text) for slug, text in LEGEND]
    )
    generated: str = ""
    eval_standard: str = EvalStandard.CNSA_2_0.value
    # Set for an environment: its name, member scans and the data-sources view.
    environment: EnvironmentReport | None = None


def _age(days: int) -> str:
    if days <= 0:
        return "today"
    return f"{days} day" + ("" if days == 1 else "s") + " old"


def _time(value: datetime | None) -> str:
    if value is None:
        return "—"
    aware = value if value.tzinfo else value.replace(tzinfo=UTC)
    return aware.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _pct(count: int, total: int) -> int:
    return round(count * 100 / total) if total else 0


def _posture(counts: Mapping[str, int], total: int) -> list[Segment]:
    groups = [
        ("Compliant", "compliant", counts.get(CnsaTier.COMPLIANT.value, 0)),
        ("Transition", "transition", counts.get(CnsaTier.TRANSITION.value, 0)),
        ("Exposed", "exposed", sum(counts.get(t, 0) for t in _QUANTUM_VULNERABLE)),
    ]
    groups.append(("Unknown / N/A", "none", max(total - sum(g[2] for g in groups), 0)))
    return _segments(groups, total)


def _cipher_posture(hosts: list[ReportHost]) -> list[Segment]:
    """Identified hosts by what their ciphers allow: a compliant cipher enforced, accepted next
    to others (a configuration change), or not offered at all (needs an upgrade)."""
    counts = Counter(h.symmetric.support if h.symmetric else None for h in hosts)
    groups = [
        ("Enforced", "compliant", counts["enforced"]),
        ("Supported, not enforced", "transition", counts["configurable"]),
        ("Not supported", "exposed", counts["unsupported"]),
        ("Not assessed", "none", counts[None]),
    ]
    return _segments(groups, len(hosts))


def _segments(groups: list[tuple[str, str, int]], total: int) -> list[Segment]:
    segments, start = [], 0.0
    for label, slug, count in groups:
        share = count * 100 / total if total else 0.0
        segments.append(
            Segment(label, slug, count, _pct(count, total), f"{share:.3f} 100", f"{-start:.3f}")
        )
        start += share
    return segments


def _vector_card(
    report: ScanReport, count: int, pillars: list[MatrixPillar], identified: int
) -> VectorCard:
    """Exposed hosts as a share of the identified ones, not of every address in the subnet."""
    matrix = report.summary.matrix
    breakdown = [
        (PILLAR_TITLES[p], sum(matrix.get(p, {}).get(t, 0) for t in _QUANTUM_VULNERABLE))
        for p in pillars
    ]
    return VectorCard(count, _pct(count, identified), breakdown, identified)


def _platform(host: ReportHost) -> list[str]:
    badges = []
    vendor = _VENDOR_NAMES.get(host.vendor or "", (host.vendor or "").capitalize())
    platform = " ".join(p for p in (vendor, host.os_name) if p)
    if platform:
        badges.append(platform)
    inventory = host.inventory or {}
    role = inventory.get("role")
    if isinstance(role, str) and role:
        badges.append(role.replace("-", " ").title())
    telemetry = host.telemetry
    is_bmc = "redfish" in host.sources or (
        telemetry is not None and any(c.where.startswith("bmc") for c in telemetry.certificates)
    )
    if is_bmc and "Bmc" not in badges:
        badges.append("BMC")
    return badges


def _target(ident: str, pillar: MatrixPillar, cards: list[ProbeCard]) -> str:
    """Drill-down element a matrix cell opens: the probe card, else the rating basis."""
    anchor = MatrixPillar.SSH_KEX.value if pillar is MatrixPillar.HOST_KEY else pillar.value
    if pillar is MatrixPillar.CERT_KEY:
        return f"{ident}-certificates"
    if any(c.anchor == anchor for c in cards):
        return f"{ident}-{anchor}"
    return f"{ident}-basis"


def _cell(host: ReportHost, pillar: MatrixPillar, target: str) -> Cell:
    title = PILLAR_TITLES[pillar]
    if pillar is MatrixPillar.CNSA_APPROVAL:
        badge = Badge.of(host.cnsa_approval_status.value if host.cnsa_approval_status else None)
        return Cell(pillar.value, badge, None, 0, f"{title}: {badge.label}", target)
    detail = host.pillar_details.get(pillar)
    if detail is None:
        tier = host.matrix_pillars.get(pillar)
        if tier is None and pillar is MatrixPillar.IKE_KEX and host.cnsa_approval_status:
            badge = Badge.of(CnsaTier.NOT_APPLICABLE.value, "Not probed")
        else:
            badge = Badge.of(tier.value if tier else None)
        return Cell(pillar.value, badge, None, 0, f"{title}: {badge.label}", target)
    badge = Badge.of(detail.tier.value)
    lines = [f"{title}: {badge.label}"]
    for item in detail.assessments:
        lines.append(f"{item.name} — {TIERS[item.tier.value][0]}"
                     + (f": {item.note}" if item.note else ""))  # fmt: skip
    deciding = next((a for a in detail.assessments if a.tier is detail.tier), None)
    algorithm = None
    if deciding is not None:
        algorithm = (
            deciding.name.split(": ", 1)[-1] if pillar is MatrixPillar.CERT_KEY else deciding.name
        )
    more = max(len(detail.assessments) - (1 if algorithm else 0), 0)
    return Cell(pillar.value, badge, algorithm, more, "\n".join(lines), target)


def _steps(host: ReportHost, catalog: Catalog) -> list[Step]:
    advisory = catalog.advisory
    steps: list[Step] = []
    seen: set[str] = set()

    def add(step: Step) -> None:
        if step.text and step.text not in seen:
            seen.add(step.text)
            steps.append(step)

    if host.requires_isolation:
        stored = next((f for f in host.findings if f.finding_code == ISOLATION_CODE), None)
        if stored is not None:
            text, vector, action = (
                stored.remediation,
                stored.threat_vector,
                stored.csa_action_reference,
            )
        else:  # scans without eval_standard store no isolation finding
            containment = Containment(requires_isolation=True, reasons=host.isolation_reasons)
            draft = isolation_finding(containment, catalog)
            text, vector, action = (
                draft.recommendation,
                draft.threat_vector,
                draft.csa_action_reference,
            )
        add(Step(text or "", "Isolate", vector.value if vector else None, action,
                 Badge.of(CnsaTier.EXPOSED.value, "Immediate")))  # fmt: skip
    pillars = sorted(
        ((p, d) for p, d in host.pillar_details.items() if p is not MatrixPillar.CNSA_APPROVAL),
        key=lambda item: -TIERS[item[1].tier.value][2],
    )
    for pillar, detail in pillars:
        if detail.tier in _NEEDS_WORK and detail.remediation:
            tag = advisory.pillars[pillar]
            add(Step(detail.remediation, PILLAR_TITLES.get(pillar, pillar.value),
                     tag.threat_vector.value if tag.threat_vector else None,
                     advisory.reference(tag.action), Badge.of(detail.tier.value)))  # fmt: skip
    findings = sorted(host.findings, key=lambda f: -_SEVERITY_RANK.get(f.severity.value, 0))
    for finding in findings:
        # Per-pillar matrix findings repeat the pillar remediation above.
        duplicate = finding.matrix_pillar is not None and finding.finding_code is None
        if finding.remediation and finding.pqc_status is not PQCStatus.READY and not duplicate:
            add(Step(finding.remediation, finding.title,
                     finding.threat_vector.value if finding.threat_vector else None,
                     finding.csa_action_reference))  # fmt: skip
    return steps[:_MAX_STEPS]


def _certificates(telemetry: HostTelemetry | None, now: datetime) -> list[CertificateView]:
    if telemetry is None:
        return []
    certs = [t.certificate for t in telemetry.tls if t.certificate] + telemetry.certificates
    views = []
    for cert in certs:
        if cert.not_after is None:
            views.append(CertificateView(cert, "expiry unknown", "na"))
            continue
        expires = cert.not_after if cert.not_after.tzinfo else cert.not_after.replace(tzinfo=UTC)
        days = (expires - now).days
        if days < 0:
            views.append(CertificateView(cert, f"expired {-days} days ago", "exposed"))
        elif days <= _EXPIRY_WARNING_DAYS:
            views.append(CertificateView(cert, f"expires in {days} days", "legacy"))
        else:
            views.append(CertificateView(cert, f"expires in {days} days", "compliant"))
    return views


def _evidence(finding: ReportFinding) -> str | None:
    if finding.evidence is None:
        return None
    text = json.dumps(finding.evidence, indent=2, sort_keys=True, default=str)
    if len(text) > _MAX_EVIDENCE:
        text = text[:_MAX_EVIDENCE] + "\n… (truncated; see the JSON report)"
    return text


def _search_text(host: ReportHost, platform: list[str]) -> str:
    parts: list[str] = [
        host.address, host.hostname or "", host.vendor or "", host.model or "",
        host.os_name or "", host.os_version or "", host.error or "", *platform,
        *(a.name for d in host.pillar_details.values() for a in d.assessments),
        *host.ssh_kex_algorithms, *host.tls_probed_groups, *host.host_key_details,
        *host.cert_key_details, *host.ike_details, *host.isolation_reasons,
        *(f.title for f in host.findings), *(f.finding_code or "" for f in host.findings),
    ]  # fmt: skip
    if host.telemetry and host.telemetry.ssh:
        parts += [k.description for k in host.telemetry.ssh.host_keys]
        parts += [k.fingerprint or "" for k in host.telemetry.ssh.host_keys]
    return " ".join(p for p in parts if p).lower()


def _ports(telemetry: HostTelemetry | None) -> list[str]:
    if telemetry is None:
        return []
    ports = [f"tcp/{telemetry.ssh.port}"] if telemetry.ssh else []
    ports += [f"tcp/{t.port}" for t in telemetry.tls]
    if telemetry.ike is not None:
        ports.append(f"udp/{telemetry.ike.port}")
    return list(dict.fromkeys(ports))


def _rescan_methods(report: ScanReport) -> list[str]:
    """The scan's methods for one host; crawling and IPAM sync don't apply to a re-scan."""
    methods = [m for m in report.scan.discovery_methods or [] if m != "lldp_crawl"]
    return methods or list(DEFAULT_METHODS)


COVERAGE_ORDER: tuple[CoverageLevel, ...] = ("config", "rules", "wire", "none")


_SUPPORT_CHIPS = {
    "unsupported": (
        "Not supported",
        "No compliant option is accepted; configuration cannot fix this. Upgrade the software "
        "or firmware, or replace or isolate the device.",
    ),
    "configurable": (
        "Supported, not enforced",
        "A compliant option is accepted next to non-compliant ones; fix by configuration, "
        "no upgrade needed.",
    ),
}


_TOPIC_NAMES = (
    "key exchange",
    "versions",
    "cipher suites",
    "ciphers",
    "MACs",
    "encryption",
    "PRF",
    "integrity",
)


def _topic(label: str) -> str:
    """The short name of a support group: "TLS tcp/443 versions" -> "TLS versions"."""
    for name in _TOPIC_NAMES:
        if label.endswith(name):
            return f"TLS {name}" if name == "versions" else name
    return label


def _support_chips(views: list[SupportView]) -> list[tuple[str, str, str]]:
    """One chip per outcome the host has, naming what falls under it.

    A host can need both fixes at once (no post-quantum key exchange, but a compliant cipher
    next to weak ones), so the worst outcome must not hide the other.
    """
    chips = []
    for status in ("unsupported", "configurable"):
        topics = list(dict.fromkeys(_topic(v.label) for v in views if v.status == status))
        if topics:
            label, tip = _SUPPORT_CHIPS[status]
            chips.append((status, f"{label}: {', '.join(topics)}", tip))
    return chips


def _coverage_chip(host: ReportHost) -> tuple[str, str] | None:
    coverage = host.coverage
    if coverage is None or coverage.level == "config":
        return None
    return coverage.label, " ".join(coverage.gaps)


def _coverage_card(report: ScanReport) -> CoverageCard | None:
    summary = report.summary
    if not summary.coverage:
        return None
    levels = [(lv, COVERAGE_LABELS[lv], summary.coverage.get(lv, 0)) for lv in COVERAGE_ORDER]
    rows = [
        CoverageRow(
            _VENDOR_NAMES.get(vendor, vendor.capitalize()),
            [counts.get(lv, 0) for lv in COVERAGE_ORDER],
            sum(counts.values()),
        )
        for vendor, counts in sorted(
            summary.coverage_by_vendor.items(),
            key=lambda item: (item[0] == "unidentified", -sum(item[1].values()), item[0]),
        )
    ]
    shallow = summary.coverage.get("wire", 0) + summary.coverage.get("none", 0)
    caveat = (
        "Wire-graded hosts were assessed only from what they answer on the network; vendor "
        "rules and device configuration were not available for them. Open a host for the gaps."
        if shallow
        else None
    )
    return CoverageCard(levels, rows, caveat)


# Words that mean the host answered but refused us; those hosts stay in the main list.
_ANSWERED_WORDS = ("auth", "denied", "permission", "credential", "login")


def _silent(host: ReportHost) -> bool:
    """True when nothing was collected and the failure does not say the host answered us."""
    if host.telemetry is not None or host.pillar_details:
        return False
    error = (host.error or "").lower()
    if "no discovery method returned data" not in error:
        return False
    return not any(word in error for word in _ANSWERED_WORDS)


def _silent_summary(rows: list[HostRow]) -> str:
    """ "12 hosts returned no data (3 refused the connection: up, but nothing is listening)"."""
    refused = sum(1 for r in rows if "connection refused" in (r.host.error or "").lower())
    count = len(rows)
    text = f"{count} host{'s' if count != 1 else ''} returned no data"
    if refused:
        text += f" ({refused} refused every connection: up, but no SSH or TLS service)"
    return text


def _risk_order(row: HostRow) -> tuple[int, int, int, int, int, str]:
    """Hosts with data first, then worst first: CNSA tier, isolation needed, then address."""
    rank = row.cells[0].badge.rank
    version, number = 99, 0  # hostname targets sort after addresses
    try:
        address = ipaddress.ip_address(row.host.address)
        version, number = int(address.version), int(address)
    except ValueError:
        pass
    isolation = 0 if row.host.requires_isolation else 1
    return (1 if row.silent else 0, -rank, isolation, version, number, row.host.address)


def _row(
    host: ReportHost,
    index: int,
    prefix: str,
    catalog: Catalog,
    now: datetime,
    grader: Grader,
    rescan: list[str],
) -> HostRow:
    platform = _platform(host)
    ident = f"{prefix}-host-{index}"
    cards = probe_cards(host, grader)
    support = support_views(host, catalog)
    cells = [_cell(host, p, _target(ident, p, cards)) for p, _ in PILLAR_COLUMNS]
    hndl = Badge.of(EXPOSURE_TIERS.get(host.hndl_exposure or ""))
    tnfl = Badge.of(EXPOSURE_TIERS.get(host.tnfl_exposure or ""))
    vectors = [name for name, badge in (("HNDL", hndl), ("TNFL", tnfl))
               if badge.title in _QUANTUM_VULNERABLE]  # fmt: skip
    pillars = [
        PillarView(
            PILLAR_TITLES.get(p, p.value),
            Badge.of(d.tier.value),
            [(a.name, Badge.of(a.tier.value), a.note) for a in d.assessments],
            d.notes,
            d.source,
        )
        for p, _ in PILLAR_COLUMNS
        if (d := host.pillar_details.get(p)) is not None and p is not MatrixPillar.CNSA_APPROVAL
    ]
    provenance: list[ProvenanceView] = []
    latest_error: str | None = None
    if isinstance(host, EnvironmentHost):
        provenance = [
            ProvenanceView(
                PART_LABELS.get(part.component, part.component),
                part.scan_id,
                _time(part.observed_at),
                _age(part.age_days),
            )
            for part in host.provenance
        ]
        latest_error = host.latest_error
    return HostRow(
        ident=ident,
        provenance=provenance,
        latest_error=latest_error,
        host=host,
        platform=platform,
        cells=cells,
        statuses={c.pillar: c.badge.slug for c in cells},
        hndl=hndl,
        tnfl=tnfl,
        vectors=vectors,
        search=_search_text(host, platform),
        steps=_steps(host, catalog),
        pillars=pillars,
        telemetry=host.telemetry,
        certificates=_certificates(host.telemetry, now),
        findings=[FindingView(f, _evidence(f)) for f in host.findings],
        cards=cards,
        transcripts=transcripts(host.address, host.telemetry),
        ports=_ports(host.telemetry),
        rescan_methods=rescan,
        coverage_chip=_coverage_chip(host),
        support=support,
        support_chips=_support_chips(support),
        silent=_silent(host),
        notices=[
            ("PQ not preferred", f.description)
            for f in host.findings
            if f.finding_code == PREFERENCE_CODE
        ],
    )


def build_view(report: ScanReport, catalog: Catalog | None = None) -> ReportView:
    catalog = catalog or default_catalog()
    summary = report.summary
    environment = report if isinstance(report, EnvironmentReport) else None
    # Element ids must not collide when a scan and an environment are both on one page.
    prefix = f"e{environment.environment.id}" if environment else f"s{report.scan.id}"
    now = (
        report.generated_at
        if report.generated_at.tzinfo
        else report.generated_at.replace(tzinfo=UTC)
    )
    standard = scan_standard(report)
    grader = Grader(standard, catalog)
    rescan = _rescan_methods(report)
    rows = sorted(
        (_row(h, i, prefix, catalog, now, grader, rescan) for i, h in enumerate(report.hosts)),
        key=_risk_order,
    )
    silent_rows = [r for r in rows if r.silent]
    identified_hosts = [r.host for r in rows if not r.silent]
    identified = len(identified_hosts)
    cipher_posture = _cipher_posture(identified_hosts)
    cnsa = [r.statuses[MatrixPillar.CNSA_APPROVAL.value] for r in rows]
    readiness = readiness_cards(report, standard, identified_hosts)
    pills = [
        ("", "All", len(rows)),
        ("compliant", "Compliant", cnsa.count("compliant")),
        ("transition", "Transition", cnsa.count("transition")),
        ("exposed", "Exposed", cnsa.count("exposed") + cnsa.count("legacy")),
        ("isolation", "Isolation Needed", sum(1 for h in report.hosts if h.requires_isolation)),
    ]
    targets = report.scan.targets[:_MAX_TARGETS_SHOWN]
    more = len(report.scan.targets) - len(targets)
    # The gauge is taken of the identified hosts, like every other card; silent ones are
    # reported separately instead of counting as "unknown" in the share.
    posture = _posture(
        Counter(h.cnsa_approval_status.value for h in identified_hosts if h.cnsa_approval_status),
        identified,
    )
    return ReportView(
        report=report,
        ident=prefix,
        standard=standard_name(standard),
        advisory_id=catalog.advisory.id,
        targets=", ".join(targets) + (f" (+{more} more)" if more > 0 else ""),
        posture=posture,
        compliant_pct=posture[0].pct,
        identified=identified,
        cipher_posture=cipher_posture,
        cipher_supported_pct=_pct(cipher_posture[0].count + cipher_posture[1].count, identified),
        hndl=_vector_card(report, summary.hndl_exposed_hosts_count,
                          [MatrixPillar.HTTPS_KEX, MatrixPillar.SSH_KEX, MatrixPillar.IKE_KEX],
                          identified),
        tnfl=_vector_card(report, summary.tnfl_exposed_hosts_count,
                          [MatrixPillar.CERT_KEY, MatrixPillar.HOST_KEY], identified),
        isolation=[h for h in report.hosts if h.requires_isolation],
        rows=rows,
        pills=pills,
        headline=headline(report, readiness, standard, identified_hosts),
        readiness=readiness,
        coverage=_coverage_card(report),
        silent_count=len(silent_rows),
        silent_summary=_silent_summary(silent_rows) if silent_rows else "",
        generated=_time(report.generated_at),
        eval_standard=standard.value,
        environment=environment,
    )  # fmt: skip


# -- rendering ------------------------------------------------------------------------------


def render_report_fragment(report: ScanReport) -> str:
    """The report body for the dashboard (with re-scan actions); no scripts or styles.

    An environment has no single scan to re-scan from, so its hosts are read-only here.
    """
    return render("report_body.html", view=build_view(report), time=_time, tier=Badge.of,
                  rescan=not isinstance(report, EnvironmentReport), interactive=True)  # fmt: skip


def render_environment_manage(
    environment: EnvironmentOut, scans: list[ScanSummary], candidates: list[dict[str, Any]]
) -> str:
    """The screen that manages an environment: its details, its scans, and scans to add."""
    return render("environment_manage.html", environment=environment, scans=scans,
                  candidates=candidates, time=_time)  # fmt: skip


def csp_hash(source: str) -> str:
    digest = hashlib.sha256(source.encode("utf-8")).digest()
    return "'sha256-" + base64.b64encode(digest).decode("ascii") + "'"


@dataclass(frozen=True)
class HtmlDocument:
    html: str
    content_security_policy: str


def render_report_html(report: ScanReport) -> HtmlDocument:
    """Self-contained single-file report (works offline, from disk or the API)."""
    style = static_asset("netpqc.css")
    script = static_asset("report.js")
    logo = static_data_uri("logo.png", "image/png")
    policy = (
        "default-src 'none'; "
        f"style-src {csp_hash(style)}; script-src {csp_hash(script)}; "
        "img-src data:; base-uri 'none'; form-action 'none'"
    )
    html = render(
        "report.html",
        view=build_view(report),
        time=_time,
        tier=Badge.of,
        rescan=False,
        interactive=False,
        policy=policy,
        style=Markup(style),
        script=Markup(script),
        logo=logo,
    )
    return HtmlDocument(html=html, content_security_policy=policy)
