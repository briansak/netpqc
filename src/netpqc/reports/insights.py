"""Fleet and host insights for the HTML report.

* Protocol readiness: per protocol (SSH, HTTPS, IPsec), how many hosts offer an
  NIST ML-KEM key exchange, only a pre-standard post-quantum one (sntrup761,
  Kyber drafts), only classical ones, or were not checked.
* The headline: how many rated hosts offer algorithms outside the standard.
* Protocol cards: every algorithm a probe saw, graded on its own against the
  scan's standard with the same catalog the evaluator uses.
* Evidence transcripts: the probe exchanges, formatted for display and copying.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime

from netpqc.api.schemas import (
    NOT_EVALUATED,
    HostTelemetry,
    IkeTelemetry,
    ReportHost,
    ReportPillar,
    ScanReport,
    SshTelemetry,
    TlsTelemetry,
)
from netpqc.core.observations import CHAIN_STATUS_LABELS, ProbeStep
from netpqc.db.models import CnsaTier, EvalStandard, MatrixPillar, PQCStatus
from netpqc.evaluators.cnsa2 import rate_certificate_key
from netpqc.evaluators.support import (
    SUPPORT_FIX,
    SUPPORT_LABELS,
    Support,
    SupportGroup,
    describe_group,
)
from netpqc.evaluators.trust_notices import CHROME_P256_CODE, CHROME_P256_NOTICE
from netpqc.standards import Catalog, default_catalog
from netpqc.standards.catalog import Rating

# readiness slug -> label; also the donut and legend order
READINESS: list[tuple[str, str]] = [
    ("mlkem", "ML-KEM"),
    ("prestandard", "Pre-standard PQ"),
    ("classical", "Classical only"),
    ("unchecked", "Not checked"),
]
_PQ_KINDS = {"pqc", "hybrid"}
_UNCHECKED_TIERS = {CnsaTier.UNKNOWN, CnsaTier.NOT_APPLICABLE}
_RATED = {CnsaTier.COMPLIANT, CnsaTier.TRANSITION, CnsaTier.LEGACY, CnsaTier.EXPOSED}
_PROTOCOLS: list[tuple[MatrixPillar, str, str]] = [
    (MatrixPillar.SSH_KEX, "SSH", "SSH servers"),
    (MatrixPillar.HTTPS_KEX, "HTTPS", "HTTPS endpoints"),
    (MatrixPillar.IKE_KEX, "IPsec / IKE", "IKE responders"),
]
# tier -> (label under CNSA 2.0, label under NIST PQC, css slug of the tier badges)
_GRADE_LABELS: dict[CnsaTier, tuple[str, str, str]] = {
    CnsaTier.COMPLIANT: ("CNSA 2.0", "NIST PQC", "compliant"),
    CnsaTier.TRANSITION: ("PQ transition", "PQ hybrid", "transition"),
    CnsaTier.LEGACY: ("CNSA 1.0", "classical", "legacy"),
    CnsaTier.EXPOSED: ("not approved", "not approved", "exposed"),
    CnsaTier.UNKNOWN: ("unrated", "unrated", "unknown"),
    CnsaTier.NOT_APPLICABLE: ("n/a", "n/a", "na"),
}
_MAX_GRADED = 48  # per algorithm group


def standard_name(standard: EvalStandard) -> str:
    return "NIST PQC" if standard is EvalStandard.NIST_PQC else "CNSA 2.0"


def scan_standard(report: ScanReport) -> EvalStandard:
    return report.scan.eval_standard or EvalStandard.CNSA_2_0


def _pct(count: int, total: int) -> int:
    return round(count * 100 / total) if total else 0


# -- protocol readiness ---------------------------------------------------------------------


def readiness(detail: ReportPillar | None) -> str:
    """Readiness slug of one host for one key exchange pillar."""
    if detail is None or detail.tier in _UNCHECKED_TIERS or not detail.assessments:
        return "unchecked"
    kinds = {a.kind for a in detail.assessments}
    if kinds & _PQ_KINDS:
        return "mlkem"
    if "pre-standard" in kinds:
        return "prestandard"
    return "classical"


@dataclass(frozen=True)
class Arc:
    label: str
    slug: str
    count: int
    pct: int
    dash: str  # stroke-dasharray on a pathLength=100 circle
    offset: str


@dataclass(frozen=True)
class Stat:
    label: str
    count: int
    total: int

    @property
    def pct(self) -> int:
        return _pct(self.count, self.total)


@dataclass(frozen=True)
class ReadinessCard:
    protocol: str
    pillar: str
    servers: str  # "SSH servers"
    hosts: int
    checked: int
    classical: int
    approved_only: int
    arcs: list[Arc]
    stats: list[Stat]


def _arcs(counts: dict[str, int], total: int) -> list[Arc]:
    arcs, start = [], 0.0
    for slug, label in READINESS:
        share = counts[slug] * 100 / total if total else 0.0
        arcs.append(
            Arc(label, slug, counts[slug], _pct(counts[slug], total),
                f"{share:.3f} 100", f"{-start:.3f}")
        )  # fmt: skip
        start += share
    return arcs


def readiness_cards(
    report: ScanReport, standard: EvalStandard, hosts: list[ReportHost] | None = None
) -> list[ReadinessCard]:
    """One card per protocol; IPsec only when some host was IKE probed.

    ``hosts`` limits the cards to the identified hosts (those that returned data), so
    addresses nothing answered on do not fill the "not checked" share. Default: every host.
    """
    name = standard_name(standard)
    cards = []
    for pillar, protocol, servers in _PROTOCOLS:
        details = [h.pillar_details.get(pillar) for h in (report.hosts if hosts is None else hosts)]
        counts = {slug: 0 for slug, _ in READINESS}
        for detail in details:
            counts[readiness(detail)] += 1
        checked = len(details) - counts["unchecked"]
        if pillar is MatrixPillar.IKE_KEX and checked == 0:
            continue
        rated = [d for d in details if d is not None and readiness(d) != "unchecked"]
        pq = counts["mlkem"] + counts["prestandard"]
        no_approved = sum(
            1 for d in rated if all(a.tier is not CnsaTier.COMPLIANT for a in d.assessments)
        )
        approved_only = sum(1 for d in rated if d.tier is CnsaTier.COMPLIANT)
        cards.append(
            ReadinessCard(
                protocol=protocol,
                pillar=pillar.value,
                servers=servers,
                hosts=len(details),
                checked=checked,
                classical=counts["classical"],
                approved_only=approved_only,
                arcs=_arcs(counts, len(details)),
                stats=[
                    Stat("Post-quantum key exchange offered", pq, checked),
                    Stat("of which NIST ML-KEM", counts["mlkem"], checked),
                    Stat(f"No {name} key exchange offered", no_approved, checked),
                    Stat(f"Only {name} key exchange offered", approved_only, checked),
                ],
            )
        )
    return cards


# -- headline -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Headline:
    outside: int
    rated: int
    unrated: int
    slug: str  # exposed, compliant, none
    sentence: str
    narrative: list[str]


def _chrome_p256_lines(hosts: Sequence[ReportHost]) -> list[str]:
    """One line when hosts serve a chain with a P-256 CA key (Chrome's announced block)."""
    notice = default_catalog().trust_notices.get(CHROME_P256_NOTICE)
    if notice is None:
        return []
    certain = likely = 0
    for host in hosts:
        found = [f for f in host.findings if f.finding_code == CHROME_P256_CODE]
        if found:
            if any(f.pqc_status is PQCStatus.VULNERABLE for f in found):
                certain += 1
            else:
                likely += 1
    if not certain + likely:
        return []
    total = certain + likely
    date = f"{notice.effective:%B} {notice.effective.day}, {notice.effective.year}"
    line = (
        f"{total} host{'s' if total != 1 else ''} serve{'' if total != 1 else 's'} a certificate "
        f"chain with an ECDSA P-256 CA key, which Chrome plans to block from {date} "
        "if it leads to a publicly trusted root"
    )
    if likely:
        line += f" ({likely} only probable: the issuing CA was not sent)"
    return [line + "."]


def headline(
    report: ScanReport,
    cards: list[ReadinessCard],
    standard: EvalStandard,
    hosts: Sequence[ReportHost] | None = None,
) -> Headline:
    """The top sentence. ``hosts`` limits the counts to the identified hosts (those that
    returned data): a silent address is neither rated nor "not rated", it is just empty."""
    name = standard_name(standard)
    tiers = [h.cnsa_approval_status for h in (report.hosts if hosts is None else hosts)]
    rated = sum(1 for t in tiers if t in _RATED)
    outside = sum(1 for t in tiers if t in _RATED and t is not CnsaTier.COMPLIANT)
    unrated = len(tiers) - rated
    if rated == 0:
        sentence = "No host has been rated yet"
        slug = "none"
    else:
        noun = "host offers" if rated == 1 and outside == 1 else "hosts offer"
        sentence = f"{outside} of {rated} {noun} algorithms outside {name}"
        slug = "exposed" if outside else "compliant"
    narrative = []
    checked = [c for c in cards if c.checked]
    if checked:
        classical = ", ".join(f"{c.classical} of {c.checked} {c.servers}" for c in checked)
        narrative.append(
            f"Only classical key exchange (harvest now, decrypt later exposure): {classical}."
        )
        approved = ", ".join(f"{c.approved_only} of {c.checked} {c.servers}" for c in checked)
        narrative.append(f"Offering only {name} key exchange: {approved}.")
    isolation = sum(1 for h in report.hosts if h.requires_isolation)
    if isolation:
        narrative.append(
            f"{isolation} host{'s' if isolation != 1 else ''} cannot be upgraded and "
            "should be isolated (CSA Action 6)."
        )
    narrative += _chrome_p256_lines(report.hosts if hosts is None else hosts)
    if unrated:
        narrative.append(
            f"{unrated} host{'s' if unrated != 1 else ''} not rated "
            "(unreachable, unknown algorithms or not evaluated yet)."
        )
    return Headline(outside, rated, unrated, slug, sentence, narrative)


# -- graded algorithms --------------------------------------------------------------------


@dataclass(frozen=True)
class Grade:
    name: str
    label: str
    slug: str
    note: str | None = None


@dataclass(frozen=True)
class AlgorithmGroup:
    title: str
    grades: list[Grade]


@dataclass(frozen=True)
class HostKeyView:
    description: str
    fingerprint: str | None
    grade: Grade | None


@dataclass(frozen=True)
class SupportView:
    """One choice an endpoint offers, for the report: what it accepts and which fix applies."""

    label: str  # "TLS tcp/443 cipher suites"
    status: Support
    chip: str  # "Supported, not enforced"
    fix: str  # "configuration" or "upgrade or replace"
    compliant: list[str]
    non_compliant: list[str]
    text: str | None  # the remediation for this group; None when enforced


def _support_view(group: SupportGroup, catalog: Catalog) -> SupportView:
    return SupportView(
        label=group.label,
        status=group.status,
        chip=SUPPORT_LABELS[group.status],
        fix=SUPPORT_FIX[group.status],
        compliant=group.compliant,
        non_compliant=group.non_compliant,
        text=describe_group(group, catalog),
    )


def support_views(host: ReportHost, catalog: Catalog) -> list[SupportView]:
    """Every classified choice of the host once, the ones needing an upgrade first."""
    pillars = [
        *(d for p, d in host.pillar_details.items() if p is not MatrixPillar.CNSA_APPROVAL),
        *([host.symmetric] if host.symmetric else []),
    ]
    seen: dict[str, SupportGroup] = {}
    for pillar in pillars:
        for group in pillar.support_groups:
            seen.setdefault(group.label, group)
    order = {"unsupported": 0, "configurable": 1, "enforced": 2}
    groups = sorted(seen.values(), key=lambda g: order[g.status])
    return [_support_view(g, catalog) for g in groups]


@dataclass(frozen=True)
class ProbeCard:
    anchor: str  # pillar the card explains (cells link to it)
    title: str  # "SSH · tcp/22"
    tier: str  # pillar tier value
    summary: str  # "Key exchange: classical only"
    facts: list[tuple[str, str]]
    host_keys: list[HostKeyView]
    groups: list[AlgorithmGroup]
    notes: list[str]
    # The support groups of this endpoint (cipher suites, versions, key exchange).
    supports: list[SupportView] = field(default_factory=list)


@dataclass(frozen=True)
class Grader:
    standard: EvalStandard
    catalog: Catalog

    def grade(self, rating: Rating | None, name: str) -> Grade | None:
        if rating is None:
            return None  # signalling pseudo-algorithm (ext-info-s, kex-strict, ...)
        cnsa, nist, slug = _GRADE_LABELS[rating.tier]
        label = nist if self.standard is EvalStandard.NIST_PQC else cnsa
        return Grade(name, label, slug, rating.note)

    def group(
        self, title: str, names: Iterable[str], rate: Callable[[str, EvalStandard], Rating | None]
    ) -> AlgorithmGroup | None:
        grades = []
        for name in list(names)[:_MAX_GRADED]:
            grade = self.grade(rate(name, self.standard), name)
            if grade is not None:
                grades.append(grade)
        return AlgorithmGroup(title, grades) if grades else None


def _summary(label: str, detail: ReportPillar | None) -> str:
    return {
        "mlkem": f"{label}: NIST ML-KEM offered",
        "prestandard": f"{label}: pre-standard post-quantum only",
        "classical": f"{label}: classical only",
        "unchecked": f"{label}: not rated",
    }[readiness(detail)]


def _groups(*groups: AlgorithmGroup | None) -> list[AlgorithmGroup]:
    return [g for g in groups if g is not None]


def _ssh_card(host: ReportHost, ssh: SshTelemetry, grader: Grader) -> ProbeCard:
    detail = host.pillar_details.get(MatrixPillar.SSH_KEX)
    host_key_pillar = host.pillar_details.get(MatrixPillar.HOST_KEY)
    catalog = grader.catalog
    keys = [
        HostKeyView(
            key.description,
            key.fingerprint,
            grader.grade(
                _host_key_rating(key.algorithm, host_key_pillar, catalog, grader.standard),
                key.algorithm,
            ),
        )
        for key in ssh.host_keys
    ]
    ciphers = list(dict.fromkeys(ssh.encryption_algorithms))
    return ProbeCard(
        anchor=MatrixPillar.SSH_KEX.value,
        title=f"SSH · tcp/{ssh.port}",
        tier=(detail.tier.value if detail else NOT_EVALUATED),
        summary=_summary("Key exchange", detail),
        facts=[("Banner", ssh.banner)] if ssh.banner else [],
        host_keys=keys,
        groups=_groups(
            grader.group("Key exchange", ssh.kex_algorithms, catalog.rate_ssh_kex),
            grader.group(
                "Host key algorithms",
                ssh.host_key_algorithms,
                lambda name, std: _host_key_rating(name, host_key_pillar, catalog, std),
            ),
            grader.group("Ciphers", ciphers, catalog.rate_symmetric),
            grader.group("MACs", ssh.mac_algorithms, catalog.rate_symmetric),
        ),
        notes=ssh.notes,
    )


def _host_key_rating(
    name: str, pillar: ReportPillar | None, catalog: Catalog, standard: EvalStandard
) -> Rating | None:
    """The pillar's rating (it knows the key sizes), else the catalog's by algorithm."""
    for assessment in pillar.assessments if pillar else []:
        if assessment.name.split(" ", 1)[0] == name:
            return Rating(name=name, tier=assessment.tier, note=assessment.note)
    spec = catalog.ssh_host_keys.get(name)
    if spec is None:
        return Rating(name=name, tier=CnsaTier.UNKNOWN, note="Unrecognized host key algorithm")
    if spec.key == "rsa":
        return Rating(name=name, tier=CnsaTier.UNKNOWN, note="RSA key size not observed")
    return catalog.rate_public_key(spec.key, None, standard, name)


def _suite_groups(tls: TlsTelemetry, grader: Grader) -> list[AlgorithmGroup | None]:
    """Every accepted cipher suite per version; the negotiated one for older scans."""
    if tls.cipher_suites:
        return [
            grader.group(
                f"Cipher suites accepted, {version}", suites, grader.catalog.rate_symmetric
            )
            for version, suites in tls.cipher_suites.items()
        ]
    names = [tls.negotiated_cipher] if tls.negotiated_cipher else []
    return [grader.group("Negotiated cipher", names, grader.catalog.rate_symmetric)]


def _chain_group(tls: TlsTelemetry, grader: Grader) -> AlgorithmGroup | None:
    """The certificates the server sent, each graded on its key and signature."""
    grades = []
    for cert in tls.chain:
        rating = rate_certificate_key(
            key_algorithm=cert.key_algorithm,
            curve=cert.curve,
            key_bits=cert.key_bits,
            signature_algorithm=cert.signature_algorithm,
            signature_hash=cert.signature_hash,
            standard=grader.standard,
            catalog=grader.catalog,
            check_signature=cert.role != "root",
        )
        subject = (cert.subject or "unknown subject")[:80]
        name = f"{cert.role.capitalize()}: {subject}: {cert.public_key}"
        if cert.role != "root" and cert.signature_algorithm:
            name += f", signed {cert.signature_algorithm}"
        grade = grader.grade(rating, name)
        if grade is not None:
            grades.append(grade)
    return AlgorithmGroup("Certificate chain as sent", grades) if grades else None


def _tls_card(host: ReportHost, tls: TlsTelemetry, grader: Grader) -> ProbeCard:
    detail = host.pillar_details.get(MatrixPillar.HTTPS_KEX)
    catalog = grader.catalog
    facts = []
    if tls.server_name:
        facts.append(("Server name", tls.server_name))
    facts.append(("Groups tested", str(tls.groups_tested)))
    if tls.certificate is not None:
        facts.append(("Certificate", f"{tls.certificate.public_key}, chain of {tls.chain_length}"))
    if tls.chain_status in CHAIN_STATUS_LABELS:
        facts.append(("Chain", CHAIN_STATUS_LABELS[tls.chain_status]))
    return ProbeCard(
        anchor=MatrixPillar.HTTPS_KEX.value,
        title=f"TLS · tcp/{tls.port}",
        tier=(detail.tier.value if detail else NOT_EVALUATED),
        summary=_summary("Key exchange", detail),
        facts=facts,
        host_keys=[],
        groups=_groups(
            grader.group("Protocol versions", tls.versions, catalog.rate_tls_version),
            grader.group("Key exchange groups accepted", tls.groups, catalog.rate_tls_group),
            *_suite_groups(tls, grader),
            _chain_group(tls, grader),
        ),
        notes=tls.notes,
    )


def _ike_card(host: ReportHost, ike: IkeTelemetry, grader: Grader) -> ProbeCard:
    detail = host.pillar_details.get(MatrixPillar.IKE_KEX)
    catalog = grader.catalog
    facts = [
        (label, value)
        for label, value in (
            ("Version", ike.ike_version),
            ("Selected", ike.selected),
            ("Vendor", ike.vendor),
        )
        if value
    ]
    if ike.additional_key_exchange_required is not None:
        facts.append(("ML-KEM", "required" if ike.additional_key_exchange_required else "optional"))
    return ProbeCard(
        anchor=MatrixPillar.IKE_KEX.value,
        title=f"IKE · udp/{ike.port}",
        tier=(detail.tier.value if detail else NOT_EVALUATED),
        summary=_summary("Key exchange", detail),
        facts=facts,
        host_keys=[],
        groups=_groups(
            grader.group("Key exchange groups", ike.accepted_groups, catalog.rate_ike_group),
            grader.group(
                "Additional key exchanges (RFC 9370)",
                ike.additional_key_exchanges,
                catalog.rate_ike_group,
            ),
            grader.group("Encryption", ike.accepted_encryption, catalog.rate_ike_transform),
            grader.group("PRF", ike.accepted_prf, catalog.rate_ike_transform),
            grader.group("Integrity", ike.accepted_integrity, catalog.rate_ike_transform),
        ),
        notes=ike.notes,
    )


def probe_cards(host: ReportHost, grader: Grader) -> list[ProbeCard]:
    telemetry = host.telemetry
    if telemetry is None:
        return []
    views = support_views(host, grader.catalog)

    def attach(card: ProbeCard, *prefixes: str) -> ProbeCard:
        return replace(card, supports=[v for v in views if v.label.startswith(prefixes)])

    cards = []
    if telemetry.ssh is not None:
        cards.append(attach(_ssh_card(host, telemetry.ssh, grader), "SSH"))
    cards += [
        attach(_tls_card(host, t, grader), f"TLS tcp/{t.port} ", f"TLS tcp/{t.port}:")
        for t in telemetry.tls
    ]
    if telemetry.ike is not None:
        cards.append(attach(_ike_card(host, telemetry.ike, grader), "IKE"))
    return cards


# -- evidence transcripts -------------------------------------------------------------------


@dataclass(frozen=True)
class StepView:
    time: str  # "14:03:07.412"
    title: str
    sent: str | None
    received: str | None
    outcome: str


@dataclass(frozen=True)
class TranscriptView:
    title: str  # "SSH tcp/22"
    started: str  # "2026-12-09 14:03:07 UTC"
    steps: list[StepView]
    text: str  # plain text for "Copy transcript"


def _utc(value: datetime) -> datetime:
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).astimezone(UTC)


def _transcript(title: str, address: str, steps: list[ProbeStep]) -> TranscriptView | None:
    if not steps:
        return None
    views = [
        StepView(_utc(s.at).strftime("%H:%M:%S.%f")[:-3], s.title, s.sent, s.received, s.outcome)
        for s in steps
    ]
    started = _utc(steps[0].at).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [f"# NetPQC {title} transcript for {address}, started {started}"]
    for view in views:
        lines.append(f"[{view.time}] {view.title} ({view.outcome})")
        for prefix, text in (("> ", view.sent), ("< ", view.received)):
            lines += [prefix + line for line in (text or "").splitlines()]
    return TranscriptView(title, started, views, "\n".join(lines) + "\n")


def transcripts(address: str, telemetry: HostTelemetry | None) -> list[TranscriptView]:
    if telemetry is None:
        return []
    found = []
    if telemetry.ssh is not None:
        found.append(_transcript(f"SSH tcp/{telemetry.ssh.port}", address,
                                 telemetry.ssh.transcript))  # fmt: skip
    found += [_transcript(f"TLS tcp/{t.port}", address, t.transcript) for t in telemetry.tls]
    if telemetry.ike is not None:
        found.append(_transcript(f"IKE udp/{telemetry.ike.port}", address,
                                 telemetry.ike.transcript))  # fmt: skip
    return [t for t in found if t is not None]
