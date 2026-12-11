"""Chrome's announced block of P-256 CA keys: a dated finding that never changes a tier."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from certgen import make_chain
from csa_fleet import FleetSource
from netpqc.api.schemas import ReportFinding, ScanReport
from netpqc.collectors.base import PlatformInfo
from netpqc.core.observations import SOURCE_TLS_PROBE, CertificateInfo, TlsProbeResult
from netpqc.db.models import EvalStandard, FindingCategory, MatrixPillar, PQCStatus, Severity
from netpqc.discovery.certs import parse_certificate
from netpqc.evaluators import HostSnapshot
from netpqc.evaluators.cnsa2 import evaluate_matrix
from netpqc.evaluators.trust_notices import CHROME_P256_CODE
from netpqc.reports.insights import headline
from netpqc.standards import default_catalog


def _cert(
    subject: str,
    *,
    kind: str = "p384",
    signed_with: str = "ecdsa-with-SHA384",
    self_signed: bool = False,
    is_ca: bool = False,
) -> CertificateInfo:
    algorithm, curve, bits = {
        "p256": ("ec", "secp256r1", None),
        "p384": ("ec", "secp384r1", None),
        "rsa3072": ("rsa", None, 3072),
    }[kind]
    return CertificateInfo(
        subject=subject,
        serial_number=f"{abs(hash(subject)) % 10**8:x}",
        issuer=subject if self_signed else "Some CA",
        public_key_algorithm=algorithm,
        curve=curve,
        key_bits=bits,
        signature_algorithm=signed_with,
        signature_hash="sha256" if signed_with.endswith("SHA256") else "sha384",
        self_signed=self_signed,
        is_ca=is_ca,
    )


def _evaluate(
    chain: list[CertificateInfo],
    status: str,
    *,
    standard: EvalStandard = EvalStandard.CNSA_2_0,
    port: int = 443,
):  # type: ignore[no-untyped-def]
    probe = TlsProbeResult(
        port=port,
        versions=["TLSv1.3"],
        certificate=chain[0],
        chain=chain,
        chain_status=status,  # type: ignore[arg-type]
    )
    snapshot = HostSnapshot(
        platform=PlatformInfo(vendor="unknown"),
        tls_probes=[probe],
        sources={"tls": SOURCE_TLS_PROBE},
    )
    return evaluate_matrix(snapshot, standard)


def _chrome(evaluation):  # type: ignore[no-untyped-def]
    return [f for f in evaluation.findings if f.finding_code == CHROME_P256_CODE]


LEAF_P384 = _cert("www.example.test")
LEAF_P256_BY_P256 = _cert("www.example.test", kind="p256", signed_with="ecdsa-with-SHA256")
P256_CA = _cert("Issuing CA", kind="p256", is_ca=True)
P384_CA = _cert("Issuing CA", is_ca=True)


def test_a_p256_intermediate_is_certain_and_high() -> None:
    evaluation = _evaluate([LEAF_P384, P256_CA], "partial")
    (finding,) = _chrome(evaluation)
    assert finding.pqc_status is PQCStatus.VULNERABLE
    assert finding.category is FindingCategory.TRANSPORT
    assert finding.matrix_pillar is MatrixPillar.CERT_KEY
    assert "has an ECDSA P-256 CA key" in finding.title and "2027-03-15" in finding.title
    assert finding.evidence is not None
    assert finding.evidence["confidence"] == "certain"
    assert finding.evidence["cas"] == ["Issuing CA"]
    assert finding.evidence["effective"] == "2027-03-15"
    assert any("blog.google" in s for s in finding.evidence["sources"])
    assert finding.threat_vector.value == "TNFL"  # tagged like the other certificate findings
    # The caveat is part of the text, not a footnote.
    assert "private PKI" in finding.description
    assert "tcp/443" in (finding.recommendation or "")
    assert "Renewing from the same P-256 CA does not fix this" in (finding.recommendation or "")


def test_a_p256_root_that_was_sent_counts_too() -> None:
    root = _cert("Root CA", kind="p256", self_signed=True, is_ca=True)
    (finding,) = _chrome(_evaluate([LEAF_P384, P384_CA, root], "complete"))
    assert finding.evidence is not None
    assert finding.evidence["cas"] == ["Root CA"]


@pytest.mark.parametrize("ca_kind", ["p384", "rsa3072"])
def test_p384_and_rsa_3072_cas_are_clean(ca_kind: str) -> None:
    ca = _cert("Issuing CA", kind=ca_kind, is_ca=True)
    root = _cert("Root CA", kind=ca_kind, self_signed=True, is_ca=True)
    assert _chrome(_evaluate([LEAF_P384, ca, root], "complete")) == []


def test_a_p256_leaf_alone_is_not_a_finding() -> None:
    leaf = _cert("www.example.test", kind="p256")
    root = _cert("Root CA", self_signed=True, is_ca=True)
    assert _chrome(_evaluate([leaf, P384_CA, root], "complete")) == []


def test_a_self_signed_certificate_is_not_a_finding() -> None:
    cert = _cert("device", kind="p256", signed_with="ecdsa-with-SHA256", self_signed=True)
    assert _chrome(_evaluate([cert], "self_signed")) == []


def test_a_leaf_signed_with_ecdsa_sha256_and_no_ca_sent_is_likely() -> None:
    evaluation = _evaluate([LEAF_P256_BY_P256], "leaf_only")
    (finding,) = _chrome(evaluation)
    assert finding.pqc_status is PQCStatus.UPGRADABLE
    assert "may have an ECDSA P-256 CA key" in finding.title
    assert finding.evidence is not None and finding.evidence["confidence"] == "likely"
    assert finding.evidence["cas"] == ["Some CA"]


def test_a_missing_ca_with_another_signature_is_not_guessed_at() -> None:
    for signed_with in ("ecdsa-with-SHA384", "sha256WithRSAEncryption"):
        leaf = _cert("www.example.test", signed_with=signed_with)
        assert _chrome(_evaluate([leaf], "leaf_only")) == []


def test_one_finding_per_host_even_with_several_listeners() -> None:
    probes = [
        TlsProbeResult(
            port=port,
            versions=["TLSv1.3"],
            certificate=LEAF_P384,
            chain=[LEAF_P384, P256_CA],
            chain_status="partial",
        )
        for port in (443, 8443)
    ]
    snapshot = HostSnapshot(
        platform=PlatformInfo(vendor="unknown"),
        tls_probes=probes,
        sources={"tls": SOURCE_TLS_PROBE},
    )
    (finding,) = _chrome(evaluate_matrix(snapshot, EvalStandard.CNSA_2_0))
    assert finding.evidence is not None
    assert [x["listener"] for x in finding.evidence["listeners"]] == ["tcp/443", "tcp/8443"]
    assert "tcp/443, tcp/8443" in (finding.recommendation or "")


def test_the_finding_adds_no_tier_effect_of_its_own(monkeypatch: pytest.MonkeyPatch) -> None:
    """The existing chain rating already lowers a P-256 CA (see docs/discovery.md); the
    dated finding must not lower anything further."""
    pillar = MatrixPillar.CERT_KEY
    with_notice = _evaluate([LEAF_P384, P256_CA], "partial")
    monkeypatch.setattr("netpqc.evaluators.cnsa2.chrome_p256_hits", lambda _snapshot: [])
    without = _evaluate([LEAF_P384, P256_CA], "partial")
    assert _chrome(without) == []
    for p in (pillar, MatrixPillar.CNSA_APPROVAL):
        assert with_notice.matrix.pillars[p].tier is without.matrix.pillars[p].tier
    notes = with_notice.matrix.pillars[pillar].notes
    assert any("P-256 CA key" in n and "2027-03-15" in n for n in notes)
    assert (
        len(with_notice.matrix.pillars[pillar].notes)
        == len(without.matrix.pillars[pillar].notes) + 1
    )


def test_it_applies_under_both_standards() -> None:
    for standard in EvalStandard:
        assert len(_chrome(_evaluate([LEAF_P384, P256_CA], "partial", standard=standard))) == 1


def test_a_real_certificate_chain_is_detected_end_to_end() -> None:
    chain = make_chain(leaf="p384", intermediate="p256", root="p384", send_root=False)
    parsed = [parse_certificate(der) for der in chain]
    assert all(c is not None for c in parsed)
    certs = [c for c in parsed if c is not None]
    (finding,) = _chrome(_evaluate(certs, "partial"))
    assert finding.evidence is not None and finding.evidence["confidence"] == "certain"
    clean = make_chain(leaf="p384", intermediate="p384", root="p384", send_root=False)
    certs = [c for c in (parse_certificate(der) for der in clean) if c is not None]
    assert _chrome(_evaluate(certs, "partial")) == []


def test_the_notice_is_catalog_data_with_a_date_and_sources() -> None:
    notice = default_catalog().trust_notices["chrome_p256_ca"]
    assert notice.effective.isoformat() == "2027-03-15"
    assert len(notice.sources) >= 2 and all(s.startswith("https://") for s in notice.sources)
    assert "private PKI" in notice.summary and "{listeners}" in notice.remediation


# -- the report -----------------------------------------------------------------------------


@pytest.fixture()
def report(client: TestClient) -> ScanReport:
    client.app.state.snapshot_source = FleetSource()  # type: ignore[attr-defined]
    created = client.post(
        "/scan", json={"targets": ["10.0.0.1", "10.0.0.2", "10.0.0.3"], "eval_standard": "CNSA_2_0"}
    )
    scan_id = created.json()["scan_id"]
    return ScanReport.model_validate(client.get(f"/scans/{scan_id}/report").json())


def _finding(status: PQCStatus) -> ReportFinding:
    return ReportFinding(
        category=FindingCategory.TRANSPORT,
        protocol="tls",
        pqc_status=status,
        severity=Severity.HIGH if status is PQCStatus.VULNERABLE else Severity.MEDIUM,
        title="Certificate chain has an ECDSA P-256 CA key",
        description="",
        algorithm=None,
        remediation=None,
        evidence=None,
        finding_code=CHROME_P256_CODE,
    )


def test_the_headline_counts_affected_hosts_and_hedges_the_probable_ones(
    report: ScanReport,
) -> None:
    plain = headline(report, [], EvalStandard.CNSA_2_0)
    assert not any("P-256" in line for line in plain.narrative)
    hosts = [
        report.hosts[0].model_copy(update={"findings": [_finding(PQCStatus.VULNERABLE)]}),
        report.hosts[1].model_copy(update={"findings": [_finding(PQCStatus.UPGRADABLE)]}),
        report.hosts[2],
    ]
    top = headline(report.model_copy(update={"hosts": hosts}), [], EvalStandard.CNSA_2_0)
    line = next(n for n in top.narrative if "P-256" in n)
    assert line.startswith("2 hosts serve a certificate chain with an ECDSA P-256 CA key")
    assert "from March 15, 2027" in line and "publicly trusted root" in line
    assert "1 only probable" in line
    one = headline(report.model_copy(update={"hosts": hosts[:1]}), [], EvalStandard.CNSA_2_0)
    assert any(n.startswith("1 host serves a certificate chain") for n in one.narrative)
