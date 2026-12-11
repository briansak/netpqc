"""CNSA 2.0 / NIST PQC risk matrix: the five pillars, combination rules, findings, catalog."""

from importlib import resources
from pathlib import Path

import pytest
from pydantic import ValidationError

from certgen import make_certificate
from netpqc.collectors.base import CryptoConfig, PlatformInfo, SSHConfig, TLSEndpoint
from netpqc.core.observations import (
    SOURCE_NETCONF,
    SOURCE_SSH_PROBE,
    SOURCE_TLS_PROBE,
    CertificateInfo,
    CtAudit,
    CtCertificate,
    HostKeyInfo,
    SshProbeResult,
    TlsProbeResult,
)
from netpqc.db.models import CnsaTier, EvalStandard, FindingCategory, MatrixPillar, PQCStatus
from netpqc.discovery.certs import parse_certificate
from netpqc.evaluators import FindingDraft, HostSnapshot
from netpqc.evaluators.cnsa2 import (
    OPTIONAL_PILLARS,
    PQC_STATUS_BY_TIER,
    combine_offered,
    combine_overall,
    evaluate_matrix,
    worse,
)
from netpqc.evaluators.findings import SEVERITY_BY_STATUS
from netpqc.standards import default_catalog, load_catalog

C, T, L, E, U, NA = (
    CnsaTier.COMPLIANT,
    CnsaTier.TRANSITION,
    CnsaTier.LEGACY,
    CnsaTier.EXPOSED,
    CnsaTier.UNKNOWN,
    CnsaTier.NOT_APPLICABLE,
)
CNSA, NIST = EvalStandard.CNSA_2_0, EvalStandard.NIST_PQC
PLATFORM = PlatformInfo(vendor="unknown")


def _snapshot(**kwargs: object) -> HostSnapshot:
    return HostSnapshot(platform=PLATFORM, **kwargs)


def _tier(snapshot: HostSnapshot, pillar: MatrixPillar, standard: EvalStandard = CNSA) -> CnsaTier:
    return evaluate_matrix(snapshot, standard).matrix.pillars[pillar].tier


def _cert(kind: str, hash_name: str = "sha256") -> CertificateInfo:
    return parse_certificate(make_certificate(kind, hash_name=hash_name))


def _pqc_cert(algorithm: str) -> CertificateInfo:
    # cryptography cannot issue ML-DSA certificates yet; the parsed form is enough.
    return CertificateInfo(public_key_algorithm=algorithm, signature_algorithm=algorithm)


# -- combination rules ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("offered", "expected"),
    [
        ([C, C], C),
        ([C, E], T),  # PQC offered alongside classical: mixed
        ([T, L], T),
        ([L, L], L),
        ([L, E], E),
        ([L, U], L),  # unrecognized names do not decide
        ([], U),
    ],
)
def test_combine_offered(offered: list[CnsaTier], expected: CnsaTier) -> None:
    assert combine_offered(offered) is expected


@pytest.mark.parametrize(
    ("pillars", "expected"),
    [
        ([C, C, NA, C], C),
        ([C, U, C, C], U),  # cannot claim compliance with a pillar missing
        ([T, L, NA, L], T),
        ([L, L, NA, NA], L),
        ([C, T, E, L], E),  # any exposed pillar exposes the endpoint
        ([NA, NA], U),
    ],
)
def test_combine_overall(pillars: list[CnsaTier], expected: CnsaTier) -> None:
    assert combine_overall(pillars) is expected


def test_worse_ranks_unknown_below_exposed() -> None:
    assert worse(C, L) is L
    assert worse(L, U) is U
    assert worse(U, E) is E


# -- pillar: SSH key exchange -----------------------------------------------------------


@pytest.mark.parametrize(
    ("kex", "cnsa", "nist"),
    [
        (["mlkem1024nistp384-sha384"], T, T),
        (["mlkem768x25519-sha256", "curve25519-sha256"], T, T),
        (["sntrup761x25519-sha512@openssh.com", "ext-info-s"], T, T),
        (["ecdh-sha2-nistp384", "diffie-hellman-group16-sha512"], L, L),
        (["curve25519-sha256", "ecdh-sha2-nistp384"], E, L),
        (["diffie-hellman-group14-sha1"], E, E),
        (["kex-strict-s-v00@openssh.com"], U, U),  # only markers: nothing rated
    ],
)
def test_ssh_kex_pillar(kex: list[str], cnsa: CnsaTier, nist: CnsaTier) -> None:
    snapshot = _snapshot(ssh_probe=SshProbeResult(banner="SSH-2.0-x", kex_algorithms=kex))
    assert _tier(snapshot, MatrixPillar.SSH_KEX, CNSA) is cnsa
    assert _tier(snapshot, MatrixPillar.SSH_KEX, NIST) is nist


def test_ssh_kex_from_cli_config_and_disabled_server() -> None:
    crypto = CryptoConfig(ssh=SSHConfig(enabled=True, kex_algorithms=["ecdh-sha2-nistp521"]))
    snapshot = _snapshot(crypto=crypto, sources={"ssh": SOURCE_NETCONF})
    result = evaluate_matrix(snapshot).matrix.pillars[MatrixPillar.SSH_KEX]
    assert (result.tier, result.source) == (L, SOURCE_NETCONF)

    disabled = _snapshot(crypto=CryptoConfig(ssh=SSHConfig(enabled=False)))
    assert _tier(disabled, MatrixPillar.SSH_KEX) is NA
    closed = _snapshot(ssh_probe=SshProbeResult(notes=["No SSH server answered"]))
    assert _tier(closed, MatrixPillar.SSH_KEX) is NA


# -- pillar: host key -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("algorithms", "keys", "cnsa", "nist"),
    [
        (["ssh-mldsa-87"], [], C, C),
        (["ssh-mldsa-65"], [], T, C),
        (["ssh-mldsa-87", "ecdsa-sha2-nistp384"], [], T, T),
        (["ecdsa-sha2-nistp384"], [HostKeyInfo(algorithm="ecdsa-sha2-nistp384",
                                               key_type="ecdsa-sha2-nistp384", curve="nistp384")],
         L, L),
        (["rsa-sha2-512"], [HostKeyInfo(algorithm="rsa-sha2-512", key_type="ssh-rsa", bits=3072)],
         L, L),
        (["rsa-sha2-256"], [HostKeyInfo(algorithm="rsa-sha2-256", key_type="ssh-rsa", bits=2048)],
         E, L),
        (["ssh-ed25519"], [], E, L),
        (["ssh-rsa"], [HostKeyInfo(algorithm="ssh-rsa", key_type="ssh-rsa", bits=4096)], E, E),
    ],
)  # fmt: skip
def test_host_key_pillar(
    algorithms: list[str], keys: list[HostKeyInfo], cnsa: CnsaTier, nist: CnsaTier
) -> None:
    probe = SshProbeResult(banner="SSH-2.0-x", host_key_algorithms=algorithms, host_keys=keys)
    snapshot = _snapshot(ssh_probe=probe)
    assert _tier(snapshot, MatrixPillar.HOST_KEY, CNSA) is cnsa
    assert _tier(snapshot, MatrixPillar.HOST_KEY, NIST) is nist


def test_host_key_size_from_cli_only() -> None:
    # The CLI reports only the RSA modulus: rated on key size alone.
    for bits, tier in ((2048, E), (3072, L)):
        crypto = CryptoConfig(ssh=SSHConfig(enabled=True, host_key_bits=bits))
        matrix = evaluate_matrix(_snapshot(crypto=crypto)).matrix
        assert matrix.pillars[MatrixPillar.HOST_KEY].tier is tier
        assert matrix.host_key_details == [f"RSA-{bits} host key"]


# -- pillar: HTTPS key exchange ---------------------------------------------------------


def _tls(groups: list[str], versions: tuple[str, ...] = ("TLSv1.3",)) -> HostSnapshot:
    probe = TlsProbeResult(port=443, versions=list(versions), groups=groups)
    return _snapshot(tls_probes=[probe], sources={"tls": SOURCE_TLS_PROBE})


@pytest.mark.parametrize(
    ("groups", "versions", "cnsa", "nist"),
    [
        (["MLKEM1024"], ("TLSv1.3",), C, C),
        (["MLKEM768"], ("TLSv1.3",), T, C),
        (["X25519MLKEM768", "x25519", "secp256r1"], ("TLSv1.3",), T, T),
        (["SecP384r1MLKEM1024", "secp384r1"], ("TLSv1.3",), T, T),
        (["X25519Kyber768Draft00"], ("TLSv1.3",), T, T),
        (["secp384r1", "ffdhe3072"], ("TLSv1.3", "TLSv1.2"), L, L),
        (["x25519", "secp256r1"], ("TLSv1.3", "TLSv1.2"), E, L),
        (["secp384r1"], ("TLSv1.2", "TLSv1.0"), E, E),  # TLS 1.0 still offered
        ([], ("TLSv1.1",), E, E),
    ],
)
def test_https_kex_pillar(
    groups: list[str], versions: tuple[str, ...], cnsa: CnsaTier, nist: CnsaTier
) -> None:
    assert _tier(_tls(groups, versions), MatrixPillar.HTTPS_KEX, CNSA) is cnsa
    assert _tier(_tls(groups, versions), MatrixPillar.HTTPS_KEX, NIST) is nist


def test_https_kex_not_applicable_or_unknown() -> None:
    # Probed and nothing answered: no HTTPS service, not a finding.
    assert _tier(_snapshot(sources={"tls": SOURCE_TLS_PROBE}), MatrixPillar.HTTPS_KEX) is NA
    assert _tier(_snapshot(tls_collected=True), MatrixPillar.HTTPS_KEX) is NA
    assert _tier(_snapshot(), MatrixPillar.HTTPS_KEX) is U
    # Device configuration (NETCONF/RESTCONF) when there was no probe.
    endpoint = TLSEndpoint(name="web", key_exchange_groups=["secp521r1"])
    configured = _snapshot(
        crypto=CryptoConfig(tls=[endpoint], tls_collected=True), tls_collected=True
    )
    assert _tier(configured, MatrixPillar.HTTPS_KEX) is L


# -- pillar: certificate key ------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "hash_name", "cnsa", "nist"),
    [
        ("rsa2048", "sha256", E, L),
        ("rsa3072", "sha384", L, L),
        ("rsa3072", "sha256", E, L),  # SHA-256 is not CNSA-approved
        ("p384", "sha384", L, L),
        ("p256", "sha256", E, L),
        ("ed25519", "sha256", E, L),
    ],
)
def test_cert_key_pillar_classical(
    kind: str, hash_name: str, cnsa: CnsaTier, nist: CnsaTier
) -> None:
    probe = TlsProbeResult(port=443, versions=["TLSv1.3"], certificate=_cert(kind, hash_name))
    snapshot = _snapshot(tls_probes=[probe])
    assert _tier(snapshot, MatrixPillar.CERT_KEY, CNSA) is cnsa
    assert _tier(snapshot, MatrixPillar.CERT_KEY, NIST) is nist


@pytest.mark.parametrize(
    ("algorithm", "cnsa", "nist"),
    [("ml-dsa-87", C, C), ("ml-dsa-65", T, C), ("slh-dsa-sha2-256s", T, C), ("composite", T, T)],
)
def test_cert_key_pillar_pqc(algorithm: str, cnsa: CnsaTier, nist: CnsaTier) -> None:
    snapshot = _snapshot(certificates=[_pqc_cert(algorithm)], sources={"certificates": "netconf"})
    assert _tier(snapshot, MatrixPillar.CERT_KEY, CNSA) is cnsa
    assert _tier(snapshot, MatrixPillar.CERT_KEY, NIST) is nist


def test_cert_key_falls_back_to_ct_logs_with_audit_notes() -> None:
    ct = CtAudit(
        domain="example.internal",
        certificates=[
            CtCertificate(log_id=1, is_wildcard=True, details=_cert("p384", "sha384")),
            CtCertificate(log_id=2, expiring_soon=True),
        ],
    )
    result = evaluate_matrix(_snapshot(ct=ct)).matrix.pillars[MatrixPillar.CERT_KEY]
    assert (result.tier, result.source) == (L, "ct_log")
    assert any("1 wildcard, 1 expiring" in note for note in result.notes)


# -- pillar: overall CNSA approval and findings -----------------------------------------


def _full(kex: str, host_key: str, group: str, cert: CertificateInfo) -> HostSnapshot:
    probe = SshProbeResult(
        banner="SSH-2.0-x",
        kex_algorithms=[kex],
        host_key_algorithms=[host_key],
        encryption_algorithms=["aes256-gcm@openssh.com"],
        mac_algorithms=["hmac-sha2-512"],
    )
    tls = TlsProbeResult(
        port=443,
        versions=["TLSv1.3"],
        groups=[group],
        certificate=cert,
        negotiated_cipher="TLS_AES_256_GCM_SHA384",
    )
    return _snapshot(ssh_probe=probe, tls_probes=[tls], sources={"tls": SOURCE_TLS_PROBE})


@pytest.mark.parametrize(
    ("kex", "host_key", "group", "cert", "expected"),
    [
        ("mlkem1024nistp384-sha384", "ssh-mldsa-87", "MLKEM1024", "ml-dsa-87", T),
        ("ecdh-sha2-nistp384", "ssh-mldsa-87", "MLKEM1024", "ml-dsa-87", T),
        ("ecdh-sha2-nistp384", "ecdsa-sha2-nistp384", "secp384r1", "p384", L),
        ("curve25519-sha256", "ecdsa-sha2-nistp384", "MLKEM1024", "ml-dsa-87", E),
    ],
)
def test_cnsa_approval(kex: str, host_key: str, group: str, cert: str, expected: CnsaTier) -> None:
    certificate = _pqc_cert(cert) if cert.startswith("ml-") else _cert(cert, "sha384")
    matrix = evaluate_matrix(_full(kex, host_key, group, certificate)).matrix
    assert matrix.cnsa_approval is expected
    assert matrix.pillars[MatrixPillar.CNSA_APPROVAL].tier is expected


def test_fully_compliant_endpoint() -> None:
    snapshot = _full(
        "mlkem1024nistp384-sha384", "ssh-mldsa-87", "MLKEM1024", _pqc_cert("ml-dsa-87")
    )
    # The SSH hybrid KEX is the best SSH offers today, so it is transition, not compliant.
    assert evaluate_matrix(snapshot).matrix.cnsa_approval is T
    snapshot.ssh_probe = None
    matrix = evaluate_matrix(snapshot).matrix
    assert matrix.pillars[MatrixPillar.SSH_KEX].tier is U
    assert matrix.cnsa_approval is U  # a pillar without data blocks a compliant claim


def test_weak_symmetric_cipher_exposes_the_endpoint() -> None:
    snapshot = _full(
        "ecdh-sha2-nistp384", "ecdsa-sha2-nistp384", "secp384r1", _cert("p384", "sha384")
    )
    assert snapshot.ssh_probe is not None
    snapshot.ssh_probe.encryption_algorithms = ["3des-cbc"]
    evaluation = evaluate_matrix(snapshot)
    assert evaluation.matrix.symmetric is not None
    assert evaluation.matrix.symmetric.tier is E
    assert evaluation.matrix.cnsa_approval is E
    overall = next(f for f in evaluation.findings if f.matrix_pillar is MatrixPillar.CNSA_APPROVAL)
    assert "3des-cbc" in (overall.recommendation or "")


def test_findings_follow_the_matrix() -> None:
    snapshot = _full("curve25519-sha256", "rsa-sha2-256", "x25519", _cert("rsa2048"))
    evaluation = evaluate_matrix(snapshot)
    by_pillar = {f.matrix_pillar: f for f in evaluation.findings}
    assert set(by_pillar) == set(MatrixPillar) - OPTIONAL_PILLARS
    for pillar, finding in by_pillar.items():
        assert isinstance(finding, FindingDraft)
        assert pillar is not None
        tier = evaluation.matrix.pillars[pillar].tier
        assert finding.category is FindingCategory.TRANSPORT
        assert finding.protocol == pillar.value
        assert finding.pqc_status is PQC_STATUS_BY_TIER[tier]
        assert finding.severity is SEVERITY_BY_STATUS[finding.pqc_status]  # derived
        assert tier.value in finding.title and "CNSA 2.0" in finding.title
        assert finding.evidence is not None and finding.evidence["tier"] == tier.value
    assert by_pillar[MatrixPillar.SSH_KEX].source == SOURCE_SSH_PROBE
    assert by_pillar[MatrixPillar.HTTPS_KEX].source == SOURCE_TLS_PROBE
    # CNSA 2.0 migration advice names the offending algorithms.
    assert "curve25519-sha256" in (by_pillar[MatrixPillar.SSH_KEX].recommendation or "")
    assert "MLKEM1024" in (by_pillar[MatrixPillar.HTTPS_KEX].recommendation or "")
    assert by_pillar[MatrixPillar.CNSA_APPROVAL].pqc_status is PQCStatus.VULNERABLE


def test_not_applicable_pillars_produce_no_finding() -> None:
    snapshot = _snapshot(
        ssh_probe=SshProbeResult(notes=["closed"]), sources={"tls": SOURCE_TLS_PROBE}
    )
    evaluation = evaluate_matrix(snapshot)
    pillars = {f.matrix_pillar for f in evaluation.findings}
    assert pillars == {MatrixPillar.CNSA_APPROVAL}
    assert evaluation.matrix.cnsa_approval is U


def test_report_fields_on_the_matrix() -> None:
    snapshot = _full("mlkem768x25519-sha256", "rsa-sha2-512", "X25519MLKEM768", _cert("rsa3072"))
    matrix = evaluate_matrix(snapshot).matrix
    assert matrix.ssh_kex_algorithms == ["mlkem768x25519-sha256"]
    assert matrix.tls_probed_groups == ["X25519MLKEM768"]
    assert matrix.cert_key_details == ["device.example.internal: RSA-3072, sha256WithRSAEncryption"]


# -- catalog ----------------------------------------------------------------------------


def test_catalog_lookups() -> None:
    catalog = default_catalog()
    assert catalog.tls_group_name(0x11EC) == "X25519MLKEM768"
    assert catalog.tls_group_name(0x0202) == "MLKEM1024"
    assert catalog.tls_group_name(0x6399) == "X25519Kyber768Draft00"
    assert catalog.rate_ssh_kex("ext-info-c", CNSA) is None
    assert catalog.rate_ssh_kex("made-up-kex", CNSA).tier is U  # type: ignore[union-attr]
    assert catalog.rate_public_key("rsa", 2048, CNSA).tier is E
    assert catalog.rate_public_key("rsa", 2048, NIST).tier is L
    assert catalog.rate_public_key("rsa", 3072, CNSA).tier is L
    assert catalog.rate_symmetric("aes256-gcm@openssh.com", CNSA).tier is C
    assert catalog.rate_symmetric("aes128-ctr", CNSA).tier is E


def test_catalog_rejects_unknown_tiers(tmp_path: Path) -> None:
    source = resources.files("netpqc.standards").joinpath("catalog.yaml").read_text("utf-8")
    good = "MLKEM1024: {codepoint: 0x0202, tier: compliant"
    assert good in source
    broken = tmp_path / "catalog.yaml"
    broken.write_text(source.replace(good, good.replace("compliant", "superb"), 1))
    with pytest.raises(ValidationError):
        load_catalog(broken)
