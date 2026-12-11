"""Deprecated protocol versions (NSA CSA PP-26-4956): TLS < 1.3, SSH protocol 1, IKEv1."""

from __future__ import annotations

import pytest

from csa_fleet import IOS_XE, cert, hybrid_host, ikev1_host, legacy_host
from netpqc.collectors.base import CryptoConfig, IPsecPolicy, SSHConfig, TLSEndpoint
from netpqc.core.observations import IkeProbeResult, SshProbeResult, TlsProbeResult
from netpqc.db.models import CnsaTier, EvalStandard, MatrixPillar, PQCStatus, ThreatVector
from netpqc.evaluators import FindingDraft, HostSnapshot
from netpqc.evaluators.cnsa2 import deprecations, evaluate_matrix
from netpqc.standards import default_catalog

C, T, L, E = CnsaTier.COMPLIANT, CnsaTier.TRANSITION, CnsaTier.LEGACY, CnsaTier.EXPOSED
CNSA, NIST = EvalStandard.CNSA_2_0, EvalStandard.NIST_PQC
TLS_ACTION = "Action 2: Move TLS services to TLS 1.3 with approved crypto profiles"
UPGRADE_ACTION = "Action 5: Update and upgrade software and firmware to enable PQC"


def _tls(versions: list[str], groups: list[str], kind: str = "p384") -> HostSnapshot:
    probe = TlsProbeResult(
        port=443, versions=versions, groups=groups, certificate=cert(kind, "sha384")
    )
    return HostSnapshot(platform=IOS_XE, tls_probes=[probe])


def _coded(snapshot: HostSnapshot, code: str, standard: EvalStandard = CNSA) -> FindingDraft:
    (finding,) = [f for f in evaluate_matrix(snapshot, standard).findings if f.finding_code == code]
    return finding


def _codes(snapshot: HostSnapshot) -> set[str]:
    return {d.code for d in deprecations(snapshot)}


# -- TLS -------------------------------------------------------------------------------------


def test_tls12_gets_the_action2_remediation() -> None:
    finding = _coded(_tls(["TLSv1.2"], ["secp384r1"]), "DEPRECATED_TLS_VERSION")
    assert finding.pqc_status is PQCStatus.UPGRADABLE  # LEGACY_CNSA1: approved CNSA 1.0 only
    assert finding.threat_vector is ThreatVector.HNDL
    assert finding.csa_action_reference == TLS_ACTION
    assert finding.matrix_pillar is MatrixPillar.HTTPS_KEX
    assert finding.protocol == "tls" and finding.algorithm == "TLSv1.2"
    recommendation = finding.recommendation or ""
    assert "move tcp/443 (TLSv1.2) to TLS 1.3" in recommendation
    assert "then disable TLSv1.2" in recommendation
    assert "CNSA 1.0 suites (ECDHE P-384, AES-256-GCM, SHA-384)" in recommendation
    assert "RFC 10024" in recommendation and "Action 6" in recommendation
    assert finding.evidence == {
        "standard": "CNSA_2_0",
        "tier": "LEGACY_CNSA1",
        "code": "DEPRECATED_TLS_VERSION",
        "versions": ["TLSv1.2"],
        "listeners": ["tcp/443 (TLSv1.2)"],
    }


@pytest.mark.parametrize(
    ("versions", "groups", "kind", "cnsa", "nist"),
    [
        (["TLSv1.2"], ["secp384r1"], "p384", L, L),  # CNSA 1.0 fallback
        (["TLSv1.2"], ["secp256r1"], "p384", E, L),  # P-256 is not CNSA approved
        (["TLSv1.2"], [], "rsa2048", E, L),  # RSA key transport, RSA-2048
        (["TLSv1.2"], [], "rsa3072", L, L),
        (["TLSv1.3", "TLSv1.2"], ["X25519MLKEM768", "secp384r1"], "p384", T, T),
        (["TLSv1.2", "TLSv1.1"], ["secp384r1"], "p384", E, E),  # TLS <= 1.1: exposed
        (["TLSv1.3", "TLSv1.0"], ["MLKEM1024", "secp384r1"], "p384", E, E),
    ],
)
def test_tls_deprecation_tiers(
    versions: list[str], groups: list[str], kind: str, cnsa: CnsaTier, nist: CnsaTier
) -> None:
    snapshot = _tls(versions, groups, kind)
    for standard, expected in ((CNSA, cnsa), (NIST, nist)):
        (deprecation,) = deprecations(snapshot, standard)
        assert deprecation.tier is expected, standard


def test_tls13_only_is_not_deprecated_and_can_be_compliant() -> None:
    snapshot = _tls(["TLSv1.3"], ["MLKEM1024"])
    assert _codes(snapshot) == set()
    matrix = evaluate_matrix(snapshot).matrix
    assert matrix.pillars[MatrixPillar.HTTPS_KEX].tier is C


def test_tls12_blocks_full_compliance() -> None:
    # TLS 1.2 is rated legacy in the catalog: 1.3 is required for COMPLIANT.
    assert default_catalog().rate_tls_version("TLSv1.2", CNSA) is not None
    matrix = evaluate_matrix(_tls(["TLSv1.3", "TLSv1.2"], ["MLKEM1024"])).matrix
    assert matrix.pillars[MatrixPillar.HTTPS_KEX].tier is T
    assert matrix.cnsa_approval is not C


def test_obsolete_tls_lowers_the_overall_rating() -> None:
    # PQC groups make the pillar "transition", but TLS 1.0 still exposes the endpoint.
    matrix = evaluate_matrix(_tls(["TLSv1.3", "TLSv1.0"], ["MLKEM1024"])).matrix
    assert matrix.pillars[MatrixPillar.HTTPS_KEX].tier is T
    assert matrix.cnsa_approval is E
    assert "Deprecated: TLSv1.0" in {
        a.name for a in matrix.pillars[MatrixPillar.CNSA_APPROVAL].assessments
    }


def test_configured_tls_versions() -> None:
    endpoint = TLSEndpoint(
        name="https", port=443, protocol_versions=["1.2", "TLSv1.1"], key_exchange_groups=[]
    )
    snapshot = HostSnapshot(
        platform=IOS_XE, crypto=CryptoConfig(tls=[endpoint]), tls_collected=True
    )
    (deprecation,) = deprecations(snapshot)
    assert (deprecation.tier, deprecation.versions) == (E, ["TLSv1.2", "TLSv1.1"])
    assert deprecation.listeners == ["https:443 (TLSv1.2, TLSv1.1)"]


# -- IKE -------------------------------------------------------------------------------------


def test_ikev1_probe_is_immediately_exposed() -> None:
    snapshot = ikev1_host()
    matrix = evaluate_matrix(snapshot).matrix
    assert matrix.pillars[MatrixPillar.IKE_KEX].tier is E
    assert matrix.cnsa_approval is E
    finding = _coded(snapshot, "DEPRECATED_IKE_VERSION")
    assert finding.pqc_status is PQCStatus.VULNERABLE
    assert finding.csa_action_reference == UPGRADE_ACTION
    assert finding.threat_vector is ThreatVector.HNDL
    recommendation = finding.recommendation or ""
    assert "replace IKEv1 (udp/500) with IKEv2" in recommendation
    assert "RFC 9370" in recommendation and "RFC 9242" in recommendation
    assert "ML-KEM-1024" in recommendation


def test_ikev1_policy_in_the_configuration() -> None:
    policies = [
        IPsecPolicy(name="legacy-vpn", ike_version=1, dh_group="group14"),
        IPsecPolicy(name="site-b", ike_version=2, dh_group="group20"),
    ]
    snapshot = HostSnapshot(
        platform=IOS_XE, crypto=CryptoConfig(ipsec=policies), ipsec_collected=True
    )
    (deprecation,) = deprecations(snapshot)
    assert (deprecation.code, deprecation.tier) == ("DEPRECATED_IKE_VERSION", E)
    assert deprecation.listeners == ["policy legacy-vpn"]


def test_ikev2_is_not_deprecated() -> None:
    snapshot = HostSnapshot(platform=IOS_XE, ike_probe=IkeProbeResult(port=500, ike_version="2.0"))
    assert _codes(snapshot) == set()
    assert _codes(hybrid_host()) == {"DEPRECATED_TLS_VERSION"}  # only its TLS 1.2 fallback


def test_deprecated_ike_groups_are_exposed() -> None:
    catalog = default_catalog()
    for number in (22, 23, 24):
        name = catalog.ike_group_name(number)
        assert name is not None
        assert catalog.rate_ike_group(name, NIST).tier is E


# -- SSH -------------------------------------------------------------------------------------


@pytest.mark.parametrize("banner", ["SSH-1.99-Cisco-1.25", "SSH-1.5-OpenSSH_2.0"])
def test_ssh_protocol_1_banner(banner: str) -> None:
    probe = SshProbeResult(banner=banner, kex_algorithms=["ecdh-sha2-nistp384"])
    snapshot = HostSnapshot(platform=IOS_XE, ssh_probe=probe)
    finding = _coded(snapshot, "DEPRECATED_SSH_VERSION")
    assert finding.pqc_status is PQCStatus.VULNERABLE
    assert finding.csa_action_reference == UPGRADE_ACTION
    assert "disable SSH protocol 1" in (finding.recommendation or "")
    # The KEX pillar alone would be legacy; protocol 1 exposes the endpoint.
    matrix = evaluate_matrix(snapshot).matrix
    assert matrix.pillars[MatrixPillar.SSH_KEX].tier is L
    assert matrix.cnsa_approval is E


@pytest.mark.parametrize(("version", "deprecated"), [("1.99", True), ("1.5", True), ("2.0", False)])
def test_ssh_configured_version(version: str, deprecated: bool) -> None:
    ssh = SSHConfig(enabled=True, protocol_version=version, kex_algorithms=["ecdh-sha2-nistp384"])
    snapshot = HostSnapshot(platform=IOS_XE, crypto=CryptoConfig(ssh=ssh))
    assert (_codes(snapshot) == {"DEPRECATED_SSH_VERSION"}) is deprecated


def test_disabled_ssh_is_not_flagged() -> None:
    ssh = SSHConfig(enabled=False, protocol_version="1.99")
    assert _codes(HostSnapshot(platform=IOS_XE, crypto=CryptoConfig(ssh=ssh))) == set()


def test_legacy_fleet_host_has_every_deprecation() -> None:
    assert _codes(legacy_host()) == {"DEPRECATED_TLS_VERSION", "DEPRECATED_SSH_VERSION"}
