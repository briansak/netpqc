"""Support versus enforcement: upgrade needed versus configuration change."""

from __future__ import annotations

import csv
import io
from typing import Any

import pytest
from fastapi.testclient import TestClient

from csa_fleet import IOS_XE
from netpqc.api.schemas import ScanReport
from netpqc.core.observations import TlsProbeResult
from netpqc.db.models import MatrixPillar
from netpqc.evaluators import HostSnapshot
from netpqc.evaluators.cnsa2 import evaluate_matrix
from netpqc.evaluators.support import build_group, worst_support

AES256, AES128 = "TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"
PQ, CLASSICAL = "MLKEM1024", "secp384r1"


def _probe(
    suites: list[str], *, versions: list[str] | None = None, groups: list[str] | None = None
) -> TlsProbeResult:
    return TlsProbeResult(
        port=443,
        versions=versions or ["TLSv1.3"],
        groups=groups or [PQ],
        negotiated_cipher=suites[0],
        cipher_suites={"TLSv1.3": suites},
    )


def _evaluate(probe: TlsProbeResult) -> Any:
    snapshot = HostSnapshot(platform=IOS_XE, tls_probes=[probe], sources={"tls": "tls_probe"})
    return evaluate_matrix(snapshot).matrix


def test_build_group_states() -> None:
    assert build_group("x", "cipher", [("a", True)]).status == "enforced"  # type: ignore[union-attr]
    assert build_group("x", "cipher", [("a", True), ("b", False)]).status == "configurable"  # type: ignore[union-attr]
    assert build_group("x", "cipher", [("b", False)]).status == "unsupported"  # type: ignore[union-attr]
    assert build_group("x", "cipher", [("c", None)]) is None
    # An AEAD cipher makes a separate MAC unnecessary, so weak MACs alone are configurable.
    macs = build_group("m", "cipher", [("hmac-sha1", False)], stand_in=["aes256-gcm"])
    assert macs is not None and macs.status == "configurable"
    assert worst_support([]) is None


def test_only_compliant_suites_are_enforced() -> None:
    matrix = _evaluate(_probe([AES256]))
    assert matrix.symmetric is not None and matrix.symmetric.support == "enforced"
    assert matrix.support == "enforced"


def test_compliant_suite_next_to_others_is_configurable() -> None:
    matrix = _evaluate(_probe([AES256, AES128]))
    symmetric = matrix.symmetric
    assert symmetric is not None and symmetric.support == "configurable"
    (group,) = symmetric.support_groups
    assert group.compliant == [AES256] and group.non_compliant == [AES128]
    assert symmetric.remediation is not None
    assert "configuration change" in symmetric.remediation and "upgrade" not in (
        symmetric.remediation.replace("no upgrade", "")
    )
    assert matrix.support == "configurable"


def test_no_compliant_suite_is_unsupported() -> None:
    matrix = _evaluate(_probe([AES128]))
    symmetric = matrix.symmetric
    assert symmetric is not None and symmetric.support == "unsupported"
    assert symmetric.remediation is not None and "Configuration cannot fix" in symmetric.remediation
    assert matrix.support == "unsupported"


def test_tls_versions_and_key_exchange_are_classified_per_listener() -> None:
    probe = _probe([AES256, AES128], versions=["TLSv1.3", "TLSv1.2"], groups=[CLASSICAL, "x25519"])
    matrix = _evaluate(probe)
    groups = {g.label: g for g in matrix.pillars[MatrixPillar.HTTPS_KEX].support_groups}
    assert groups["TLS tcp/443 versions"].status == "configurable"
    assert groups["TLS tcp/443 key exchange"].status == "unsupported"
    remediation = matrix.pillars[MatrixPillar.HTTPS_KEX].remediation or ""
    assert "Disable TLSv1.2" in remediation and "upgrade" in remediation
    assert matrix.pillars[MatrixPillar.HTTPS_KEX].support == "unsupported"
    # A post-quantum group next to a classical one needs only configuration.
    mixed = _evaluate(_probe([AES256], groups=[PQ, CLASSICAL]))
    kex = {g.label: g for g in mixed.pillars[MatrixPillar.HTTPS_KEX].support_groups}
    assert kex["TLS tcp/443 key exchange"].status == "configurable"


def test_static_rsa_suites_are_called_out() -> None:
    probe = TlsProbeResult(
        port=443,
        versions=["TLSv1.2"],
        groups=[],
        negotiated_cipher="AES256-GCM-SHA384",
        cipher_suites={"TLSv1.2": ["ECDHE-RSA-AES256-GCM-SHA384", "AES256-GCM-SHA384"]},
    )
    matrix = _evaluate(probe)
    names = {a.name for a in matrix.pillars[MatrixPillar.HTTPS_KEX].assessments}
    assert "Static RSA key exchange" in names


class _WeakCipherSource:
    mode = "test"

    def collect(self, address: str, vendor: str | None) -> HostSnapshot:
        probe = _probe([AES256, AES128], versions=["TLSv1.3", "TLSv1.2"], groups=[CLASSICAL])
        return HostSnapshot(platform=IOS_XE, tls_probes=[probe], sources={"tls": "tls_probe"})


@pytest.fixture()
def report(client: TestClient) -> tuple[int, ScanReport]:
    client.app.state.snapshot_source = _WeakCipherSource()  # type: ignore[attr-defined]
    created = client.post("/scan", json={"targets": ["10.0.0.9"], "eval_standard": "CNSA_2_0"})
    assert created.status_code == 202, created.text
    scan_id = int(created.json()["scan_id"])
    return scan_id, ScanReport.model_validate(client.get(f"/scans/{scan_id}/report").json())


def test_report_carries_support_and_every_suite(report: tuple[int, ScanReport]) -> None:
    host = report[1].hosts[0]
    assert host.support == "unsupported"
    assert host.symmetric is not None and host.symmetric.support == "configurable"
    assert host.telemetry is not None
    assert host.telemetry.tls[0].cipher_suites == {"TLSv1.3": [AES256, AES128]}
    states = {g.label: g.status for g in host.pillar_details[MatrixPillar.HTTPS_KEX].support_groups}
    assert states == {
        "TLS tcp/443 versions": "configurable",
        "TLS tcp/443 key exchange": "unsupported",
    }


def test_csv_lists_what_is_not_enforced(client: TestClient, report: tuple[int, ScanReport]) -> None:
    text = client.get(f"/scans/{report[0]}/report", params={"format": "csv"}).text
    row = next(csv.DictReader(io.StringIO(text)))
    assert row["support"] == "unsupported"
    assert "TLS tcp/443 key exchange: Not supported (upgrade or replace)" in row["support_details"]
    assert (
        "TLS tcp/443 cipher suites: Supported, not enforced (configuration)"
        in (row["support_details"])
    )


def test_html_shows_both_outcomes(client: TestClient, report: tuple[int, ScanReport]) -> None:
    html = client.get(f"/scans/{report[0]}/report", params={"format": "html"}).text
    assert "chip-support-unsupported" in html and "chip-support-configurable" in html
    assert "Support and remediation" in html
    assert "Not supported" in html and "Supported, not enforced" in html
    assert "Cipher suites accepted, TLSv1.3" in html


def test_ssh_server_offering_old_cbc_ciphers_is_read_like_nmap_reads_it() -> None:
    """An OpenSSH 6.6 server, as nmap ssh2-enum-algos reads it."""
    from netpqc.core.observations import SshProbeResult

    probe = SshProbeResult(
        banner="SSH-2.0-OpenSSH_6.6.0",
        kex_algorithms=["diffie-hellman-group1-sha1"],
        host_key_algorithms=["ssh-dss"],
        encryption_algorithms=["aes128-cbc", "aes192-cbc", "aes256-cbc"],
        mac_algorithms=["hmac-sha1", "hmac-sha1-96", "hmac-md5", "hmac-md5-96"],
    )
    snapshot = HostSnapshot(platform=IOS_XE, ssh_probe=probe, sources={"ssh": "ssh_probe"})
    matrix = evaluate_matrix(snapshot).matrix
    assert matrix.symmetric is not None
    tiers = {a.name: a.tier.value for a in matrix.symmetric.assessments}
    assert tiers["aes192-cbc"] == "EXPOSED_NON_APPROVED"  # CNSA 2.0 needs 256-bit keys
    # AES-256 is quantum-resistant, but the CNSA 2.0 SSH profile allows only AES-256-GCM.
    assert tiers["aes256-cbc"] == "TRANSITION_HYBRID_OR_MIXED"
    groups = {g.label: g.status for g in matrix.symmetric.support_groups}
    assert groups == {"SSH ciphers": "unsupported", "SSH MACs": "unsupported"}
    kex = matrix.pillars[MatrixPillar.SSH_KEX]
    assert kex.support == "unsupported" and kex.tier.value == "EXPOSED_NON_APPROVED"


def test_a_host_needing_both_fixes_shows_both_chips(
    client: TestClient, report: tuple[int, ScanReport]
) -> None:
    """The worst outcome must not hide the other: kex needs an upgrade, ciphers a config."""
    html = client.get(f"/scans/{report[0]}/report", params={"format": "html"}).text
    assert "Not supported: key exchange" in html
    assert "Supported, not enforced: TLS versions, cipher suites" in html


class _MixedFleet:
    """Two identified hosts (ciphers enforced, ciphers only configurable) and two silent ones."""

    mode = "test"

    def collect(self, address: str, vendor: str | None) -> HostSnapshot:
        from netpqc.discovery.orchestrator import HostCollectionError

        suites = {"10.0.0.1": [AES256], "10.0.0.2": [AES256, AES128]}.get(address)
        if suites is None:
            raise HostCollectionError(
                "No discovery method returned data: ssh_probe: No SSH server answered: TimeoutError"
            )
        probe = _probe(suites, groups=[PQ])
        return HostSnapshot(platform=IOS_XE, tls_probes=[probe], sources={"tls": "tls_probe"})


def test_dashboard_cipher_gauge_and_vector_tiles_count_identified_hosts(
    client: TestClient,
) -> None:
    client.app.state.snapshot_source = _MixedFleet()  # type: ignore[attr-defined]
    targets = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]
    created = client.post("/scan", json={"targets": targets, "eval_standard": "CNSA_2_0"})
    scan_id = int(created.json()["scan_id"])
    html = client.get(f"/scans/{scan_id}/report", params={"format": "html"}).text
    card = html.split('aria-labelledby="s1-ciphers"', 1)[1].split("</article>", 1)[0]
    assert "Fleet Cipher Support" in html
    assert ">100%</text>" in card  # both identified hosts accept a compliant cipher
    assert "Enforced<b" in card and "Supported, not enforced<b" in card
    assert "Of 2 identified hosts" in card
    assert (
        "of 2 identified hosts"
        in html.split('<article class="card kpi kpi-hndl', 1)[1].split("</article>", 1)[0]
    )


def test_readiness_donuts_count_identified_hosts_only(client: TestClient) -> None:
    client.app.state.snapshot_source = _MixedFleet()  # type: ignore[attr-defined]
    targets = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]
    created = client.post("/scan", json={"targets": targets, "eval_standard": "CNSA_2_0"})
    scan_id = int(created.json()["scan_id"])
    html = client.get(f"/scans/{scan_id}/report", params={"format": "html"}).text
    card = html.split('aria-labelledby="s1-ready-https_kex"', 1)[1].split("</article>", 1)[0]
    assert "Of 2 identified hosts; 2 were checked for HTTPS" in card
    assert "Not checked<b" in card and ">0</b>" in card.split("Not checked<b", 1)[1][:30]


def test_old_openssh_is_an_upgrade_not_an_isolation_candidate() -> None:
    """OpenSSH 8.9p1 (Ubuntu 22.04): 9.0 and later have post-quantum key exchange."""
    from netpqc.collectors.base import PlatformInfo
    from netpqc.evaluators import default_registry
    from netpqc.evaluators.advisory import assess_containment
    from netpqc.evaluators.support import SUPPORT_FIX

    ubuntu = PlatformInfo(vendor="linux", os_name="OpenSSH", os_version="8.9p1")
    assert not assess_containment(ubuntu, default_registry()).requires_isolation
    # The fix it gets is an upgrade, from the SSH key exchange group.
    group = build_group("SSH key exchange", "kex", [("ecdh-sha2-nistp256", False)])
    assert group is not None and SUPPORT_FIX[group.status] == "upgrade or replace"


def test_cnsa2_requires_gcm_for_aes256_but_nist_pqc_does_not() -> None:
    """The NSA table names AES-256 only; its TLS 1.3 and SSH profiles allow only GCM."""
    from netpqc.standards import load_catalog
    from netpqc.standards.catalog import EvalStandard

    catalog = load_catalog()
    cnsa = EvalStandard.CNSA_2_0
    for name in ("aes256-gcm@openssh.com", "TLS_AES_256_GCM_SHA384", "AES256-GCM-SHA384"):
        assert catalog.rate_symmetric(name, cnsa).tier.value == "COMPLIANT_CNSA2", name
    for name in ("aes256-ctr", "aes256-cbc", "ECDHE-RSA-AES256-SHA384", "AES256-SHA"):
        assert catalog.rate_symmetric(name, cnsa).tier.value == "TRANSITION_HYBRID_OR_MIXED", name
        assert (
            catalog.rate_symmetric(name, EvalStandard.NIST_PQC).tier.value == "COMPLIANT_CNSA2"
        ), name
    assert catalog.rate_ike_transform("aes256-cbc", cnsa).tier.value == "TRANSITION_HYBRID_OR_MIXED"
    assert catalog.rate_ike_transform("aes256gcm16", cnsa).tier.value == "COMPLIANT_CNSA2"


def test_posture_gauge_and_headline_ignore_silent_hosts(client: TestClient) -> None:
    client.app.state.snapshot_source = _MixedFleet()  # type: ignore[attr-defined]
    targets = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]
    created = client.post("/scan", json={"targets": targets, "eval_standard": "CNSA_2_0"})
    scan_id = int(created.json()["scan_id"])
    html = client.get(f"/scans/{scan_id}/report", params={"format": "html"}).text
    card = html.split('aria-labelledby="s1-posture"', 1)[1].split("</article>", 1)[0]
    assert "Of 2 identified hosts. 2 returned no data and are not counted." in card
    assert "Unknown / N/A<b" in card
    # The two silent hosts are not "not rated"; only the identified host with no rating is.
    headline = html.split('<h2 id="s1-headline">', 1)[1].split("</section>", 1)[0]
    assert "1 of 1 host offers algorithms outside CNSA 2.0" in headline
    assert "1 host not rated" in headline and "3 hosts not rated" not in headline
