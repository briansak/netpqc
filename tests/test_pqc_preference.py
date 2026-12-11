"""Post-quantum support versus use: does a modern client actually get the PQ option?"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from certgen import make_certificate
from csa_fleet import IOS_XE
from netpqc.api.schemas import ScanReport
from netpqc.collectors.base import CryptoConfig, SSHConfig
from netpqc.core.observations import SshProbeResult, TlsProbeResult
from netpqc.db.models import CnsaTier, EvalStandard, MatrixPillar, PQCStatus, Severity
from netpqc.discovery.tls_prober import TlsProber, parse_client_hello
from netpqc.evaluators import HostSnapshot
from netpqc.evaluators.cnsa2 import PREFERENCE_CODE, RiskMatrix, evaluate_matrix
from netpqc.reports import render_report_fragment
from netpqc.reports.html import build_view
from test_tls_prober import TLS13, X25519, X25519MLKEM768, FakeTlsServer, server_hello

CNSA = EvalStandard.CNSA_2_0


class ServerPreferenceTls(FakeTlsServer):
    """Picks by its own order, whatever order the client lists groups in."""

    def __init__(self, order: list[int]) -> None:
        super().__init__({TLS13}, set(order))
        self.order = order

    def respond(self, hello: bytes) -> bytes:
        info = parse_client_hello(hello)
        if TLS13 in info.supported_versions:
            pick = next((g for g in self.order if g in info.groups), None)
            if pick is None:
                return super().respond(hello)
            self.hellos.append(hello)
            return server_hello(TLS13, pick, hrr=True)
        return super().respond(hello)


def _probe(server: FakeTlsServer) -> TlsProbeResult:
    prober = TlsProber(
        connector=server.connect,
        certificate_fetcher=lambda *_: (make_certificate("p384", hash_name="sha384"), None),
    )
    result = prober.probe("192.0.2.1", 443)
    assert result is not None
    return result


def _snapshot(**kwargs: object) -> HostSnapshot:
    return HostSnapshot(platform=IOS_XE, **kwargs)


def _ssh(*kex: str) -> SshProbeResult:
    return SshProbeResult(banner="SSH-2.0-OpenSSH_9.9", kex_algorithms=list(kex))


# -- TLS ------------------------------------------------------------------------------


def test_prober_records_the_servers_pick_when_post_quantum_is_offered_first() -> None:
    result = _probe(ServerPreferenceTls([X25519MLKEM768, X25519]))
    assert result.preferred_group == "X25519MLKEM768"
    first = parse_client_hello(_probe_hellos(ServerPreferenceTls([X25519MLKEM768, X25519]))[0])
    assert first.groups[0] in (
        0x0202,
        0x0201,
        0x0200,
        0x11ED,
        0x11EC,
        0x11EB,
    )  # PQ before classical


def _probe_hellos(server: FakeTlsServer) -> list[bytes]:
    _probe(server)
    return server.hellos


def test_tls_post_quantum_preferred_is_reported_without_a_finding() -> None:
    result = _probe(ServerPreferenceTls([X25519MLKEM768, X25519]))
    evaluation = evaluate_matrix(_snapshot(tls_probes=[result], sources={"tls": "tls_probe"}), CNSA)
    (preference,) = evaluation.matrix.preferences
    assert (preference.status, preference.negotiated) == ("pqc_preferred", "X25519MLKEM768")
    assert preference.supported == ["X25519MLKEM768"] and preference.listener == "tcp/443"
    assert not [f for f in evaluation.findings if f.finding_code == PREFERENCE_CODE]
    notes = evaluation.matrix.pillars[MatrixPillar.HTTPS_KEX].notes
    assert any("post-quantum is in use" in n for n in notes)


def test_tls_supported_but_not_preferred_is_a_finding_and_leaves_the_tier_alone() -> None:
    result = _probe(ServerPreferenceTls([X25519, X25519MLKEM768]))
    assert result.preferred_group == "x25519"
    assert set(result.groups) == {"x25519", "X25519MLKEM768"}
    snapshot = _snapshot(tls_probes=[result], sources={"tls": "tls_probe"})
    evaluation = evaluate_matrix(snapshot, CNSA)
    (preference,) = evaluation.matrix.preferences
    assert preference.status == "pqc_not_preferred" and preference.negotiated == "x25519"
    # Support still counts: the pillar is Transition, exactly as without the check.
    assert evaluation.matrix.pillars[MatrixPillar.HTTPS_KEX].tier is CnsaTier.TRANSITION
    (finding,) = [f for f in evaluation.findings if f.finding_code == PREFERENCE_CODE]
    assert finding.matrix_pillar is MatrixPillar.HTTPS_KEX and finding.protocol == "https_kex"
    assert finding.pqc_status is PQCStatus.UPGRADABLE and finding.severity is Severity.MEDIUM
    assert "X25519MLKEM768" in finding.description and "x25519" in finding.description
    assert finding.evidence is not None and finding.evidence["listener"] == "tcp/443"
    notes = evaluation.matrix.pillars[MatrixPillar.HTTPS_KEX].notes
    assert any("available yet not used" in n for n in notes)


def test_tls_classical_only_servers_have_nothing_to_prefer() -> None:
    result = _probe(ServerPreferenceTls([X25519]))
    evaluation = evaluate_matrix(_snapshot(tls_probes=[result], sources={"tls": "tls_probe"}), CNSA)
    assert evaluation.matrix.preferences == []
    assert not [f for f in evaluation.findings if f.finding_code == PREFERENCE_CODE]


def test_no_recorded_pick_means_no_conclusion() -> None:
    probe = TlsProbeResult(port=443, versions=["TLSv1.3"], groups=["X25519MLKEM768", "x25519"])
    evaluation = evaluate_matrix(_snapshot(tls_probes=[probe], sources={"tls": "tls_probe"}), CNSA)
    assert evaluation.matrix.preferences == []  # e.g. a scan stored before this check existed


# -- SSH ------------------------------------------------------------------------------


def _ssh_preferences(*kex: str, standard: EvalStandard = CNSA) -> RiskMatrix:
    return evaluate_matrix(_snapshot(ssh_probe=_ssh(*kex)), standard).matrix


def test_ssh_current_clients_get_the_post_quantum_exchange_whatever_the_server_order() -> None:
    matrix = _ssh_preferences("curve25519-sha256", "mlkem768x25519-sha256", "ext-info-s")
    (preference,) = matrix.preferences
    assert preference.status == "pqc_preferred"
    assert preference.negotiated == "mlkem768x25519-sha256"
    assert preference.supported == ["mlkem768x25519-sha256"]
    assert "client's order decides" in preference.basis


def test_ssh_supported_but_not_negotiated_by_current_clients() -> None:
    # A standard hybrid current OpenSSH does not offer, next to a classical one it does.
    snapshot = _snapshot(ssh_probe=_ssh("mlkem768nistp256-sha256", "curve25519-sha256"))
    evaluation = evaluate_matrix(snapshot, CNSA)
    (preference,) = evaluation.matrix.preferences
    assert preference.status == "pqc_not_preferred"
    assert preference.negotiated == "curve25519-sha256"
    assert preference.supported == ["mlkem768nistp256-sha256"]
    (finding,) = [f for f in evaluation.findings if f.finding_code == PREFERENCE_CODE]
    assert finding.matrix_pillar is MatrixPillar.SSH_KEX
    assert evaluation.matrix.pillars[MatrixPillar.SSH_KEX].tier is CnsaTier.TRANSITION


def test_ssh_prestandard_pick_next_to_a_standard_option_is_noted_at_lower_severity() -> None:
    snapshot = _snapshot(
        ssh_probe=_ssh("mlkem768nistp256-sha256", "sntrup761x25519-sha512", "curve25519-sha256")
    )
    evaluation = evaluate_matrix(snapshot, CNSA)
    (preference,) = evaluation.matrix.preferences
    assert preference.status == "prestandard_preferred"
    (finding,) = [f for f in evaluation.findings if f.finding_code == PREFERENCE_CODE]
    assert finding.severity is Severity.LOW


@pytest.mark.parametrize(
    "kex",
    [
        ("curve25519-sha256", "ecdh-sha2-nistp384"),  # classical only
        ("sntrup761x25519-sha512", "curve25519-sha256"),  # pre-standard only: not "the standard"
        ("ext-info-s",),
    ],
)
def test_ssh_without_a_standard_post_quantum_option_has_nothing_to_prefer(
    kex: tuple[str, ...],
) -> None:
    assert _ssh_preferences(*kex).preferences == []


def test_ssh_configuration_order_is_used_when_there_is_no_probe() -> None:
    crypto = CryptoConfig(
        ssh=SSHConfig(enabled=True, kex_algorithms=["curve25519-sha256", "mlkem768x25519-sha256"])
    )
    matrix = evaluate_matrix(_snapshot(crypto=crypto, sources={"ssh": "ssh_cli"}), CNSA).matrix
    (preference,) = matrix.preferences
    assert preference.status == "pqc_preferred" and preference.source == "ssh_cli"


# -- storage and reports --------------------------------------------------------------


def test_matrices_stored_before_the_check_still_load() -> None:
    matrix = _ssh_preferences("mlkem768x25519-sha256", "curve25519-sha256")
    stored = matrix.model_dump(mode="json")
    stored.pop("preferences")
    assert RiskMatrix.model_validate(stored).preferences == []
    assert (
        RiskMatrix.model_validate(matrix.model_dump(mode="json")).preferences == matrix.preferences
    )


class _NotPreferredSource:
    mode = "test"

    def collect(self, address: str, vendor: str | None) -> HostSnapshot:
        probe = _probe(ServerPreferenceTls([X25519, X25519MLKEM768]))
        return _snapshot(tls_probes=[probe], sources={"tls": "tls_probe"})


def test_report_flags_hosts_whose_post_quantum_option_is_unused(client: TestClient) -> None:
    client.app.state.snapshot_source = _NotPreferredSource()  # type: ignore[attr-defined]
    created = client.post("/scan", json={"targets": ["10.0.0.9"], "eval_standard": "CNSA_2_0"})
    scan_id = created.json()["scan_id"]
    report = ScanReport.model_validate(client.get(f"/scans/{scan_id}/report").json())
    (host,) = report.hosts
    assert [f.finding_code for f in host.findings].count(PREFERENCE_CODE) == 1
    (row,) = build_view(report).rows
    assert [label for label, _ in row.notices] == ["PQ not preferred"]
    html = render_report_fragment(report)
    assert "PQ not preferred" in html and "available yet not used" in html
    cbom = client.get(f"/scans/{scan_id}/report?format=cbom").text
    assert "pqc_not_preferred" in cbom and "tcp/443: x25519" in cbom
    # Not a failure of the scan, and no tier change: still Transition.
    assert host.matrix_pillars[MatrixPillar.HTTPS_KEX] is CnsaTier.TRANSITION
