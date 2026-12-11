"""Replays of captures from real servers (``tests/lab/*.json``).

Each capture is what a lab server sent to the probes. The checks compare netpqc's reading
with ``facts``, which were read from the server itself (``sshd -T`` inside the container,
``openssl s_client`` from a separate OpenSSL), not copied from netpqc's own output. To add a
capture: ``python -m netpqc.discovery.capture --help``, then write the facts by hand.
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

import pytest

from netpqc.core.vault import EnvCredentialProvider
from netpqc.db.models import CnsaTier, MatrixPillar
from netpqc.discovery import DiscoveryOrchestrator, DiscoverySettings
from netpqc.discovery.capture import (
    Capture,
    Recording,
    ReplayExhausted,
    load_capture,
    recording_connector,
    replay_connector,
    ssh_prober_for,
    tls_prober_for,
)
from netpqc.discovery.methods import HostTarget, normalize_methods
from netpqc.evaluators import HostSnapshot, default_registry, evaluate_host
from netpqc.evaluators.cnsa2 import evaluate_matrix

LAB = Path(__file__).parent / "lab"
CAPTURES = {p.stem: load_capture(p) for p in sorted(LAB.glob("*.json"))}
SSH = {n: c for n, c in CAPTURES.items() if c.ssh}
TLS = {n: c for n, c in CAPTURES.items() if c.tls}
SSH_MARKERS = {"ext-info-s", "kex-strict-s-v00@openssh.com"}  # sent in the list, not algorithms


def snapshot_from(capture: Capture) -> HostSnapshot:
    """Run a scan of the recorded host with the probes answering from the capture."""
    kwargs: dict[str, Any] = {}
    methods: list[str] = []
    if capture.ssh:
        kwargs["ssh_prober"] = ssh_prober_for(capture)
        methods.append("ssh_probe")
    if capture.tls:
        kwargs["tls_prober"] = tls_prober_for(capture)
        methods.append("tls_probe")
    settings = DiscoverySettings(tls_ports=tuple(r.port for r in capture.tls) or (443,))
    orchestrator = DiscoveryOrchestrator(EnvCredentialProvider({}), settings, **kwargs)
    target = HostTarget("127.0.0.1", None, normalize_methods(methods))
    return orchestrator.collect_target(target)


def test_there_are_captures() -> None:
    assert len(SSH) >= 4 and len(TLS) >= 2


@pytest.mark.parametrize("name", sorted(CAPTURES))
def test_capture_files_are_complete(name: str) -> None:
    capture = CAPTURES[name]
    assert capture.name == name and capture.source and capture.facts
    assert capture.schema_version == 1


# -- SSH ------------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(SSH))
def test_ssh_probe_reads_what_the_server_is_configured_to_offer(name: str) -> None:
    capture = SSH[name]
    result = ssh_prober_for(capture).probe("127.0.0.1")
    assert result.notes == []
    offered = [k for k in result.kex_algorithms if k not in SSH_MARKERS]
    assert offered == capture.facts["kexalgorithms"]


@pytest.mark.parametrize("name", sorted(SSH))
def test_a_linux_server_is_identified_and_reaches_the_rules(name: str) -> None:
    capture = SSH[name]
    snapshot = snapshot_from(capture)
    expected: dict[str, str] = capture.facts["identity"]  # type: ignore[assignment]
    platform = snapshot.platform
    assert (platform.vendor, platform.os_name, platform.os_version) == (
        expected["vendor"],
        expected["os_name"],
        expected["os_version"],
    )
    assert snapshot.sources["vendor"] == "ssh_banner"
    findings = evaluate_host(snapshot, default_registry())
    assert not [f for f in findings if f.protocol == "rules"]


@pytest.mark.parametrize("name", sorted(SSH))
def test_every_lab_openssh_offers_a_post_quantum_exchange(name: str) -> None:
    capture = SSH[name]
    snapshot = snapshot_from(capture)
    pillar = evaluate_matrix(snapshot).matrix.pillars[MatrixPillar.SSH_KEX]
    assert pillar.tier is CnsaTier.TRANSITION
    # Hosts below the upstream floor are not marked unknown when the server shows the exchange.
    findings = evaluate_host(snapshot, default_registry())
    assert not [f for f in findings if "below the minimum" in f.description]


def test_ubuntu_2204_backports_what_upstream_added_in_9_0() -> None:
    snapshot = snapshot_from(SSH["ubuntu2204-openssh"])
    assert snapshot.platform.os_version == "8.9p1"  # upstream floor is 9.0
    assert snapshot.ssh_probe is not None
    assert "sntrup761x25519-sha512@openssh.com" in snapshot.ssh_probe.kex_algorithms


def test_debian_13_offers_ml_kem_and_the_vendor_path_says_so() -> None:
    snapshot = snapshot_from(SSH["debian13-openssh"])
    assert snapshot.ssh_probe is not None
    assert snapshot.ssh_probe.kex_algorithms[0] == "mlkem768x25519-sha256"
    rules = default_registry().select_platform(snapshot.platform)
    notes = evaluate_matrix(snapshot, rules=rules).matrix.pillars[MatrixPillar.SSH_KEX].notes
    assert any(
        "mlkem768x25519-sha256" in n and "present in the installed release" in n for n in notes
    )


def test_debian_12_and_ubuntu_2404_lack_ml_kem_as_upstream_says_before_9_9() -> None:
    for name in ("debian12-openssh", "ubuntu2404-openssh"):
        snapshot = snapshot_from(SSH[name])
        assert snapshot.ssh_probe is not None
        assert "mlkem768x25519-sha256" not in snapshot.ssh_probe.kex_algorithms
        rules = default_registry().select_platform(snapshot.platform)
        notes = evaluate_matrix(snapshot, rules=rules).matrix.pillars[MatrixPillar.SSH_KEX].notes
        assert any("first in release 9.9" in n for n in notes)


# -- TLS ------------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(TLS))
def test_tls_probe_agrees_with_openssl_about_the_hybrid_group(name: str) -> None:
    capture = TLS[name]
    (result,) = tls_prober_for(capture).probe_ports("127.0.0.1", [capture.tls[0].port])
    assert ("X25519MLKEM768" in result.groups) is capture.facts["x25519mlkem768_accepted"]
    assert result.versions == ["TLSv1.3", "TLSv1.2"]
    assert result.certificate is not None


def test_a_stock_nginx_with_openssl_3_0_is_classical_and_3_5_is_hybrid() -> None:
    old = evaluate_matrix(snapshot_from(TLS["nginx-openssl30"])).matrix.pillars
    new = evaluate_matrix(snapshot_from(TLS["nginx-openssl35"])).matrix.pillars
    assert old[MatrixPillar.HTTPS_KEX].tier is CnsaTier.EXPOSED
    assert new[MatrixPillar.HTTPS_KEX].tier is CnsaTier.TRANSITION


# -- the recorder ---------------------------------------------------------------------


class _Echo:
    def __init__(self, reply: bytes) -> None:
        self.reply = reply
        self.closed = False

    def sendall(self, data: bytes, /) -> None:
        pass

    def recv(self, size: int, /) -> bytes:
        chunk, self.reply = self.reply[:size], self.reply[size:]
        return chunk

    def close(self) -> None:
        self.closed = True


def test_recording_and_replay_round_trip() -> None:
    recording = Recording(port=2222)
    connect = recording_connector(recording, lambda a, p, t: _Echo(b"SSH-2.0-Test\r\nmore"))
    sock = connect("h", 2222, 1.0)
    sock.sendall(b"hello")
    assert sock.recv(5) + sock.recv(100) == b"SSH-2.0-Test\r\nmore"
    sock.close()
    (exchange,) = recording.exchanges
    assert base64.b64decode(exchange.sent[0]) == b"hello"

    again = replay_connector(recording)("h", 2222, 1.0)
    assert again.recv(100) == b"SSH-2.0-Test\r\nmore" and again.recv(100) == b""


def test_replay_fails_loudly_when_the_probe_no_longer_matches_the_recording() -> None:
    recorded = Recording(port=443)
    recording_connector(recorded, lambda a, p, t: _Echo(b""))("h", 443, 1.0)
    connect = replay_connector(recorded)
    connect("h", 443, 1.0)
    with pytest.raises(ReplayExhausted):
        connect("h", 443, 1.0)  # a second connection that was never recorded
    with pytest.raises(ReplayExhausted):
        replay_connector(recorded)("h", 8443, 1.0)  # a different port than recorded


# -- cipher suites: accepted, and supported versus enforced -----------------------------


@pytest.mark.parametrize("name", sorted(TLS))
def test_probe_enumerates_the_suites_nmap_reads_from_the_server(name: str) -> None:
    capture = TLS[name]
    (result,) = tls_prober_for(capture).probe_ports("127.0.0.1", [capture.tls[0].port])
    expected: dict[str, Any] = capture.facts["accepted_suites"]  # type: ignore[assignment]
    assert sorted(result.cipher_suites["TLSv1.3"]) == sorted(expected["TLSv1.3"])
    assert sorted(result.cipher_suites["TLSv1.2"]) == sorted(expected["TLSv1.2"])


def _support(name: str) -> dict[str, str]:
    matrix = evaluate_matrix(snapshot_from(TLS[name])).matrix
    assert matrix.symmetric is not None
    return {g.label: g.status for g in matrix.symmetric.support_groups}


def test_aes_256_only_server_enforces_a_compliant_cipher() -> None:
    assert _support("nginx-aes256-only") == {"TLS tcp/22445 cipher suites": "enforced"}


def test_stock_nginx_supports_a_compliant_cipher_but_does_not_enforce_it() -> None:
    for name, port in (("nginx-openssl30", 22443), ("nginx-openssl35", 22444)):
        assert _support(name) == {f"TLS tcp/{port} cipher suites": "configurable"}


def test_aes_128_only_server_has_no_compliant_cipher_to_configure() -> None:
    assert _support("nginx-aes128-only") == {"TLS tcp/22446 cipher suites": "unsupported"}
    matrix = evaluate_matrix(snapshot_from(TLS["nginx-aes128-only"])).matrix
    assert matrix.symmetric is not None
    assert "Configuration cannot fix" in (matrix.symmetric.remediation or "")


def test_support_matches_what_was_verified_on_the_server() -> None:
    for name, capture in TLS.items():
        if "cipher_support" in capture.facts:
            (label,) = _support(name).values()
            assert label == capture.facts["cipher_support"]
