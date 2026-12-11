"""TLS prober: ClientHello structure, ServerHello/HRR parsing, group probing, matrix.

Most tests answer the prober's ClientHellos with canned ServerHello / HelloRetryRequest
records from an in-memory fake server. One test probes a real OpenSSL listener on
127.0.0.1 (allowed by the conftest network guard).
"""

from __future__ import annotations

import os
import socket
import ssl
import struct
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from certgen import key_pem, make_certificate
from netpqc.collectors.base import PlatformInfo
from netpqc.core.observations import SOURCE_TLS_PROBE
from netpqc.db.models import CnsaTier, MatrixPillar
from netpqc.discovery.tls_prober import (
    ECDHE_SUITES,
    HRR_RANDOM,
    RSA_SUITES,
    TLS13_SUITES,
    ProbeSocket,
    TlsProber,
    build_client_hello,
    parse_client_hello,
    parse_server_hello,
)
from netpqc.evaluators import HostSnapshot
from netpqc.evaluators.cnsa2 import evaluate_matrix

X25519, SECP256R1, SECP384R1 = 0x001D, 0x0017, 0x0018
X25519MLKEM768, MLKEM1024 = 0x11EC, 0x0202
TLS13, TLS12 = 0x0304, 0x0303


def server_hello(version: int, group: int | None = None, *, hrr: bool = False) -> bytes:
    extensions = b""
    if version == TLS13:
        extensions += struct.pack("!HHH", 43, 2, TLS13)
        if group is not None:
            extensions += struct.pack("!HHH", 51, 2, group)
    cipher = 0x1302 if version == TLS13 else 0xC030
    body = (
        struct.pack("!H", TLS12)
        + (HRR_RANDOM if hrr else os.urandom(32))
        + b"\x20"
        + bytes(32)
        + struct.pack("!HB", cipher, 0)
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16" + struct.pack("!HH", TLS12, len(handshake)) + handshake


def alert(description: int = 40) -> bytes:
    return bytes([21, 3, 3, 0, 2, 2, description])


class FakeTlsServer:
    """Answers each ClientHello like a server with the given versions and groups."""

    def __init__(self, versions: set[int], groups: set[int], *, rsa_key_transport: bool = False):
        self.versions = versions
        self.groups = groups
        self.rsa_key_transport = rsa_key_transport
        self.hellos: list[bytes] = []

    def respond(self, hello: bytes) -> bytes:
        self.hellos.append(hello)
        info = parse_client_hello(hello)
        common = [g for g in info.groups if g in self.groups]
        if TLS13 in info.supported_versions:
            if TLS13 not in self.versions or not common:
                return alert()
            # The prober sends no key share, so a supporting server asks for one.
            return server_hello(TLS13, common[0], hrr=True)
        if info.legacy_version not in self.versions:
            return alert(70)
        if common and any(s in ECDHE_SUITES for s in info.cipher_suites):
            return server_hello(info.legacy_version)
        if self.rsa_key_transport and any(s in RSA_SUITES for s in info.cipher_suites):
            return server_hello(info.legacy_version)
        return alert()

    def connect(self, address: str, port: int, timeout: float) -> ProbeSocket:
        server = self

        class _Socket:
            reply = b""

            def sendall(self, data: bytes, /) -> None:
                self.reply = server.respond(data)

            def recv(self, size: int, /) -> bytes:
                chunk, self.reply = self.reply[:size], self.reply[size:]
                return chunk

            def close(self) -> None:
                pass

        return _Socket()


def _prober(server: FakeTlsServer, certificate: bytes | None) -> TlsProber:
    return TlsProber(
        connector=server.connect,
        certificate_fetcher=lambda *_: (certificate, "TLS_AES_256_GCM_SHA384"),
    )


def _matrix(prober: TlsProber) -> dict[MatrixPillar, CnsaTier]:
    result = prober.probe("192.0.2.1", 443)
    assert result is not None
    snapshot = HostSnapshot(
        platform=PlatformInfo(vendor="unknown"),
        tls_probes=[result],
        sources={"tls": SOURCE_TLS_PROBE},
    )
    matrix = evaluate_matrix(snapshot).matrix
    return {p: r.tier for p, r in matrix.pillars.items()}


# -- wire format ----------------------------------------------------------------------


def test_tls13_client_hello_asks_for_a_retry() -> None:
    info = parse_client_hello(
        build_client_hello(
            version=TLS13, groups=[X25519MLKEM768], server_name="fw.example.internal"
        )
    )
    assert info.legacy_version == TLS12  # TLS 1.3 negotiates through supported_versions
    assert info.supported_versions == [TLS13]
    assert info.groups == [X25519MLKEM768]
    assert info.key_share_groups == []  # empty key_share: no key material is sent
    assert info.cipher_suites == list(TLS13_SUITES)
    assert info.server_name == "fw.example.internal"


def test_tls12_client_hello() -> None:
    info = parse_client_hello(build_client_hello(version=TLS12, groups=[SECP384R1]))
    assert info.legacy_version == TLS12
    assert info.supported_versions == [] and info.key_share_groups is None
    assert set(ECDHE_SUITES) <= set(info.cipher_suites)


def test_parse_server_hello_and_retry() -> None:
    retry = parse_server_hello(server_hello(TLS13, MLKEM1024, hrr=True)[9:])
    assert (retry.kind, retry.version, retry.selected_group) == ("hello_retry", TLS13, MLKEM1024)
    hello = parse_server_hello(server_hello(TLS12)[9:])
    assert (hello.kind, hello.version) == ("server_hello", TLS12)


# -- server profiles -------------------------------------------------------------------


def test_classical_server() -> None:
    server = FakeTlsServer({TLS13, TLS12}, {X25519, SECP256R1})
    prober = _prober(server, make_certificate("p256"))
    result = prober.probe("192.0.2.1", 443)
    assert result is not None
    assert result.versions == ["TLSv1.3", "TLSv1.2"]
    assert set(result.groups) == {"x25519", "secp256r1"}
    assert "X25519MLKEM768" in result.groups_tested
    assert result.certificate is not None and result.certificate.curve == "secp256r1"
    tiers = _matrix(prober)
    assert tiers[MatrixPillar.HTTPS_KEX] is CnsaTier.EXPOSED
    assert tiers[MatrixPillar.CERT_KEY] is CnsaTier.EXPOSED


def test_hybrid_x25519mlkem768_server() -> None:
    server = FakeTlsServer({TLS13}, {X25519MLKEM768, X25519})
    result = _prober(server, make_certificate("p384", hash_name="sha384")).probe("192.0.2.1", 443)
    assert result is not None
    assert result.versions == ["TLSv1.3"]
    assert set(result.groups) == {"X25519MLKEM768", "x25519"}
    tiers = _matrix(_prober(server, make_certificate("p384", hash_name="sha384")))
    assert tiers[MatrixPillar.HTTPS_KEX] is CnsaTier.TRANSITION
    assert tiers[MatrixPillar.CERT_KEY] is CnsaTier.LEGACY
    assert tiers[MatrixPillar.CNSA_APPROVAL] is CnsaTier.TRANSITION


def test_transcript_records_every_hello_and_answer() -> None:
    server = FakeTlsServer({TLS13, TLS12}, {X25519MLKEM768, X25519})
    result = _prober(server, make_certificate("p384", hash_name="sha384")).probe("192.0.2.1", 443)
    assert result is not None
    steps = {s.title: s for s in result.transcript}
    assert result.transcript[0].sent == "connect 192.0.2.1:443 (one connection per hello)"
    first = steps["TLS 1.3 ClientHello offering every group"]
    assert first.sent is not None and "(empty key_share)" in first.sent
    assert first.received is not None and first.received.startswith("HelloRetryRequest")
    accepted = steps["TLS 1.3 group X25519MLKEM768"]
    assert accepted.sent == (
        "ClientHello TLS 1.3 (empty key_share), supported_groups: X25519MLKEM768"
    )
    assert accepted.received == "HelloRetryRequest: server selects X25519MLKEM768"
    assert accepted.outcome == "accepted"
    refused = steps["TLS 1.3 group MLKEM1024"]
    assert refused.outcome == "refused" and (refused.received or "").startswith("Alert 40")
    assert steps["TLS 1.2 support"].outcome == "accepted"
    assert steps["TLS 1.1 support"].outcome == "refused"
    cert = steps["Certificate (one full handshake through the local OpenSSL)"]
    assert cert.received is not None and "public key: EC secp384r1" in cert.received
    # Cipher suite enumeration opens many connections but records one summary step per version.
    assert steps["TLSv1.3 cipher suites"].outcome == "accepted"
    assert steps["TLSv1.2 cipher suites"].outcome == "accepted"
    assert len(result.transcript) < len(server.hellos) + 2


def test_pure_mlkem1024_server() -> None:
    server = FakeTlsServer({TLS13}, {MLKEM1024})
    result = _prober(server, None).probe("192.0.2.1", 443)
    assert result is not None
    assert result.groups == ["MLKEM1024"]
    assert any("Certificate not retrieved" in n for n in result.notes)
    assert _matrix(_prober(server, None))[MatrixPillar.HTTPS_KEX] is CnsaTier.COMPLIANT


def test_legacy_rsa2048_tls12_server() -> None:
    server = FakeTlsServer({TLS12}, set(), rsa_key_transport=True)
    prober = _prober(server, make_certificate("rsa2048"))
    result = prober.probe("192.0.2.1", 443)
    assert result is not None
    assert result.versions == ["TLSv1.2"]
    assert result.groups == []
    assert any("TLS 1.3 not accepted" in n for n in result.notes)
    assert result.certificate is not None and result.certificate.key_bits == 2048
    tiers = _matrix(prober)
    assert tiers[MatrixPillar.HTTPS_KEX] is CnsaTier.EXPOSED  # RSA key transport
    assert tiers[MatrixPillar.CERT_KEY] is CnsaTier.EXPOSED
    assert tiers[MatrixPillar.CNSA_APPROVAL] is CnsaTier.EXPOSED


def test_closed_port_costs_one_connection() -> None:
    attempts: list[int] = []

    def refuse(address: str, port: int, timeout: float) -> ProbeSocket:
        attempts.append(port)
        raise ConnectionRefusedError

    prober = TlsProber(connector=refuse, certificate_fetcher=lambda *_: (None, None))
    assert prober.probe_ports("192.0.2.1", [443, 8443]) == []
    assert attempts == [443, 8443]


def test_garbage_response_is_not_tls() -> None:
    class Garbage:
        def sendall(self, data: bytes, /) -> None: ...

        def recv(self, size: int, /) -> bytes:
            return b"HTTP/1.1 400 Bad Request\r\n\r\n"

        def close(self) -> None: ...

    prober = TlsProber(connector=lambda *_: Garbage(), certificate_fetcher=lambda *_: (None, None))
    assert prober.probe("192.0.2.1", 443) is None


# -- real OpenSSL listener on localhost --------------------------------------------------


@pytest.fixture()
def tls_server(tmp_path: Path) -> Iterator[int]:
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert.write_bytes(make_certificate("p384", hash_name="sha384", pem=True))
    key.write_bytes(key_pem("p384"))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.2)
    stop = threading.Event()

    def handle(conn: socket.socket) -> None:
        conn.settimeout(2)
        try:
            with context.wrap_socket(conn, server_side=True):
                pass
        except (OSError, ssl.SSLError):
            pass  # the prober hangs up after the ServerHello
        finally:
            conn.close()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield listener.getsockname()[1]
    stop.set()
    thread.join()
    listener.close()


def test_probe_local_openssl_server(tls_server: int) -> None:
    result = TlsProber(timeout=2).probe("127.0.0.1", tls_server)
    assert result is not None
    assert result.versions[:2] == ["TLSv1.3", "TLSv1.2"]
    assert {"x25519", "secp384r1"} <= set(result.groups)
    if ssl.OPENSSL_VERSION_INFO >= (3, 5):
        assert "X25519MLKEM768" in result.groups  # on by default since OpenSSL 3.5
    assert result.certificate is not None
    assert (result.certificate.curve, result.certificate.signature_hash) == ("secp384r1", "sha384")
    assert result.negotiated_cipher
