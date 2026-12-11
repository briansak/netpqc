"""Credential-less SSH probe: KEXINIT parsing, host key blobs, a local paramiko server."""

from __future__ import annotations

import base64
import hashlib
import os
import socket
import struct
import threading
from collections.abc import Iterator

import paramiko
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from netpqc.collectors.base import PlatformInfo
from netpqc.db.models import CnsaTier, MatrixPillar
from netpqc.discovery.ssh_prober import (
    MSG_KEXINIT,
    SshProber,
    build_kexinit,
    fingerprint,
    packet,
    parse_host_key,
    parse_kexinit,
)
from netpqc.evaluators import HostSnapshot
from netpqc.evaluators.cnsa2 import evaluate_matrix


def _names(*names: str) -> bytes:
    raw = ",".join(names).encode()
    return struct.pack("!I", len(raw)) + raw


def server_kexinit(kex: list[str], host_keys: list[str]) -> bytes:
    return (
        bytes([MSG_KEXINIT])
        + os.urandom(16)
        + _names(*kex)
        + _names(*host_keys)
        + _names("aes256-gcm@openssh.com", "aes128-ctr") * 2
        + _names("hmac-sha2-512") * 2
        + _names("none") * 2
        + _names() * 2
        + b"\x00\x00\x00\x00\x00"
    )


def test_parse_kexinit() -> None:
    payload = server_kexinit(
        ["mlkem768x25519-sha256", "curve25519-sha256", "kex-strict-s-v00@openssh.com"],
        ["ssh-ed25519", "rsa-sha2-512"],
    )
    kexinit = parse_kexinit(payload)
    assert kexinit.kex_algorithms[0] == "mlkem768x25519-sha256"
    assert kexinit.host_key_algorithms == ["ssh-ed25519", "rsa-sha2-512"]
    assert kexinit.encryption_s2c == ["aes256-gcm@openssh.com", "aes128-ctr"]

    ours = parse_kexinit(build_kexinit(kexinit, "curve25519-sha256", "rsa-sha2-512"))
    assert ours.kex_algorithms == ["curve25519-sha256"]
    assert ours.host_key_algorithms == ["rsa-sha2-512"]


def test_packet_padding() -> None:
    framed = packet(b"\x14" + bytes(40))
    length, padding = struct.unpack_from("!IB", framed)
    assert len(framed) == 4 + length and len(framed) % 8 == 0 and padding >= 4


def test_parse_host_key_blobs() -> None:
    rsa = paramiko.RSAKey.generate(2048)
    info = parse_host_key(rsa.asbytes(), "rsa-sha2-512")
    assert (info.key_type, info.bits) == ("ssh-rsa", 2048)
    ecdsa = paramiko.ECDSAKey.generate(curve=ec.SECP384R1())
    info = parse_host_key(ecdsa.asbytes(), "ecdsa-sha2-nistp384")
    assert (info.key_type, info.curve, info.bits) == ("ecdsa-sha2-nistp384", "nistp384", 384)


def test_closed_port() -> None:
    def refuse(address: str, port: int, timeout: float) -> socket.socket:
        raise ConnectionRefusedError

    result = SshProber(connector=refuse).probe("192.0.2.1")
    assert result.banner is None
    assert "No SSH server answered" in result.notes[0]
    [step] = result.transcript
    assert step.title == "TCP connect" and step.outcome == "error"
    assert step.sent == "connect 192.0.2.1:22" and step.received == "failed: ConnectionRefusedError"


# -- local paramiko server ---------------------------------------------------------------


class _NoAuth(paramiko.ServerInterface):  # type: ignore[misc]  # paramiko is untyped
    authenticated: list[str] = []

    def get_allowed_auths(self, username: str) -> str:
        return "password"

    def check_auth_password(self, username: str, password: str) -> int:
        self.authenticated.append(username)
        return int(paramiko.AUTH_FAILED)


@pytest.fixture(scope="module")
def ssh_server() -> Iterator[int]:
    keys = [
        paramiko.RSAKey.generate(2048),
        paramiko.ECDSAKey.generate(curve=ec.SECP384R1()),
    ]
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.2)
    stop = threading.Event()

    def handle(conn: socket.socket) -> None:
        transport = paramiko.Transport(conn)
        for key in keys:
            transport.add_server_key(key)
        try:
            transport.start_server(server=_NoAuth())
        except (paramiko.SSHException, EOFError, OSError):
            pass  # the probe disconnects after the KEX reply
        finally:
            transport.close()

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


def test_probe_local_server(ssh_server: int) -> None:
    result = SshProber(timeout=5).probe("127.0.0.1", ssh_server)
    assert result.banner is not None and result.banner.startswith("SSH-2.0-paramiko")
    assert result.kex_algorithms and result.host_key_algorithms
    keys = {(k.key_type, k.bits) for k in result.host_keys}
    assert ("ssh-rsa", 2048) in keys
    assert ("ecdsa-sha2-nistp384", 384) in keys
    assert _NoAuth.authenticated == []  # never logged in

    snapshot = HostSnapshot(platform=PlatformInfo(vendor="unknown"), ssh_probe=result)
    pillars = evaluate_matrix(snapshot).matrix.pillars
    # RSA-2048 is offered next to P-384, so the host key pillar is exposed under CNSA 2.0.
    assert pillars[MatrixPillar.HOST_KEY].tier is CnsaTier.EXPOSED
    assert pillars[MatrixPillar.HOST_KEY].source == "ssh_probe"
    assert "ecdsa-sha2-nistp384 (P-384)" in [
        a.name for a in pillars[MatrixPillar.HOST_KEY].assessments
    ]


def test_probe_records_an_evidence_transcript(ssh_server: int) -> None:
    result = SshProber(timeout=5).probe("127.0.0.1", ssh_server)
    steps = result.transcript
    titles = [s.title for s in steps]
    assert titles[:4] == [
        "TCP connect",
        "SSH banner",
        "SSH KEXINIT (algorithms the server offers)",
        "Disconnect",
    ]
    assert steps[0].received == f"connected to 127.0.0.1:{ssh_server}"
    assert steps[1].sent == "SSH-2.0-netpqc_probe" and steps[1].received == result.banner
    kexinit = steps[2].received or ""
    assert kexinit.startswith("kex:\n  ") and "\nhostkey:\n  " in kexinit
    assert all(f"  {name}" in kexinit for name in result.kex_algorithms)
    # One step per host key exchange, with the fingerprint; never past NEWKEYS.
    key_steps = [s for s in steps if s.title.startswith("Host key ")]
    assert len(key_steps) == len(result.host_keys) == 2
    for step, key in zip(key_steps, result.host_keys, strict=True):
        assert step.outcome == "accepted"
        assert key.fingerprint and key.fingerprint.startswith("SHA256:")
        assert key.fingerprint in (step.received or "")
        assert "no session, no authentication" in (step.received or "")
    assert [s.at for s in steps] == sorted(s.at for s in steps)
    assert _NoAuth.authenticated == []


def test_fingerprint_matches_openssh() -> None:
    key = paramiko.ECDSAKey.generate(curve=ec.SECP384R1())
    blob = key.asbytes()
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    assert fingerprint(blob) == f"SHA256:{digest}"
    assert parse_host_key(blob, "ecdsa-sha2-nistp384").fingerprint == fingerprint(blob)
