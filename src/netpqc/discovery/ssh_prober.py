"""Credential-less SSH probing: offered algorithms and host keys, without logging in.

1. Exchange identification strings and read the server's KEXINIT (RFC 4253
   7.1): key exchange, host key, cipher and MAC lists.
2. For each host key type offered, run one key exchange up to the server's
   KEX reply (ECDH or DH), which carries the host key blob, then disconnect.
   The key size is read from the blob. NEWKEYS is never sent, so no session
   is established and no authentication is attempted.

Signatures are not verified: the probe only reports what the server presents.
Every exchange is recorded in the result's ``transcript``.
"""

from __future__ import annotations

import base64
import hashlib
import os
import socket
import struct
from collections.abc import Sequence
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

from netpqc.core.observations import HostKeyInfo, SshProbeResult
from netpqc.discovery.tls_prober import Connector, ProbeSocket
from netpqc.discovery.transcript import Clock, Transcript, name_list

CLIENT_ID = b"SSH-2.0-netpqc_probe\r\n"
MSG_IGNORE, MSG_DEBUG = 2, 4
MSG_KEXINIT = 20
MSG_KEX_INIT, MSG_KEX_REPLY = 30, 31  # same numbers for ECDH and DH
MAX_PACKET = 256 * 1024
MAX_HOST_KEY_PROBES = 4

# RFC 3526 2048-bit MODP group (diffie-hellman-group14-*), generator 2.
_GROUP14_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A087"
    "98E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637E"
    "D6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598D"
    "A48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4"
    "ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C"
    "9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
_ECDH_CURVES: dict[str, ec.EllipticCurve] = {
    "ecdh-sha2-nistp256": ec.SECP256R1(),
    "ecdh-sha2-nistp384": ec.SECP384R1(),
    "ecdh-sha2-nistp521": ec.SECP521R1(),
}
# Key exchanges this probe can drive, in preference order.
PROBE_KEX = (
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group14-sha1",
)


class SshProbeError(Exception):
    """The server's answer could not be parsed."""


# -- wire helpers -------------------------------------------------------------------


def _string(data: bytes) -> bytes:
    return struct.pack("!I", len(data)) + data


def _name_list(names: Sequence[str]) -> bytes:
    return _string(",".join(names).encode())


def _mpint(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 8) // 8, "big") if value else b""
    return _string(raw)


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.offset = data, 0

    def byte(self) -> int:
        if self.offset >= len(self.data):
            raise SshProbeError("truncated message")
        value = self.data[self.offset]
        self.offset += 1
        return value

    def string(self) -> bytes:
        if self.offset + 4 > len(self.data):
            raise SshProbeError("truncated string")
        (length,) = struct.unpack_from("!I", self.data, self.offset)
        start = self.offset + 4
        if start + length > len(self.data):
            raise SshProbeError("truncated string")
        self.offset = start + length
        return self.data[start : start + length]

    def name_list(self) -> list[str]:
        raw = self.string().decode("ascii", "replace")
        return [n for n in raw.split(",") if n]

    def mpint(self) -> int:
        return int.from_bytes(self.string(), "big", signed=True)


def packet(payload: bytes) -> bytes:
    """Unencrypted binary packet (RFC 4253 6) with block size 8."""
    padding = 8 - (len(payload) + 5) % 8
    if padding < 4:
        padding += 8
    return struct.pack("!IB", len(payload) + padding + 1, padding) + payload + os.urandom(padding)


@dataclass
class KexInit:
    kex_algorithms: list[str]
    host_key_algorithms: list[str]
    encryption_c2s: list[str]
    encryption_s2c: list[str]
    mac_c2s: list[str]
    mac_s2c: list[str]
    compression_c2s: list[str]
    compression_s2c: list[str]


def parse_kexinit(payload: bytes) -> KexInit:
    reader = _Reader(payload)
    if reader.byte() != MSG_KEXINIT:
        raise SshProbeError("expected KEXINIT")
    reader.offset += 16  # cookie
    lists = [reader.name_list() for _ in range(10)]
    return KexInit(*lists[:8])


def build_kexinit(server: KexInit, kex: str, host_key_algorithm: str) -> bytes:
    """Our KEXINIT: one key exchange and one host key type; the server's own ciphers."""
    return (
        bytes([MSG_KEXINIT])
        + os.urandom(16)
        + _name_list([kex])
        + _name_list([host_key_algorithm])
        + _name_list(server.encryption_c2s)
        + _name_list(server.encryption_s2c)
        + _name_list(server.mac_c2s)
        + _name_list(server.mac_s2c)
        + _name_list(server.compression_c2s)
        + _name_list(server.compression_s2c)
        + _name_list([])
        + _name_list([])
        + b"\x00"
        + b"\x00\x00\x00\x00"
    )


def parse_host_key(blob: bytes, algorithm: str) -> HostKeyInfo:
    """Key type and size from an SSH public key blob (RFC 4253 6.6, RFC 5656, RFC 8709)."""
    reader = _Reader(blob)
    key_type = reader.string().decode("ascii", "replace")
    bits: int | None = None
    curve: str | None = None
    if key_type == "ssh-rsa":
        reader.mpint()  # exponent
        bits = reader.mpint().bit_length()
    elif key_type.startswith("ecdsa-sha2-"):
        curve = reader.string().decode("ascii", "replace")
        bits = {"nistp256": 256, "nistp384": 384, "nistp521": 521}.get(curve)
    elif key_type == "ssh-ed25519":
        bits = 256
    elif key_type == "ssh-ed448":
        bits = 456
    elif key_type == "ssh-dss":
        bits = reader.mpint().bit_length()
    return HostKeyInfo(
        algorithm=algorithm,
        key_type=key_type,
        bits=bits,
        curve=curve,
        fingerprint=fingerprint(blob),
    )


def fingerprint(blob: bytes) -> str:
    """OpenSSH-style SHA-256 fingerprint of a public key blob."""
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii")
    return "SHA256:" + digest.rstrip("=")


def describe_host_key(key: HostKeyInfo) -> str:
    """'ecdsa-sha2-nistp384 384-bit nistp384' (as shown in reports)."""
    parts = [key.key_type, f"{key.bits}-bit" if key.bits else None, key.curve]
    return " ".join(p for p in parts if p)


def describe_kexinit(server: KexInit) -> str:
    lists = [
        name_list("kex", server.kex_algorithms),
        name_list("hostkey", server.host_key_algorithms),
        name_list("ciphers (server to client)", server.encryption_s2c),
    ]
    if server.encryption_c2s != server.encryption_s2c:
        lists.append(name_list("ciphers (client to server)", server.encryption_c2s))
    lists.append(name_list("macs (server to client)", server.mac_s2c))
    if server.mac_c2s != server.mac_s2c:
        lists.append(name_list("macs (client to server)", server.mac_c2s))
    lists.append(name_list("compression", server.compression_s2c))
    return "\n".join(lists)


def _kex_messages(kex: str) -> tuple[str, str]:
    if kex.startswith("curve25519") or kex in _ECDH_CURVES:
        return "SSH_MSG_KEX_ECDH_INIT", "SSH_MSG_KEX_ECDH_REPLY"
    return "SSH_MSG_KEXDH_INIT", "SSH_MSG_KEXDH_REPLY"


def _client_kex_init(kex: str) -> bytes:
    if kex.startswith("curve25519"):
        public = x25519.X25519PrivateKey.generate().public_key()
        point = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return bytes([MSG_KEX_INIT]) + _string(point)
    if kex in _ECDH_CURVES:
        public_ec = ec.generate_private_key(_ECDH_CURVES[kex]).public_key()
        point = public_ec.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        return bytes([MSG_KEX_INIT]) + _string(point)
    exponent = int.from_bytes(os.urandom(32), "big")
    return bytes([MSG_KEX_INIT]) + _mpint(pow(2, exponent, _GROUP14_P))


# -- connection -------------------------------------------------------------------


class _Session:
    def __init__(self, sock: ProbeSocket) -> None:
        self.sock = sock
        self.buffer = b""

    def _fill(self, size: int) -> None:
        while len(self.buffer) < size:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise SshProbeError("connection closed by server")
            self.buffer += chunk
            if len(self.buffer) > MAX_PACKET:
                raise SshProbeError("server sent too much data")

    def banner(self) -> str:
        """Send our identification string and return the server's (RFC 4253 4.2)."""
        self.sock.sendall(CLIENT_ID)
        for _ in range(32):  # servers may send other lines first
            while b"\n" not in self.buffer:
                self._fill(len(self.buffer) + 1)
            line, self.buffer = self.buffer.split(b"\n", 1)
            text = line.rstrip(b"\r").decode("ascii", "replace")
            if text.startswith("SSH-"):
                return text
        raise SshProbeError("no SSH identification string")

    def read_packet(self) -> bytes:
        while True:
            self._fill(5)
            length, padding = struct.unpack_from("!IB", self.buffer, 0)
            if not 5 <= length <= MAX_PACKET:
                raise SshProbeError("invalid packet length")
            self._fill(4 + length)
            payload = self.buffer[5 : 4 + length - padding]
            self.buffer = self.buffer[4 + length :]
            if payload and payload[0] in (MSG_IGNORE, MSG_DEBUG):
                continue
            return payload

    def send(self, payload: bytes) -> None:
        self.sock.sendall(packet(payload))


def _connect(address: str, port: int, timeout: float) -> ProbeSocket:
    sock = socket.create_connection((address, port), timeout=timeout)
    sock.settimeout(timeout)
    return sock


def _representatives(host_key_algorithms: Sequence[str]) -> list[str]:
    """One algorithm per key type, strongest signature first, at most MAX_HOST_KEY_PROBES."""
    families: dict[str, str] = {}
    for algorithm in host_key_algorithms:
        if algorithm.startswith("x509v3-") or "-cert-" in algorithm:
            continue  # needs certificate handling; rated by name only
        family = "rsa" if algorithm in ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa") else algorithm
        families.setdefault(family, algorithm)
    return list(families.values())[:MAX_HOST_KEY_PROBES]


def _failure(exc: Exception) -> str:
    detail = str(exc)
    return f"failed: {type(exc).__name__}" + (f": {detail}" if detail else "")


class SshProber:
    def __init__(
        self, *, timeout: float = 5.0, connector: Connector = _connect, clock: Clock | None = None
    ) -> None:
        self.timeout = timeout
        self.connector = connector
        self.clock = clock

    def _open(
        self, address: str, port: int, transcript: Transcript | None = None
    ) -> tuple[ProbeSocket, _Session, str, KexInit]:
        """Connect, swap identification strings and read KEXINIT (recorded if ``transcript``)."""
        started = transcript.now() if transcript else None
        target = f"{address}:{port}"
        try:
            sock = self.connector(address, port, self.timeout)
        except OSError as exc:
            if transcript:
                transcript.add("TCP connect", sent=f"connect {target}", received=_failure(exc),
                               outcome="error", at=started)  # fmt: skip
            raise
        if transcript:
            transcript.add(
                "TCP connect",
                sent=f"connect {target}",
                received=f"connected to {target}",
                outcome="accepted",
                at=started,
            )
        step = "SSH banner"
        try:
            session = _Session(sock)
            started = transcript.now() if transcript else None
            banner = session.banner()
            if transcript:
                transcript.add(step, sent=CLIENT_ID.decode().strip(), received=banner, at=started)
            step = "SSH KEXINIT (algorithms the server offers)"
            started = transcript.now() if transcript else None
            server = parse_kexinit(session.read_packet())
            if transcript:
                transcript.add(step, sent="read SSH_MSG_KEXINIT", received=describe_kexinit(server),
                               outcome="accepted", at=started)  # fmt: skip
        except Exception as exc:
            if transcript:
                transcript.add(step, received=_failure(exc), outcome="error", at=started)
            sock.close()
            raise
        return sock, session, banner, server

    def _host_key(
        self, address: str, port: int, algorithm: str, kex: str, transcript: Transcript
    ) -> HostKeyInfo:
        title = f"Host key {algorithm} (new connection)"
        init, reply_name = _kex_messages(kex)
        sent = f"KEXINIT kex={kex} hostkey={algorithm}\n{init} (ephemeral public key)"
        started = transcript.now()
        try:
            sock, session, _, server = self._open(address, port)
        except (OSError, SshProbeError) as exc:
            transcript.add(title, sent=sent, received=_failure(exc), outcome="error", at=started)
            raise
        try:
            session.send(build_kexinit(server, kex, algorithm))
            session.send(_client_kex_init(kex))
            reply = _Reader(session.read_packet())
            if reply.byte() != MSG_KEX_REPLY:
                raise SshProbeError("server did not send a key exchange reply")
            key = parse_host_key(reply.string(), algorithm)
        except (OSError, SshProbeError) as exc:
            transcript.add(title, sent=sent, received=_failure(exc), outcome="error", at=started)
            raise
        finally:
            sock.close()
        received = (
            f"{reply_name}: {describe_host_key(key)}\n{key.fingerprint}\n"
            "disconnected before NEWKEYS: no session, no authentication"
        )
        transcript.add(title, sent=sent, received=received, outcome="accepted", at=started)
        return key

    def probe(self, address: str, port: int = 22) -> SshProbeResult:
        """KEXINIT lists and host keys. A closed port gives an empty result with a note."""
        transcript = Transcript(self.clock) if self.clock else Transcript()
        try:
            sock, _, banner, server = self._open(address, port, transcript)
        except (OSError, SshProbeError) as exc:
            reason = f" ({exc.strerror})" if isinstance(exc, OSError) and exc.strerror else ""
            return SshProbeResult(
                port=port,
                notes=[f"No SSH server answered: {type(exc).__name__}{reason}"],
                transcript=transcript.result(),
            )
        sock.close()
        transcript.add("Disconnect", sent="close",
                       received="closed after KEXINIT: no key exchange, no login")  # fmt: skip
        result = SshProbeResult(
            port=port,
            banner=banner[:255],
            kex_algorithms=server.kex_algorithms,
            host_key_algorithms=server.host_key_algorithms,
            encryption_algorithms=list(
                dict.fromkeys(server.encryption_s2c + server.encryption_c2s)
            ),
            mac_algorithms=list(dict.fromkeys(server.mac_s2c + server.mac_c2s)),
        )
        kex = next((k for k in PROBE_KEX if k in server.kex_algorithms), None)
        if kex is None:
            result.notes.append("No key exchange the probe supports; host key sizes not read.")
        else:
            for algorithm in _representatives(server.host_key_algorithms):
                try:
                    result.host_keys.append(
                        self._host_key(address, port, algorithm, kex, transcript)
                    )
                except (OSError, SshProbeError) as exc:
                    result.notes.append(f"Host key {algorithm} not read: {type(exc).__name__}")
        result.transcript = transcript.result()
        return result
