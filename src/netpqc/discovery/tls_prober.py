"""Credential-less TLS probing: versions, key exchange groups, certificate.

Group support is tested with hand-built ClientHellos, one group at a time, so
groups the local OpenSSL does not implement (ML-KEM, Kyber drafts) can still be
detected:

- TLS 1.3: ``supported_groups = [G]`` with an *empty* ``key_share``. A server
  that supports G answers with a HelloRetryRequest selecting G (RFC 8446
  4.1.4); otherwise it sends an alert. No key material is needed.
- TLS 1.2: ECDHE-only cipher suites with ``supported_groups = [G]``. A
  ServerHello means G was accepted.

The first hello offers every group with post-quantum ones first; the group the server
answers with is recorded as ``preferred_group`` (used to spot post-quantum groups that
are supported but not preferred).

Each probe reads only up to the ServerHello and then closes the connection; no
key exchange completes and no application data is sent. The certificate and
negotiated cipher come from one ordinary handshake through ``ssl`` (no
certificate validation, no data sent). Every exchange is recorded in the
result's ``transcript``.
"""

from __future__ import annotations

import os
import socket
import ssl
import struct
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from netpqc.core.observations import (
    CHAIN_STATUS_LABELS,
    CertificateInfo,
    StepOutcome,
    TlsProbeResult,
    chain_role,
    classify_chain,
)
from netpqc.discovery.certs import parse_certificate
from netpqc.discovery.transcript import Clock, Transcript
from netpqc.standards import Catalog, default_catalog

DEFAULT_TLS_PORTS = (443, 8443, 6443, 9443)

CONTENT_ALERT = 21
CONTENT_HANDSHAKE = 22
HANDSHAKE_CLIENT_HELLO = 1
HANDSHAKE_SERVER_HELLO = 2

EXT_SERVER_NAME = 0
EXT_SUPPORTED_GROUPS = 10
EXT_EC_POINT_FORMATS = 11
EXT_SIGNATURE_ALGORITHMS = 13
EXT_EXTENDED_MASTER_SECRET = 23
EXT_SUPPORTED_VERSIONS = 43
EXT_PSK_KEY_EXCHANGE_MODES = 45
EXT_KEY_SHARE = 51
EXT_RENEGOTIATION_INFO = 0xFF01

TLS_VERSIONS = {0x0304: "TLSv1.3", 0x0303: "TLSv1.2", 0x0302: "TLSv1.1", 0x0301: "TLSv1.0"}
# RFC 8446 4.1.3: the special ServerHello.random of a HelloRetryRequest.
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

TLS13_SUITES = (0x1302, 0x1301, 0x1303)
ECDHE_SUITES = (
    0xC02C, 0xC030, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8,
    0xC024, 0xC028, 0xC023, 0xC027, 0xC00A, 0xC014, 0xC009, 0xC013,
)  # fmt: skip
RSA_SUITES = (0x009D, 0x009C, 0x0035, 0x002F, 0x000A)
# Every suite the cipher enumeration offers (the server's choice each round is removed).
TLS13_CANDIDATES = (0x1302, 0x1301, 0x1303, 0x1304)
TLS12_CANDIDATES = (
    *ECDHE_SUITES,
    0x009F, 0x009E, 0x006B, 0x0067, 0x0039, 0x0033, 0xCCAA,  # DHE-RSA
    *RSA_SUITES,
    0x003D, 0x003C,  # RSA with SHA-256 CBC
    0xC012, 0xC008, 0x0016,  # 3DES
)  # fmt: skip
MAX_ENUMERATED_SUITES = 40
SIGNATURE_SCHEMES = (
    0x0905, 0x0906, 0x0904,  # ML-DSA-65/87/44 (draft-ietf-tls-mldsa)
    0x0403, 0x0503, 0x0603, 0x0807, 0x0808,
    0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201, 0x0203,
)  # fmt: skip

MAX_RESPONSE_BYTES = 64 * 1024

# Names for the transcript (IANA for TLS 1.3 suites, OpenSSL for the rest).
SUITE_NAMES = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256", 0x1304: "TLS_AES_128_CCM_SHA256",
    0x009F: "DHE-RSA-AES256-GCM-SHA384", 0x009E: "DHE-RSA-AES128-GCM-SHA256",
    0x006B: "DHE-RSA-AES256-SHA256", 0x0067: "DHE-RSA-AES128-SHA256",
    0x0039: "DHE-RSA-AES256-SHA", 0x0033: "DHE-RSA-AES128-SHA", 0xCCAA: "DHE-RSA-CHACHA20-POLY1305",
    0x003D: "AES256-SHA256", 0x003C: "AES128-SHA256",
    0xC012: "ECDHE-RSA-DES-CBC3-SHA", 0xC008: "ECDHE-ECDSA-DES-CBC3-SHA",
    0x0016: "DHE-RSA-DES-CBC3-SHA",
    0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384", 0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02F: "ECDHE-RSA-AES128-GCM-SHA256",
    0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305", 0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305",
    0xC024: "ECDHE-ECDSA-AES256-SHA384", 0xC028: "ECDHE-RSA-AES256-SHA384",
    0xC023: "ECDHE-ECDSA-AES128-SHA256", 0xC027: "ECDHE-RSA-AES128-SHA256",
    0xC00A: "ECDHE-ECDSA-AES256-SHA", 0xC014: "ECDHE-RSA-AES256-SHA",
    0xC009: "ECDHE-ECDSA-AES128-SHA", 0xC013: "ECDHE-RSA-AES128-SHA",
    0x009D: "AES256-GCM-SHA384", 0x009C: "AES128-GCM-SHA256", 0x0035: "AES256-SHA",
    0x002F: "AES128-SHA", 0x000A: "DES-CBC3-SHA",
}  # fmt: skip
ALERT_NAMES = {
    0: "close_notify", 10: "unexpected_message", 40: "handshake_failure",
    47: "illegal_parameter", 50: "decode_error", 70: "protocol_version",
    71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback",
    109: "missing_extension", 112: "unrecognized_name",
}  # fmt: skip


class ProbeSocket(Protocol):
    def sendall(self, data: bytes, /) -> None: ...
    def recv(self, size: int, /) -> bytes: ...
    def close(self) -> None: ...


Connector = Callable[[str, int, float], ProbeSocket]
# (leaf DER, negotiated cipher), optionally with a third item: every certificate the server
# sent, leaf first (empty when the local OpenSSL cannot show the chain).
CertificateFetcher = Callable[
    [str, int, str | None, float],
    tuple[bytes | None, str | None] | tuple[bytes | None, str | None, list[bytes]],
]


def _connect(address: str, port: int, timeout: float) -> ProbeSocket:
    sock = socket.create_connection((address, port), timeout=timeout)
    sock.settimeout(timeout)
    return sock


# -- ClientHello ----------------------------------------------------------------


def _u16(value: int) -> bytes:
    return struct.pack("!H", value)


def _vec16(data: bytes) -> bytes:
    return _u16(len(data)) + data


def _ext(ext_type: int, data: bytes) -> bytes:
    return _u16(ext_type) + _vec16(data)


def build_client_hello(
    *,
    version: int,
    groups: Sequence[int],
    server_name: str | None = None,
    cipher_suites: Sequence[int] | None = None,
) -> bytes:
    """One TLS record holding a ClientHello for ``version`` (0x0304 = TLS 1.3)."""
    tls13 = version == 0x0304
    suites = cipher_suites or (TLS13_SUITES if tls13 else ECDHE_SUITES + RSA_SUITES)
    extensions = b""
    if server_name:
        name = server_name.encode("idna")
        extensions += _ext(EXT_SERVER_NAME, _vec16(b"\x00" + _vec16(name)))
    extensions += _ext(EXT_SUPPORTED_GROUPS, _vec16(b"".join(_u16(g) for g in groups)))
    extensions += _ext(EXT_EC_POINT_FORMATS, b"\x01\x00")
    extensions += _ext(
        EXT_SIGNATURE_ALGORITHMS, _vec16(b"".join(_u16(s) for s in SIGNATURE_SCHEMES))
    )
    extensions += _ext(EXT_EXTENDED_MASTER_SECRET, b"")
    if tls13:
        extensions += _ext(EXT_SUPPORTED_VERSIONS, b"\x02" + _u16(0x0304))
        extensions += _ext(EXT_PSK_KEY_EXCHANGE_MODES, b"\x01\x01")
        extensions += _ext(EXT_KEY_SHARE, _vec16(b""))  # empty: ask for HelloRetryRequest
    else:
        extensions += _ext(EXT_RENEGOTIATION_INFO, b"\x00")

    legacy_version = 0x0303 if tls13 else version
    body = (
        _u16(legacy_version)
        + os.urandom(32)
        + b"\x20"
        + os.urandom(32)  # legacy session id (middlebox compatibility)
        + _vec16(b"".join(_u16(s) for s in suites))
        + b"\x01\x00"
        + _vec16(extensions)
    )
    handshake = bytes([HANDSHAKE_CLIENT_HELLO]) + len(body).to_bytes(3, "big") + body
    record_version = 0x0301 if version >= 0x0301 else version
    return bytes([CONTENT_HANDSHAKE]) + _u16(record_version) + _vec16(handshake)


@dataclass
class ClientHelloInfo:
    """Parsed ClientHello (used to check what the prober sends)."""

    legacy_version: int
    cipher_suites: list[int]
    groups: list[int] = field(default_factory=list)
    supported_versions: list[int] = field(default_factory=list)
    key_share_groups: list[int] | None = None
    server_name: str | None = None


def _extensions(data: bytes) -> dict[int, bytes]:
    found: dict[int, bytes] = {}
    offset = 0
    while offset + 4 <= len(data):
        ext_type, length = struct.unpack_from("!HH", data, offset)
        found[ext_type] = data[offset + 4 : offset + 4 + length]
        offset += 4 + length
    return found


def parse_client_hello(record: bytes) -> ClientHelloInfo:
    if record[0] != CONTENT_HANDSHAKE or record[5] != HANDSHAKE_CLIENT_HELLO:
        raise ValueError("not a ClientHello record")
    body = record[9:]
    legacy_version = struct.unpack_from("!H", body, 0)[0]
    offset = 2 + 32
    offset += 1 + body[offset]
    (suites_len,) = struct.unpack_from("!H", body, offset)
    suites = [struct.unpack_from("!H", body, offset + 2 + i)[0] for i in range(0, suites_len, 2)]
    offset += 2 + suites_len
    offset += 1 + body[offset]
    (ext_len,) = struct.unpack_from("!H", body, offset)
    ext = _extensions(body[offset + 2 : offset + 2 + ext_len])
    info = ClientHelloInfo(legacy_version=legacy_version, cipher_suites=suites)
    if EXT_SUPPORTED_GROUPS in ext:
        raw = ext[EXT_SUPPORTED_GROUPS][2:]
        info.groups = [struct.unpack_from("!H", raw, i)[0] for i in range(0, len(raw), 2)]
    if EXT_SUPPORTED_VERSIONS in ext:
        raw = ext[EXT_SUPPORTED_VERSIONS][1:]
        info.supported_versions = [
            struct.unpack_from("!H", raw, i)[0] for i in range(0, len(raw), 2)
        ]
    if EXT_KEY_SHARE in ext:
        raw, shares, i = ext[EXT_KEY_SHARE][2:], [], 0
        while i + 4 <= len(raw):
            group, length = struct.unpack_from("!HH", raw, i)
            shares.append(group)
            i += 4 + length
        info.key_share_groups = shares
    if EXT_SERVER_NAME in ext:
        raw = ext[EXT_SERVER_NAME]
        info.server_name = raw[5:].decode("idna")
    return info


# -- ServerHello ----------------------------------------------------------------


@dataclass(frozen=True)
class ServerResponse:
    """First server message: a ServerHello, a HelloRetryRequest, an alert, or nothing."""

    kind: str  # "server_hello", "hello_retry", "alert", "none", "unreachable"
    version: int | None = None
    cipher_suite: int | None = None
    selected_group: int | None = None
    alert: int | None = None
    error: str = ""  # why a connection failed, for kind "unreachable"


def parse_server_hello(body: bytes) -> ServerResponse:
    """Parse a ServerHello handshake body (after the 4-byte handshake header)."""
    legacy_version = struct.unpack_from("!H", body, 0)[0]
    random = body[2:34]
    offset = 34
    offset += 1 + body[offset]
    (cipher,) = struct.unpack_from("!H", body, offset)
    offset += 3  # cipher suite + compression method
    ext: dict[int, bytes] = {}
    if offset + 2 <= len(body):
        (ext_len,) = struct.unpack_from("!H", body, offset)
        ext = _extensions(body[offset + 2 : offset + 2 + ext_len])
    version = legacy_version
    if len(ext.get(EXT_SUPPORTED_VERSIONS, b"")) == 2:
        (version,) = struct.unpack("!H", ext[EXT_SUPPORTED_VERSIONS])
    group = None
    if len(ext.get(EXT_KEY_SHARE, b"")) >= 2:
        (group,) = struct.unpack_from("!H", ext[EXT_KEY_SHARE], 0)
    kind = "hello_retry" if random == HRR_RANDOM else "server_hello"
    return ServerResponse(kind=kind, version=version, cipher_suite=cipher, selected_group=group)


def read_server_response(sock: ProbeSocket) -> ServerResponse:
    """Read records until the first handshake message or an alert. Never sends anything."""
    buffer = b""
    handshake = b""
    while len(buffer) < MAX_RESPONSE_BYTES:
        while len(buffer) >= 5:
            content_type = buffer[0]
            (length,) = struct.unpack_from("!H", buffer, 3)
            if len(buffer) < 5 + length:
                break
            fragment, buffer = buffer[5 : 5 + length], buffer[5 + length :]
            if content_type == CONTENT_ALERT and len(fragment) >= 2:
                return ServerResponse(kind="alert", alert=fragment[1])
            if content_type != CONTENT_HANDSHAKE:
                return ServerResponse(kind="none")
            handshake += fragment
            if len(handshake) >= 4:
                msg_len = int.from_bytes(handshake[1:4], "big")
                if len(handshake) >= 4 + msg_len:
                    if handshake[0] != HANDSHAKE_SERVER_HELLO:
                        return ServerResponse(kind="none")
                    return parse_server_hello(handshake[4 : 4 + msg_len])
        try:
            chunk = sock.recv(4096)
        except OSError:
            break
        if not chunk:
            break
        buffer += chunk
    return ServerResponse(kind="none")


# -- certificate ------------------------------------------------------------------


_ENCODING_DER = 2  # _ssl.ENCODING_DER, which the ssl module does not export


def _sent_chain(tls: ssl.SSLSocket) -> list[bytes]:
    """Every certificate the server sent, as DER, leaf first; empty when not available.

    Python 3.13 has ``SSLSocket.get_unverified_chain``; before that only the private
    ``_sslobj`` method exists. Both work for TLS 1.3, where the chain is encrypted.
    """
    getter: Any = getattr(tls, "get_unverified_chain", None)
    if getter is None:
        getter = getattr(getattr(tls, "_sslobj", None), "get_unverified_chain", None)
    if getter is None:
        return []
    try:
        chain = getter() or []
        return [
            bytes(c) if isinstance(c, bytes | bytearray) else c.public_bytes(_ENCODING_DER)
            for c in chain
        ]
    except (ValueError, TypeError, AttributeError, ssl.SSLError):
        return []


def fetch_certificate(
    address: str, port: int, server_name: str | None, timeout: float
) -> tuple[bytes | None, str | None, list[bytes]]:
    """(leaf DER, negotiated cipher, chain as sent) from one unauthenticated handshake."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    context.set_ciphers("ALL:@SECLEVEL=0")  # observe weak servers too; nothing is sent
    try:
        with socket.create_connection((address, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=server_name) as tls:
                cipher = tls.cipher()
                return (
                    tls.getpeercert(binary_form=True),
                    cipher[0] if cipher else None,
                    _sent_chain(tls),
                )
    except (OSError, ssl.SSLError):
        return None, None, []


# -- prober -----------------------------------------------------------------------


def _certificate_lines(cert: CertificateInfo) -> list[str]:
    key = cert.public_key_algorithm.upper()
    if cert.curve:
        key += f" {cert.curve}"
    elif cert.key_bits:
        key += f"-{cert.key_bits}"
    lines = [
        f"leaf subject: {cert.subject or '-'}",
        f"issuer: {cert.issuer or '-'}",
        f"public key: {key}",
        f"signature: {cert.signature_algorithm or 'unknown'}",
    ]
    if cert.not_after:
        lines.append(f"not after: {cert.not_after.isoformat()}")
    if cert.dns_names:
        lines.append("SANs: " + ", ".join(cert.dns_names[:8]))
    return lines


def _chain_lines(chain: list[CertificateInfo], status: str | None) -> list[str]:
    if status is None:
        return []
    lines = [f"chain as sent: {len(chain)} certificate(s); {CHAIN_STATUS_LABELS[status]}"]
    if status == "not_visible":
        return lines
    for index, cert in enumerate(chain):
        key = cert.public_key_algorithm.upper()
        key += f" {cert.curve}" if cert.curve else (f"-{cert.key_bits}" if cert.key_bits else "")
        lines.append(
            f"  [{index}] {chain_role(chain, index)}: {cert.subject or '-'}; {key}; "
            f"signed with {cert.signature_algorithm or 'unknown'}"
        )
    return lines


class TlsProber:
    """Probes one TLS port. Every network call goes through ``connector``."""

    def __init__(
        self,
        *,
        timeout: float = 5.0,
        catalog: Catalog | None = None,
        connector: Connector = _connect,
        certificate_fetcher: CertificateFetcher = fetch_certificate,
        groups: Sequence[str] | None = None,
        clock: Clock | None = None,
    ) -> None:
        self.timeout = timeout
        self.catalog = catalog or default_catalog()
        self.connector = connector
        self.certificate_fetcher = certificate_fetcher
        self.clock = clock
        names = groups or list(self.catalog.tls_groups)
        self.groups = {n: self.catalog.tls_groups[n].codepoint for n in names}
        # Why the first connection to (address, port) failed, so "no TLS listener" can say
        # whether the port refused, timed out, or the host could not be reached at all.
        self.unreachable: dict[tuple[str, int], str] = {}

    def _group_name(self, codepoint: int | None) -> str:
        if codepoint is None:
            return "none"
        return self.catalog.tls_group_name(codepoint) or f"0x{codepoint:04X}"

    def describe(self, response: ServerResponse) -> tuple[str, StepOutcome]:
        """Transcript text for a server's first answer."""
        if response.kind == "hello_retry":
            group = self._group_name(response.selected_group)
            return f"HelloRetryRequest: server selects {group}", "accepted"
        if response.kind == "server_hello":
            version = TLS_VERSIONS.get(response.version or 0, f"0x{response.version or 0:04X}")
            suite = response.cipher_suite or 0
            text = f"ServerHello {version}, cipher {SUITE_NAMES.get(suite, f'0x{suite:04X}')}"
            if response.selected_group is not None:
                text += f", key share {self._group_name(response.selected_group)}"
            return text, "accepted"
        if response.kind == "alert":
            alert = response.alert or 0
            return f"Alert {alert} ({ALERT_NAMES.get(alert, 'unknown')})", "refused"
        if response.kind == "unreachable":
            return f"TCP connection failed: {response.error}".rstrip(": "), "error"
        return "No ServerHello (connection closed or unexpected record)", "refused"

    def _exchange(
        self, address: str, port: int, hello: bytes, transcript: Transcript, title: str, sent: str
    ) -> ServerResponse:
        started = transcript.now()
        try:
            sock = self.connector(address, port, self.timeout)
        except OSError as exc:
            reason = exc.strerror or str(exc) or type(exc).__name__
            response = ServerResponse(kind="unreachable", error=f"{type(exc).__name__}: {reason}")
        else:
            try:
                sock.sendall(hello)
                response = read_server_response(sock)
            except (OSError, struct.error, IndexError):  # reset, or a malformed ServerHello
                response = ServerResponse(kind="none")
            finally:
                sock.close()
        received, outcome = self.describe(response)
        transcript.add(title, sent=sent, received=received, outcome=outcome, at=started)
        return response

    def _hello_text(self, version: str, groups: list[str], sni: str | None, extra: str) -> str:
        offered = groups[0] if len(groups) == 1 else f"{len(groups)} groups"
        text = f"ClientHello {version}{extra}, supported_groups: {offered}"
        return text + (f", server_name: {sni}" if sni else "")

    def _tls13(
        self, address: str, port: int, sni: str | None, groups: dict[str, int],
        transcript: Transcript, title: str,
    ) -> ServerResponse:  # fmt: skip
        hello = build_client_hello(version=0x0304, groups=list(groups.values()), server_name=sni)
        sent = self._hello_text("TLS 1.3", list(groups), sni, " (empty key_share)")
        return self._exchange(address, port, hello, transcript, title, sent)

    def _accepts_version(
        self, address: str, port: int, sni: str | None, version: int, transcript: Transcript
    ) -> bool:
        ecdhe = {n: g.codepoint for n, g in self.catalog.tls_groups.items() if g.ecdhe}
        hello = build_client_hello(version=version, groups=list(ecdhe.values()), server_name=sni)
        label = TLS_VERSIONS[version].replace("TLSv", "TLS ")
        sent = self._hello_text(label, list(ecdhe), sni, " only")
        response = self._exchange(address, port, hello, transcript, f"{label} support", sent)
        return response.kind == "server_hello" and response.version == version

    def _enumerate_suites(
        self, address: str, port: int, sni: str | None, version: int, transcript: Transcript
    ) -> list[str]:
        """Cipher suites the server accepts for one TLS version, in the order it picks them.

        Offers every candidate, records the suite the server selects, removes it and asks
        again until the server refuses; each round is a ServerHello read, nothing more.
        """
        tls13 = version == 0x0304
        remaining = list(TLS13_CANDIDATES if tls13 else TLS12_CANDIDATES)
        offered = len(remaining)
        groups = (
            list(self.groups.values())
            if tls13
            else [g.codepoint for g in self.catalog.tls_groups.values() if g.ecdhe]
        )
        scratch = Transcript(self.clock) if self.clock else Transcript()  # one summary step
        started = transcript.now()
        accepted: list[str] = []
        while remaining and len(accepted) < MAX_ENUMERATED_SUITES:
            hello = build_client_hello(
                version=version, groups=groups, server_name=sni, cipher_suites=remaining
            )
            response = self._exchange(address, port, hello, scratch, "suite", "")
            chosen = response.cipher_suite
            if (
                response.kind not in ("server_hello", "hello_retry")
                or response.version != version
                or chosen not in remaining
            ):
                break
            accepted.append(SUITE_NAMES.get(chosen, f"0x{chosen:04X}"))
            remaining.remove(chosen)
        label = TLS_VERSIONS[version]
        transcript.add(
            f"{label} cipher suites",
            sent=f"ClientHello {label} offering {offered} suites; each suite the server picks "
            "is removed and the hello sent again",
            received=", ".join(accepted) if accepted else "no suite accepted",
            outcome="accepted" if accepted else "refused",
            at=started,
        )
        return accepted

    @staticmethod
    def _parse_chain(
        sent: list[bytes], leaf: CertificateInfo, notes: list[str]
    ) -> list[CertificateInfo]:
        """The certificates the server sent, leaf first; just the leaf when none were read."""
        chain: list[CertificateInfo] = []
        for index, der in enumerate(sent):
            try:
                chain.append(parse_certificate(der))
            except ValueError as exc:
                notes.append(f"Chain certificate {index} could not be parsed: {exc}")
        # The handshake leaf is the one rated; keep it first even if the chain read failed.
        return (
            chain if chain and chain[0].serial_number == leaf.serial_number else [leaf, *chain[1:]]
        )

    def _certificate(
        self, address: str, port: int, server_name: str | None, result: TlsProbeResult,
        transcript: Transcript,
    ) -> None:  # fmt: skip
        started = transcript.now()
        fetched = self.certificate_fetcher(address, port, server_name, self.timeout)
        der, cipher = fetched[0], fetched[1]
        sent = list(fetched[2]) if len(fetched) > 2 else []
        result.negotiated_cipher = cipher
        lines = [f"negotiated cipher: {cipher}"] if cipher else []
        outcome: StepOutcome = "accepted"
        if der:
            try:
                result.certificate = parse_certificate(der)
                lines += _certificate_lines(result.certificate)
                result.chain = self._parse_chain(sent, result.certificate, result.notes)
                result.chain_status = classify_chain(result.chain, visible=len(result.chain) > 1
                                                     or bool(sent))  # fmt: skip
                lines += _chain_lines(result.chain, result.chain_status)
            except ValueError as exc:
                result.notes.append(f"Certificate could not be parsed: {exc}")
                lines.append(f"certificate could not be parsed: {exc}")
                outcome = "error"
        else:
            result.notes.append("Certificate not retrieved (handshake failed with local OpenSSL).")
            lines.append("handshake failed with the local OpenSSL; no certificate")
            outcome = "error"
        transcript.add(
            "Certificate (one full handshake through the local OpenSSL)",
            sent="TLS handshake without certificate validation; no application data",
            received="\n".join(lines),
            outcome=outcome,
            at=started,
        )

    def probe(
        self, address: str, port: int, server_name: str | None = None
    ) -> TlsProbeResult | None:
        """Probe one port; None if nothing there speaks TLS."""
        result = TlsProbeResult(port=port, server_name=server_name)
        transcript = Transcript(self.clock) if self.clock else Transcript()
        transcript.add("TCP target", sent=f"connect {address}:{port} (one connection per hello)")

        first = self._tls13(address, port, server_name, self.groups, transcript,
                            "TLS 1.3 ClientHello offering every group")  # fmt: skip
        if first.kind == "unreachable":
            self.unreachable[(address, port)] = first.error
            return None  # closed or filtered: skip the remaining connections
        tls13 = first.kind in ("hello_retry", "server_hello") and first.version == 0x0304
        if tls13:
            result.versions.append("TLSv1.3")
            if first.selected_group is not None:
                # The catalog lists post-quantum groups first, so this is the server's pick
                # when a client prefers them: a classical pick means the server prefers it.
                result.preferred_group = self._group_name(first.selected_group)
            for name, codepoint in self.groups.items():
                result.groups_tested.append(name)
                response = self._tls13(address, port, server_name, {name: codepoint}, transcript,
                                       f"TLS 1.3 group {name}")  # fmt: skip
                accepted = response.kind in ("hello_retry", "server_hello")
                if accepted and response.version == 0x0304 and response.selected_group == codepoint:
                    result.groups.append(name)

        for version in (0x0303, 0x0302, 0x0301):
            if self._accepts_version(address, port, server_name, version, transcript):
                result.versions.append(TLS_VERSIONS[version])
        if "TLSv1.2" in result.versions:
            for name, codepoint in self.groups.items():
                if not self.catalog.tls_groups[name].ecdhe:
                    continue
                hello = build_client_hello(
                    version=0x0303, groups=[codepoint], server_name=server_name,
                    cipher_suites=ECDHE_SUITES,
                )  # fmt: skip
                if name not in result.groups_tested:
                    result.groups_tested.append(name)
                sent = self._hello_text("TLS 1.2", [name], server_name, " (ECDHE suites)")
                response = self._exchange(address, port, hello, transcript,
                                          f"TLS 1.2 group {name}", sent)  # fmt: skip
                if response.kind == "server_hello" and name not in result.groups:
                    result.groups.append(name)

        for version in (0x0304, 0x0303):
            if TLS_VERSIONS[version] in result.versions:
                suites = self._enumerate_suites(address, port, server_name, version, transcript)
                if suites:
                    result.cipher_suites[TLS_VERSIONS[version]] = suites

        if not result.versions:
            return None
        self._certificate(address, port, server_name, result, transcript)
        if not tls13:
            result.notes.append("TLS 1.3 not accepted, so no PQC key exchange is possible.")
        result.transcript = transcript.result()
        return result

    def probe_ports(
        self, address: str, ports: Sequence[int], server_name: str | None = None
    ) -> list[TlsProbeResult]:
        return [r for port in ports if (r := self.probe(address, port, server_name))]
