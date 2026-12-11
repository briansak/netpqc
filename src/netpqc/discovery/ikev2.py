"""Credential-less IKEv2 probing: what a VPN responder accepts in IKE_SA_INIT.

Only IKE_SA_INIT requests are sent (RFC 7296 1.2); no IKE_AUTH, so no
identity, PSK or certificate is involved and no tunnel is ever set up.

1. One full exchange offers every catalog transform (AEAD and CBC proposals,
   with and without an RFC 9370 ML-KEM additional key exchange). Its answer
   gives the responder's preferred proposal, KE size, vendor IDs and status
   notifications. If the responder prefers another group it answers
   INVALID_KE_PAYLOAD; the request is repeated once with a KE for that group.
2. Then each key exchange method, ML-KEM additional key exchange and
   encryption / PRF / integrity transform is offered on its own, with a KE
   payload for a *different* group (a decoy). A responder that accepts the
   proposal answers INVALID_KE_PAYLOAD naming the group it selected; one that
   does not answers NO_PROPOSAL_CHOSEN. Both answers are stateless for the
   responder, so enumeration creates no half-open IKE SAs, and a minimum
   accepted DH/KEM group is known even when the preferred offer was refused.

UDP 500 is tried first, then 4500 with the RFC 3948 non-ESP marker (NAT-T).
Every receive is bounded by ``timeout`` (default 3 s) with ``retries``
retransmissions, and the number of exchanges per host by ``max_exchanges``.

Every request and answer is recorded in the result's ``transcript``.

Caveats: responders that only answer configured peers stay silent or refuse
every proposal; IKE_SA_INIT with an ML-KEM KE payload (35-37) exceeds 1500
bytes and may be lost to IP fragmentation; rate limits can cut enumeration
short (recorded in the notes).
"""

from __future__ import annotations

import os
import secrets
import socket
import struct
import time
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field, replace
from typing import Literal, Protocol

from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519

from netpqc.core.observations import IkeProbeResult, IkeProposal, StepOutcome
from netpqc.discovery.transcript import Clock, Transcript
from netpqc.standards import Catalog, default_catalog

IKE_PORT = 500
NAT_T_PORT = 4500
DEFAULT_IKE_PORTS = (IKE_PORT, NAT_T_PORT)
NON_ESP_MARKER = b"\x00\x00\x00\x00"
MAX_DATAGRAM = 65535

EXCHANGE_IKE_SA_INIT = 34
FLAG_INITIATOR = 0x08
FLAG_RESPONSE = 0x20
IKEV2 = 0x20

PAYLOAD_SA = 33
PAYLOAD_KE = 34
PAYLOAD_NONCE = 40
PAYLOAD_NOTIFY = 41
PAYLOAD_VENDOR_ID = 43
PROTOCOL_IKE = 1

TRANSFORM_ENCR = 1
TRANSFORM_PRF = 2
TRANSFORM_INTEG = 3
TRANSFORM_KE = 4
TRANSFORM_ADDKE1 = 6  # RFC 9370: ADDKE1..ADDKE7 are types 6..12
TRANSFORM_ADDKE7 = 12
ATTR_KEY_LENGTH = 14
KE_NONE = 0
_TYPE_NAMES = {TRANSFORM_ENCR: "encr", TRANSFORM_PRF: "prf", TRANSFORM_INTEG: "integ"}
# AES-CCM, AES-GCM and ChaCha20-Poly1305: proposals with these carry no integrity transform.
_AEAD_IDS = frozenset({14, 15, 16, 18, 19, 20, 28})

NO_PROPOSAL_CHOSEN = 14
INVALID_KE_PAYLOAD = 17
INVALID_MAJOR_VERSION = 5
COOKIE = 16390
SIGNATURE_HASH_ALGORITHMS = 16431
IKEV2_FRAGMENTATION_SUPPORTED = 16430
INTERMEDIATE_EXCHANGE_SUPPORTED = 16438
NOTIFY_NAMES = {
    1: "UNSUPPORTED_CRITICAL_PAYLOAD",
    4: "INVALID_IKE_SPI",
    5: "INVALID_MAJOR_VERSION",
    7: "INVALID_SYNTAX",
    9: "INVALID_MESSAGE_ID",
    14: "NO_PROPOSAL_CHOSEN",
    17: "INVALID_KE_PAYLOAD",
    24: "AUTHENTICATION_FAILED",
    16388: "NAT_DETECTION_SOURCE_IP",
    16389: "NAT_DETECTION_DESTINATION_IP",
    16390: "COOKIE",
    16404: "MULTIPLE_AUTH_SUPPORTED",
    16406: "REDIRECT_SUPPORTED",
    16418: "CHILDLESS_IKEV2_SUPPORTED",
    16430: "IKEV2_FRAGMENTATION_SUPPORTED",
    16431: "SIGNATURE_HASH_ALGORITHMS",
    16435: "USE_PPK",  # RFC 8784 post-quantum preshared keys
    16438: "INTERMEDIATE_EXCHANGE_SUPPORTED",  # RFC 9242
}
_ERROR_NOTIFY_MAX = 16383
HASH_ALGORITHMS = {1: "sha1", 2: "sha256", 3: "sha384", 4: "sha512", 5: "identity"}

# Group number -> how to build a well-formed KE payload for it.
_ECP: dict[int, tuple[ec.EllipticCurve, int]] = {
    19: (ec.SECP256R1(), 32),
    20: (ec.SECP384R1(), 48),
    21: (ec.SECP521R1(), 66),
}
_MODP_BITS = {1: 768, 2: 1024, 5: 1536, 14: 2048, 15: 3072, 16: 4096, 17: 6144, 18: 8192}
_MLKEM_K = {35: 2, 36: 3, 37: 4}
_MLKEM_Q = 3329
_PREFERRED_KE = 20  # first KE payload of the full exchange (ECP-384)
_DECOYS = (14, 19, 2)

# MD5 of the product string (strongSwan) or its prefix (Microsoft), and ASCII markers.
_VENDOR_ID_HASHES = {"882fe56d6fd20dbc2251613b2ebe5beb": "strongswan"}
_VENDOR_ID_PREFIXES = {"1e2b516905991c7d7c96fcbfb587e461": "microsoft"}
_VENDOR_ID_MARKERS = {"CISCO": "cisco", "FLEXVPN": "cisco"}


class UdpChannel(Protocol):
    def send(self, data: bytes, /) -> None: ...
    def recv(self, timeout: float, /) -> bytes | None: ...  # None on timeout
    def close(self) -> None: ...


ChannelFactory = Callable[[str, int], UdpChannel]


class _SocketChannel:
    """Connected UDP socket, so an ICMP port unreachable surfaces as an error."""

    def __init__(self, address: str, port: int) -> None:
        family, _, _, _, sockaddr = socket.getaddrinfo(address, port, type=socket.SOCK_DGRAM)[0]
        self._sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            self._sock.connect(sockaddr)
        except OSError:
            self._sock.close()
            raise

    def send(self, data: bytes, /) -> None:
        self._sock.send(data)

    def recv(self, timeout: float, /) -> bytes | None:
        self._sock.settimeout(timeout)
        try:
            return self._sock.recv(MAX_DATAGRAM)
        except TimeoutError:
            return None

    def close(self) -> None:
        self._sock.close()


# -- key exchange data ------------------------------------------------------------------


def _mlkem_encapsulation_key(k: int) -> bytes:
    """A well-formed ML-KEM encapsulation key (FIPS 203 7.2 modulus check passes).

    Random coefficients below q packed 12 bits each, plus a random seed. The
    responder can encapsulate to it; nobody holds the decapsulation key, which
    a probe never needs.
    """
    coefficients = [secrets.randbelow(_MLKEM_Q) for _ in range(256 * k)]
    packed = bytearray()
    for a, b in zip(coefficients[::2], coefficients[1::2], strict=True):
        packed += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(packed) + os.urandom(32)


def key_exchange_data(group: int) -> bytes | None:
    """A valid public value for ``group``, or None if this module cannot build one."""
    if group in _ECP:
        curve, size = _ECP[group]
        numbers = ec.generate_private_key(curve).public_key().public_numbers()
        return numbers.x.to_bytes(size, "big") + numbers.y.to_bytes(size, "big")
    if group == 31:
        return x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
    if group == 32:
        return x448.X448PrivateKey.generate().public_key().public_bytes_raw()
    if group in _MODP_BITS:
        # A square below sqrt(p): a quadratic residue, so inside the prime-order
        # subgroup of these safe-prime groups, without needing p itself.
        bits = _MODP_BITS[group]
        root = secrets.randbits(bits // 2 - 2) | (1 << (bits // 2 - 3))
        return (root * root).to_bytes(bits // 8, "big")
    if group in _MLKEM_K:
        return _mlkem_encapsulation_key(_MLKEM_K[group])
    return None


# -- message construction ------------------------------------------------------------------


@dataclass(frozen=True)
class Offer:
    """Transforms to propose, by catalog name. ``additional`` holds one tuple per ADDKE slot."""

    encryption: tuple[str, ...]
    prf: tuple[str, ...]
    integrity: tuple[str, ...]
    groups: tuple[str, ...]
    additional: tuple[tuple[str, ...], ...] = ()


TransformSpec = tuple[int, int, int | None]  # (type, id, key length)


def _transform(spec: TransformSpec, last: bool) -> bytes:
    kind, transform_id, key_length = spec
    attributes = struct.pack("!HH", 0x8000 | ATTR_KEY_LENGTH, key_length) if key_length else b""
    return (
        struct.pack("!BBHBBH", 0 if last else 3, 0, 8 + len(attributes), kind, 0, transform_id)
        + attributes
    )


def _proposal(number: int, transforms: Sequence[TransformSpec], last: bool) -> bytes:
    body = b"".join(_transform(t, i == len(transforms) - 1) for i, t in enumerate(transforms))
    header = struct.pack(
        "!BBHBBBB", 0 if last else 2, 0, 8 + len(body), number, PROTOCOL_IKE, 0, len(transforms)
    )
    return header + body


def _notify(notify_type: int, data: bytes = b"") -> bytes:
    return struct.pack("!BBH", 0, 0, notify_type) + data


def _payloads(items: Sequence[tuple[int, bytes]]) -> bytes:
    out = b""
    for index, (_, body) in enumerate(items):
        following = items[index + 1][0] if index + 1 < len(items) else 0
        out += struct.pack("!BBH", following, 0, 4 + len(body)) + body
    return out


def build_ike_sa_init(
    spi: bytes,
    proposals: Sequence[Sequence[TransformSpec]],
    ke_group: int,
    ke_data: bytes,
    nonce: bytes,
    cookie: bytes | None = None,
) -> bytes:
    sa = b"".join(_proposal(i + 1, p, i == len(proposals) - 1) for i, p in enumerate(proposals))
    items: list[tuple[int, bytes]] = []
    if cookie is not None:
        items.append((PAYLOAD_NOTIFY, _notify(COOKIE, cookie)))  # must come first
    items += [
        (PAYLOAD_SA, sa),
        (PAYLOAD_KE, struct.pack("!HH", ke_group, 0) + ke_data),
        (PAYLOAD_NONCE, nonce),
        (PAYLOAD_NOTIFY, _notify(SIGNATURE_HASH_ALGORITHMS, struct.pack("!HHHH", 2, 3, 4, 5))),
        (PAYLOAD_NOTIFY, _notify(IKEV2_FRAGMENTATION_SUPPORTED)),
        (PAYLOAD_NOTIFY, _notify(INTERMEDIATE_EXCHANGE_SUPPORTED)),
    ]
    body = _payloads(items)
    header = struct.pack(
        "!8s8sBBBBII",
        spi,
        bytes(8),
        items[0][0],
        IKEV2,
        EXCHANGE_IKE_SA_INIT,
        FLAG_INITIATOR,
        0,
        28 + len(body),
    )
    return header + body


# -- response parsing ----------------------------------------------------------------------

ResponseKind = Literal["accepted", "no_proposal", "invalid_ke", "cookie", "ikev1", "error"]


@dataclass
class IkeResponse:
    kind: ResponseKind
    selected: list[TransformSpec] = field(default_factory=list)
    ke_group: int | None = None  # KE payload group, or the group INVALID_KE_PAYLOAD asks for
    ke_bytes: int | None = None
    notifies: list[tuple[int, bytes]] = field(default_factory=list)
    vendor_ids: list[bytes] = field(default_factory=list)
    cookie: bytes | None = None
    error: str | None = None


def _parse_sa(body: bytes) -> list[TransformSpec]:
    """Transforms of the first (selected) proposal in a response SA payload."""
    if len(body) < 8:
        raise ValueError("short SA payload")
    _, _, length, _, _, spi_size, count = struct.unpack_from("!BBHBBBB", body)
    offset = 8 + spi_size
    transforms: list[TransformSpec] = []
    for _ in range(count):
        _, _, t_length, kind, _, transform_id = struct.unpack_from("!BBHBBH", body, offset)
        key_length = None
        attr = offset + 8
        while attr + 4 <= offset + t_length:
            attr_type, value = struct.unpack_from("!HH", body, attr)
            if attr_type & 0x8000:
                if attr_type & 0x7FFF == ATTR_KEY_LENGTH:
                    key_length = value
                attr += 4
            else:
                attr += 4 + value  # TLV attribute: value is its length
        transforms.append((kind, transform_id, key_length))
        if t_length < 8:
            raise ValueError("bad transform length")
        offset += t_length
    return transforms


def parse_ike_response(data: bytes, spi: bytes) -> IkeResponse | None:
    """Parse a responder's IKE_SA_INIT answer; None if it is not an answer to ``spi``."""
    if len(data) < 28:
        return None
    spi_i, _, next_payload, version, exchange, flags, message_id, length = struct.unpack_from(
        "!8s8sBBBBII", data
    )
    if spi_i != spi:
        return None
    if version >> 4 == 1:
        return IkeResponse(kind="ikev1")
    if exchange != EXCHANGE_IKE_SA_INIT or not flags & FLAG_RESPONSE or message_id != 0:
        return None
    response = IkeResponse(kind="error", error="no SA payload")
    offset, end = 28, min(length, len(data))
    try:
        while next_payload and offset + 4 <= end:
            payload_type = next_payload
            next_payload, _, p_length = struct.unpack_from("!BBH", data, offset)
            if p_length < 4:
                raise ValueError("bad payload length")
            body = data[offset + 4 : offset + p_length]
            offset += p_length
            if payload_type == PAYLOAD_SA:
                response.selected = _parse_sa(body)
                response.kind = "accepted"
            elif payload_type == PAYLOAD_KE:
                response.ke_group = struct.unpack_from("!H", body)[0]
                response.ke_bytes = len(body) - 4
            elif payload_type == PAYLOAD_VENDOR_ID:
                response.vendor_ids.append(body)
            elif payload_type == PAYLOAD_NOTIFY:
                _, spi_size, notify_type = struct.unpack_from("!BBH", body)
                response.notifies.append((notify_type, body[4 + spi_size :]))
    except (struct.error, ValueError) as exc:
        return IkeResponse(kind="error", error=f"malformed response: {exc}")
    for notify_type, notify_data in response.notifies:
        if notify_type == COOKIE:
            return IkeResponse(kind="cookie", cookie=notify_data)
        if notify_type == INVALID_KE_PAYLOAD and len(notify_data) >= 2:
            return IkeResponse(kind="invalid_ke", ke_group=struct.unpack_from("!H", notify_data)[0])
        if notify_type == NO_PROPOSAL_CHOSEN:
            return IkeResponse(kind="no_proposal")
        if notify_type == INVALID_MAJOR_VERSION:
            return IkeResponse(kind="ikev1")
        if notify_type <= _ERROR_NOTIFY_MAX:
            name = NOTIFY_NAMES.get(notify_type, str(notify_type))
            return IkeResponse(kind="error", error=f"responder sent {name}")
    return response


def describe_vendor_id(raw: bytes) -> tuple[str, str | None]:
    """(display text, guessed vendor) for one Vendor ID payload."""
    hexed = raw.hex()
    if raw and all(32 <= b < 127 for b in raw):
        text = raw.decode("ascii")
        vendor = next((v for k, v in _VENDOR_ID_MARKERS.items() if k in text.upper()), None)
        return text, vendor
    if hexed in _VENDOR_ID_HASHES:
        return hexed, _VENDOR_ID_HASHES[hexed]
    vendor = next((v for p, v in _VENDOR_ID_PREFIXES.items() if hexed.startswith(p)), None)
    return hexed, vendor


# -- prober ----------------------------------------------------------------------------------


class _BudgetExhausted(Exception):
    pass


class IkeProber:
    """Probes one host. Every datagram goes through ``channel_factory``."""

    def __init__(
        self,
        *,
        timeout: float = 3.0,
        retries: int = 1,
        ports: Sequence[int] = DEFAULT_IKE_PORTS,
        nat_t_ports: Collection[int] = (NAT_T_PORT,),
        max_exchanges: int = 64,
        delay: float = 0.05,
        enumerate_transforms: bool = True,
        catalog: Catalog | None = None,
        channel_factory: ChannelFactory = _SocketChannel,
        sleep: Callable[[float], None] = time.sleep,
        clock: Clock | None = None,
    ) -> None:
        if timeout <= 0 or retries < 0 or max_exchanges < 1:
            raise ValueError("timeout must be positive, retries >= 0, max_exchanges >= 1")
        self.timeout = timeout
        self.retries = retries
        self.ports = tuple(ports)
        self.nat_t_ports = frozenset(nat_t_ports)
        self.max_exchanges = max_exchanges
        self.delay = delay
        self.enumerate_transforms = enumerate_transforms
        self.catalog = catalog or default_catalog()
        self.channel_factory = channel_factory
        self.sleep = sleep
        self.clock = clock
        transforms = self.catalog.ike_transforms
        self._encr = tuple(n for n, t in transforms.items() if t.type == "encr")
        self._prf = tuple(n for n, t in transforms.items() if t.type == "prf")
        self._integ = tuple(n for n, t in transforms.items() if t.type == "integ")
        self._groups = tuple(self.catalog.ike_groups)
        self._mlkem = tuple(n for n in self._groups if n.startswith("mlkem"))
        self._classical = tuple(n for n in self._groups if not n.startswith("mlkem"))

    # -- building blocks --------------------------------------------------------------

    def _spec(self, name: str) -> TransformSpec:
        if name == "none":
            return (0, KE_NONE, None)
        if name in self.catalog.ike_groups:
            return (TRANSFORM_KE, self.catalog.ike_groups[name].number, None)
        transform = self.catalog.ike_transforms[name]
        kind = {"encr": TRANSFORM_ENCR, "prf": TRANSFORM_PRF, "integ": TRANSFORM_INTEG}
        return (kind[transform.type], transform.id, transform.key_length)

    def proposals(self, offer: Offer) -> list[list[TransformSpec]]:
        """AEAD and CBC transforms go in separate proposals (RFC 5282 8)."""
        aead = [n for n in offer.encryption if self._spec(n)[1] in _AEAD_IDS]
        cbc = [n for n in offer.encryption if self._spec(n)[1] not in _AEAD_IDS]
        groups = [self._spec(g) for g in offer.groups]
        additional = [
            (TRANSFORM_ADDKE1 + slot, self._spec(name)[1], None)
            for slot, names in enumerate(offer.additional)
            for name in names
        ]
        prf = [self._spec(n) for n in offer.prf]
        result: list[list[TransformSpec]] = []
        if aead:
            result.append([*(self._spec(n) for n in aead), *prf, *groups, *additional])
        if cbc and offer.integrity:
            integrity = [self._spec(n) for n in offer.integrity]
            result.append([*(self._spec(n) for n in cbc), *prf, *integrity, *groups, *additional])
        return result

    def _name(self, spec: TransformSpec) -> str:
        kind, transform_id, key_length = spec
        if kind == TRANSFORM_KE or TRANSFORM_ADDKE1 <= kind <= TRANSFORM_ADDKE7:
            if transform_id == KE_NONE:
                return "none"
            return self.catalog.ike_group_name(transform_id) or f"group{transform_id}"
        name = self.catalog.ike_transform_name(_TYPE_NAMES.get(kind, ""), transform_id, key_length)
        if name:
            return name
        suffix = f"_{key_length}" if key_length else ""
        return f"{_TYPE_NAMES.get(kind, f'type{kind}')}:{transform_id}{suffix}"

    def _selected(self, response: IkeResponse) -> IkeProposal:
        proposal = IkeProposal()
        additional: dict[int, str] = {}
        for spec in response.selected:
            kind = spec[0]
            if kind == TRANSFORM_ENCR:
                proposal.encryption = self._name(spec)
            elif kind == TRANSFORM_PRF:
                proposal.prf = self._name(spec)
            elif kind == TRANSFORM_INTEG:
                proposal.integrity = self._name(spec)
            elif kind == TRANSFORM_KE:
                proposal.key_exchange = self._name(spec)
            elif TRANSFORM_ADDKE1 <= kind <= TRANSFORM_ADDKE7:
                additional[kind] = self._name(spec)
        proposal.additional_key_exchanges = [additional[k] for k in sorted(additional)]
        return proposal

    def _group(self, number: int | None) -> str:
        if number is None:
            return "none"
        return self.catalog.ike_group_name(number) or f"group{number}"

    def describe(self, response: IkeResponse | None) -> tuple[str, StepOutcome]:
        """Transcript text for a responder's answer."""
        if response is None:
            return f"no answer after {self.retries + 1} attempt(s)", "error"
        if response.kind == "accepted":
            chosen = self._selected(response)
            kex = " + ".join(
                k for k in [chosen.key_exchange, *chosen.additional_key_exchanges] if k
            )
            parts = [chosen.encryption, chosen.prf, chosen.integrity, kex or None]
            lines = ["SA selected: " + " / ".join(p for p in parts if p)]
            if response.ke_bytes is not None:
                lines.append(f"KE {self._group(response.ke_group)}, {response.ke_bytes} bytes")
            notifies = [NOTIFY_NAMES.get(t, str(t)) for t, _ in response.notifies]
            if notifies:
                lines.append("notify: " + ", ".join(notifies))
            if response.vendor_ids:
                lines.append(
                    "vendor IDs: "
                    + ", ".join(describe_vendor_id(v)[0] for v in response.vendor_ids)
                )
            return "\n".join(lines), "accepted"
        if response.kind == "invalid_ke":
            return f"INVALID_KE_PAYLOAD: responder wants {self._group(response.ke_group)}", "info"
        if response.kind == "no_proposal":
            return "NO_PROPOSAL_CHOSEN", "refused"
        if response.kind == "cookie":
            return "COOKIE: repeat the request with this cookie (anti-DoS)", "info"
        if response.kind == "ikev1":
            return "IKEv1 answer: IKEv2 is not supported", "refused"
        return f"error: {response.error}", "error"

    def _describe_offer(self, offer: Offer, ke_group: int, *, decoy: bool) -> str:
        def names(label: str, values: Sequence[str]) -> str:
            shown = ", ".join(values) if len(values) <= 3 else f"{len(values)} transforms"
            return f"{label} {shown}"

        lines = [
            "IKE_SA_INIT " + "; ".join(
                [names("KE", offer.groups), names("ENCR", offer.encryption),
                 names("PRF", offer.prf), names("INTEG", offer.integrity)]
            ),
        ]  # fmt: skip
        for slot, values in enumerate(offer.additional, start=1):
            lines.append(names(f"ADDKE{slot}", values))
        kind = "decoy KE payload" if decoy else "KE payload"
        lines.append(f"{kind} {self._group(ke_group)}")
        return "\n".join(lines)

    # -- exchanges --------------------------------------------------------------------

    def _roundtrip(
        self, session: _Session, packet: bytes, spi: bytes, title: str, sent: str
    ) -> IkeResponse | None:
        if session.result.exchanges >= self.max_exchanges:
            raise _BudgetExhausted
        if session.result.exchanges and self.delay > 0:
            self.sleep(self.delay)
        session.result.exchanges += 1
        started = session.transcript.now()
        data = NON_ESP_MARKER + packet if session.nat_t else packet
        response = None
        for _ in range(self.retries + 1):
            session.channel.send(data)
            deadline = time.monotonic() + self.timeout
            while response is None and (remaining := deadline - time.monotonic()) > 0:
                raw = session.channel.recv(remaining)
                if raw is None:
                    break
                if session.nat_t:
                    if not raw.startswith(NON_ESP_MARKER):
                        continue
                    raw = raw[len(NON_ESP_MARKER) :]
                response = parse_ike_response(raw, spi)
            if response is not None:
                break
        received, outcome = self.describe(response)
        session.transcript.add(title, sent=sent, received=received, outcome=outcome, at=started)
        return response

    def _send(
        self, session: _Session, proposals: list[list[TransformSpec]], ke_group: int,
        title: str, sent: str,
    ) -> IkeResponse | None:  # fmt: skip
        ke_data = key_exchange_data(ke_group)
        if ke_data is None:
            raise ValueError(f"cannot build a KE payload for group {ke_group}")
        spi, nonce = os.urandom(8), os.urandom(32)
        packet = build_ike_sa_init(spi, proposals, ke_group, ke_data, nonce)
        response = self._roundtrip(session, packet, spi, title, sent)
        if response is not None and response.kind == "cookie" and response.cookie is not None:
            # RFC 7296 2.6: repeat the same request with the cookie as first payload.
            session.result.cookie_required = True
            packet = build_ike_sa_init(spi, proposals, ke_group, ke_data, nonce, response.cookie)
            response = self._roundtrip(session, packet, spi, f"{title} (with cookie)", sent)
        return response

    def _accepts(self, session: _Session, offer: Offer, title: str) -> bool | None:
        """True/False if the responder accepts/refuses ``offer``; None if it did not say."""
        numbers = {self.catalog.ike_groups[g].number for g in offer.groups}
        decoy = next(d for d in _DECOYS if d not in numbers)
        sent = self._describe_offer(offer, decoy, decoy=True)
        response = self._send(session, self.proposals(offer), decoy, title, sent)
        if response is None:
            session.unanswered += 1
            if session.unanswered >= 3:
                raise _BudgetExhausted
            return None
        session.unanswered = 0
        if response.kind == "invalid_ke":
            return True if response.ke_group in numbers else None
        if response.kind == "accepted":
            return True
        if response.kind == "no_proposal":
            return False
        return None

    # -- probe --------------------------------------------------------------------------

    def _full_offer(self) -> Offer:
        return Offer(self._encr, self._prf, self._integ, self._groups)

    def probe(self, address: str) -> IkeProbeResult | None:
        """Probe ``address``; None if no IKE responder answered on any port."""
        for port in self.ports:
            try:
                channel = self.channel_factory(address, port)
            except OSError:
                continue
            transcript = Transcript(self.clock) if self.clock else Transcript()
            nat_t = port in self.nat_t_ports
            transcript.add(
                "UDP target",
                sent=f"udp {address}:{port}"
                + (" with the non-ESP marker (NAT-T)" if nat_t else ""),
            )
            session = _Session(channel, nat_t, IkeProbeResult(port=port), transcript)
            try:
                if self._run(session):
                    session.result.transcript = transcript.result()
                    return session.result
            except OSError:
                continue  # e.g. ICMP port unreachable on a connected socket
            finally:
                channel.close()
        return None

    def _run(self, session: _Session) -> bool:
        result = session.result
        response = self._first(session)
        if response is None:
            return False
        if response.kind == "ikev1":
            result.ike_version = "1.0"
            result.notes.append("Responder answered with IKEv1 only; IKEv2 is not supported.")
            return True
        result.ike_version = "2.0"
        if response.kind == "accepted":
            self._record(result, response)
        elif response.kind == "no_proposal":
            result.notes.append(
                "Responder refused every offered proposal; it may only answer configured peers."
            )
            return True
        elif response.kind == "invalid_ke" and response.ke_group is not None:
            group = self.catalog.ike_group_name(response.ke_group) or f"group{response.ke_group}"
            result.selected = IkeProposal(key_exchange=group)
            result.notes.append(f"Responder prefers {group}; no KE payload could be built for it.")
        elif response.error:
            result.notes.append(f"IKE_SA_INIT answer: {response.error}.")
        if self.enumerate_transforms:
            try:
                self._enumerate(session)
            except _BudgetExhausted:
                result.notes.append(
                    f"Enumeration stopped after {result.exchanges} exchange(s) "
                    "(limit reached or responder stopped answering); lists may be incomplete."
                )
        return True

    def _first(self, session: _Session) -> IkeResponse | None:
        """The full exchange: preferred proposal, KE size, vendor IDs and notifications."""
        plain = self._full_offer()
        hybrid = replace(plain, groups=self._classical, additional=((*self._mlkem, "none"),))
        # ADDKE proposals first, then plain ones: RFC 7296 3.3.6 makes a responder
        # that does not know RFC 9370 refuse the ADDKE proposals and pick a plain one.
        proposals = self.proposals(hybrid) + self.proposals(plain)
        title = "IKE_SA_INIT offering every transform (ML-KEM ADDKE proposals first)"
        sent = (
            f"IKE_SA_INIT with {len(proposals)} proposals: every catalog transform, with and "
            f"without ML-KEM as RFC 9370 additional key exchange\n"
            f"KE payload {self._group(_PREFERRED_KE)}"
        )
        response = self._send(session, proposals, _PREFERRED_KE, title, sent)
        if response is not None and response.kind == "invalid_ke" and response.ke_group:
            if key_exchange_data(response.ke_group) is not None:
                group = self._group(response.ke_group)
                retry = self._send(session, proposals, response.ke_group,
                                   f"IKE_SA_INIT repeated with a {group} KE payload",
                                   sent.rsplit("\n", 1)[0] + f"\nKE payload {group}")  # fmt: skip
                if retry is not None:
                    return retry
        return response

    def _record(self, result: IkeProbeResult, response: IkeResponse) -> None:
        result.selected = self._selected(response)
        result.ke_payload_bytes = response.ke_bytes
        for notify_type, data in response.notifies:
            name = NOTIFY_NAMES.get(notify_type, str(notify_type))
            if name not in result.notifications:
                result.notifications.append(name)
            if notify_type == SIGNATURE_HASH_ALGORITHMS:
                ids = struct.unpack(f"!{len(data) // 2}H", data[: len(data) // 2 * 2])
                result.signature_hashes = [HASH_ALGORITHMS.get(i, str(i)) for i in ids]
        for raw in response.vendor_ids:
            text, vendor = describe_vendor_id(raw)
            result.vendor_ids.append(text)
            result.vendor = result.vendor or vendor

    def _enumerate(self, session: _Session) -> None:
        result = session.result
        full = self._full_offer()

        # Key exchange methods on their own, without ADDKE.
        plain: list[str] = []
        for group in self._groups:
            accepted = self._accepts(
                session, replace(full, groups=(group,)), f"Key exchange {group}"
            )
            if accepted:
                plain.append(group)
            elif accepted is False:
                result.rejected_groups.append(group)
        selected = result.selected.key_exchange if result.selected else None
        base = next((g for g in plain if g in self._classical), None)
        if base is None:
            base = selected if selected in self._classical else "ecp384"

        # ML-KEM as RFC 9370 additional key exchange on top of the base group.
        for mlkem in self._mlkem:
            offer = replace(full, groups=(base,), additional=((mlkem,),))
            if self._accepts(session, offer, f"{mlkem} as additional key exchange on {base}"):
                result.accepted_additional_key_exchanges.append(mlkem)
        addke = tuple(result.accepted_additional_key_exchanges)
        if addke:
            result.additional_key_exchange_required = not plain
            if not plain:
                # Every plain proposal was refused: groups are only accepted with ML-KEM.
                result.rejected_groups = []
                for group in self._classical:
                    accepted = self._accepts(
                        session,
                        replace(full, groups=(group,), additional=(addke,)),
                        f"Key exchange {group} with ML-KEM",
                    )
                    if accepted:
                        plain.append(group)
                    elif accepted is False:
                        result.rejected_groups.append(group)
        result.accepted_groups = plain
        if not plain:
            return
        context = replace(
            full,
            groups=(plain[0],),
            additional=(addke,) if result.additional_key_exchange_required else (),
        )
        cbc = tuple(n for n in self._encr if self._spec(n)[1] not in _AEAD_IDS)
        for name in self._encr:
            if self._accepts(session, replace(context, encryption=(name,)), f"Encryption {name}"):
                result.accepted_encryption.append(name)
        for name in self._prf:
            if self._accepts(session, replace(context, prf=(name,)), f"PRF {name}"):
                result.accepted_prf.append(name)
        for name in self._integ:
            offer = replace(context, encryption=cbc, integrity=(name,))
            if self._accepts(session, offer, f"Integrity {name}"):
                result.accepted_integrity.append(name)


@dataclass
class _Session:
    channel: UdpChannel
    nat_t: bool
    result: IkeProbeResult
    transcript: Transcript = field(default_factory=Transcript)
    unanswered: int = 0
