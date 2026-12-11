"""IKEv2 IKE_SA_INIT prober against a simulated responder; matrix rating of the results.

The responder runs RFC 7296 / RFC 9370 proposal selection on the real wire
format, behind fake UDP channels: no datagram leaves the process, except the
one loopback socket test.
"""

from __future__ import annotations

import os
import socket
import struct
import threading
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass, field

import pytest

from netpqc.collectors.base import PlatformInfo
from netpqc.core.observations import SOURCE_IKE_PROBE, IkeProbeResult, IkeProposal
from netpqc.db.models import CnsaTier, EvalStandard, MatrixPillar
from netpqc.discovery.ikev2 import (
    COOKIE,
    INVALID_KE_PAYLOAD,
    NO_PROPOSAL_CHOSEN,
    NON_ESP_MARKER,
    PAYLOAD_KE,
    PAYLOAD_NONCE,
    PAYLOAD_NOTIFY,
    PAYLOAD_SA,
    PAYLOAD_VENDOR_ID,
    TRANSFORM_ADDKE1,
    TRANSFORM_ENCR,
    TRANSFORM_INTEG,
    TRANSFORM_KE,
    TRANSFORM_PRF,
    IkeProber,
    Offer,
    TransformSpec,
    _notify,
    _payloads,
    _proposal,
    build_ike_sa_init,
    describe_vendor_id,
    key_exchange_data,
    parse_ike_response,
)
from netpqc.evaluators import HostSnapshot
from netpqc.evaluators.cnsa2 import evaluate_matrix

AES256GCM = (20, 256)
AES256CBC = (12, 256)
AES128CBC = (12, 128)
DES3 = (3, None)
_AEAD = {14, 15, 16, 18, 19, 20, 28}
STRONGSWAN_VID = bytes.fromhex("882fe56d6fd20dbc2251613b2ebe5beb")


# -- simulated responder -------------------------------------------------------------------


@dataclass
class Request:
    spi: bytes
    proposals: list[list[TransformSpec]]
    ke_group: int
    ke_data: bytes
    cookie: bytes | None
    nonce: bytes


def parse_request(data: bytes) -> Request:
    spi, _, next_payload, version, exchange, flags, _, length = struct.unpack_from(
        "!8s8sBBBBII", data
    )
    assert (version, exchange, flags) == (0x20, 34, 0x08) and length == len(data)
    offset = 28
    proposals: list[list[TransformSpec]] = []
    ke_group, ke_data, cookie, nonce = 0, b"", None, b""
    while next_payload:
        payload_type = next_payload
        next_payload, _, p_length = struct.unpack_from("!BBH", data, offset)
        body = data[offset + 4 : offset + p_length]
        offset += p_length
        if payload_type == PAYLOAD_SA:
            proposals = _parse_proposals(body)
        elif payload_type == PAYLOAD_KE:
            ke_group, ke_data = struct.unpack_from("!H", body)[0], body[4:]
        elif payload_type == PAYLOAD_NONCE:
            nonce = body
        elif payload_type == PAYLOAD_NOTIFY and struct.unpack_from("!H", body, 2)[0] == COOKIE:
            cookie = body[4:]
    assert offset == len(data)
    return Request(spi, proposals, ke_group, ke_data, cookie, nonce)


def _parse_proposals(body: bytes) -> list[list[TransformSpec]]:
    proposals, offset, more = [], 0, True
    while more:
        last, _, length, _, protocol, spi_size, count = struct.unpack_from("!BBHBBBB", body, offset)
        assert protocol == 1 and spi_size == 0
        transforms: list[TransformSpec] = []
        cursor = offset + 8
        for _ in range(count):
            _, _, t_length, kind, _, transform_id = struct.unpack_from("!BBHBBH", body, cursor)
            key_length = struct.unpack_from("!H", body, cursor + 10)[0] if t_length == 12 else None
            transforms.append((kind, transform_id, key_length))
            cursor += t_length
        assert cursor == offset + length
        proposals.append(transforms)
        offset += length
        more = last == 2
    return proposals


@dataclass
class Responder:
    """IKEv2 responder policy. Lists are in the responder's preference order."""

    groups: list[int] = field(default_factory=lambda: [20])
    addke: list[int] = field(default_factory=list)  # ML-KEM ids accepted in ADDKE1
    require_addke: bool = False
    encryption: list[tuple[int, int | None]] = field(default_factory=lambda: [AES256GCM])
    prf: list[int] = field(default_factory=lambda: [6])
    integrity: list[int] = field(default_factory=lambda: [13])
    cookie: bytes | None = None
    ikev1: bool = False
    silent: bool = False
    vendor_ids: list[bytes] = field(default_factory=lambda: [STRONGSWAN_VID])
    requests: list[Request] = field(default_factory=list)
    accepted_sa: int = 0  # answers that carried an SA (half-open IKE SAs on a real responder)

    def handle(self, data: bytes) -> bytes | None:
        if self.silent:
            return None
        request = parse_request(data)
        self.requests.append(request)
        if self.ikev1:
            return struct.pack("!8s8sBBBBII", request.spi, os.urandom(8), 0, 0x10, 2, 0, 0, 28)
        if self.cookie is not None and request.cookie != self.cookie:
            return self._answer(request, [(PAYLOAD_NOTIFY, _notify(COOKIE, self.cookie))])
        chosen = next((c for p in request.proposals if (c := self._choose(p)) is not None), None)
        if chosen is None:
            return self._answer(request, [(PAYLOAD_NOTIFY, _notify(NO_PROPOSAL_CHOSEN))])
        group = next(t[1] for t in chosen if t[0] == TRANSFORM_KE)
        if request.ke_group != group:
            notify = _notify(INVALID_KE_PAYLOAD, struct.pack("!H", group))
            return self._answer(request, [(PAYLOAD_NOTIFY, notify)])
        self.accepted_sa += 1
        ke = key_exchange_data(group) or b""
        items = [
            (PAYLOAD_SA, _proposal(1, chosen, True)),
            (PAYLOAD_KE, struct.pack("!HH", group, 0) + ke),
            (PAYLOAD_NONCE, os.urandom(32)),
            (PAYLOAD_NOTIFY, _notify(16431, struct.pack("!HH", 2, 3))),
            (PAYLOAD_NOTIFY, _notify(16430)),
            *((PAYLOAD_VENDOR_ID, v) for v in self.vendor_ids),
        ]
        return self._answer(request, items)

    def _choose(self, proposal: list[TransformSpec]) -> list[TransformSpec] | None:
        def pick(kind: int, accepted: list[int]) -> TransformSpec | None:
            offered = [t for t in proposal if t[0] == kind]
            return next((t for a in accepted for t in offered if t[1] == a), None)

        encr = next(
            (t for e in self.encryption for t in proposal if t[0] == TRANSFORM_ENCR and t[1:] == e),
            None,
        )
        prf = pick(TRANSFORM_PRF, self.prf)
        ke = pick(TRANSFORM_KE, self.groups)
        if encr is None or prf is None or ke is None:
            return None
        chosen = [encr, prf]
        if encr[1] not in _AEAD:
            integ = pick(TRANSFORM_INTEG, self.integrity)
            if integ is None:
                return None
            chosen.append(integ)
        chosen.append(ke)
        addke = [t for t in proposal if t[0] == TRANSFORM_ADDKE1]
        if addke:
            extra = pick(TRANSFORM_ADDKE1, self.addke)
            if extra is None and not self.require_addke and any(t[1] == 0 for t in addke):
                extra = (TRANSFORM_ADDKE1, 0, None)
            if extra is None:
                return None
            chosen.append(extra)
        elif self.require_addke:
            return None
        return chosen

    @staticmethod
    def _answer(request: Request, items: list[tuple[int, bytes]]) -> bytes:
        body = _payloads(items)
        header = struct.pack(
            "!8s8sBBBBII",
            request.spi,
            os.urandom(8),
            items[0][0],
            0x20,
            34,
            0x20,
            0,
            28 + len(body),
        )
        return header + body


class FakeChannel:
    def __init__(self, responder: Responder | None, nat_t: bool) -> None:
        self.responder = responder
        self.nat_t = nat_t
        self.inbox: deque[bytes] = deque()
        self.sent = 0

    def send(self, data: bytes, /) -> None:
        self.sent += 1
        if self.responder is None:
            return
        if self.nat_t:
            assert data.startswith(NON_ESP_MARKER)
            data = data[4:]
        answer = self.responder.handle(data)
        if answer is not None:
            self.inbox.append(NON_ESP_MARKER + answer if self.nat_t else answer)

    def recv(self, timeout: float, /) -> bytes | None:
        return self.inbox.popleft() if self.inbox else None

    def close(self) -> None:
        pass


class FakeNetwork:
    """channel_factory: one responder per UDP port; other ports never answer."""

    def __init__(self, **ports: Responder) -> None:
        self.ports = {int(k.removeprefix("udp")): v for k, v in ports.items()}
        self.channels: list[tuple[str, int, FakeChannel]] = []

    def __call__(self, address: str, port: int) -> FakeChannel:
        channel = FakeChannel(self.ports.get(port), nat_t=port == 4500)
        self.channels.append((address, port, channel))
        return channel


def prober(network: FakeNetwork, **kwargs: object) -> IkeProber:
    return IkeProber(channel_factory=network, sleep=lambda _: None, **kwargs)  # type: ignore[arg-type]


# -- probing -------------------------------------------------------------------------------


def test_accepted_hybrid_mlkem1024_required() -> None:
    responder = Responder(groups=[20, 21], addke=[37], require_addke=True)
    network = FakeNetwork(udp500=responder)
    result = prober(network).probe("192.0.2.10")

    assert result is not None and result.port == 500 and result.ike_version == "2.0"
    assert result.selected == IkeProposal(
        encryption="aes256gcm16",
        prf="prfsha384",
        key_exchange="ecp384",
        additional_key_exchanges=["mlkem1024"],
    )
    assert result.ke_payload_bytes == 96  # ECP-384 x || y
    assert result.accepted_additional_key_exchanges == ["mlkem1024"]
    assert result.additional_key_exchange_required is True
    assert set(result.accepted_groups) == {"ecp384", "ecp521"}
    assert "mlkem768" not in result.accepted_additional_key_exchanges
    assert result.accepted_encryption == ["aes256gcm16"]
    assert result.accepted_prf == ["prfsha384"]
    assert result.vendor == "strongswan"
    assert result.signature_hashes == ["sha256", "sha384"]
    assert "IKEV2_FRAGMENTATION_SUPPORTED" in result.notifications
    # Stateless enumeration: only the first exchange (with matching KE) got an SA back.
    assert responder.accepted_sa == 1
    assert result.exchanges == len(responder.requests) <= 64


def test_transcript_records_each_exchange() -> None:
    responder = Responder(groups=[20, 21], addke=[37], require_addke=True)
    result = prober(FakeNetwork(udp500=responder)).probe("192.0.2.10")
    assert result is not None
    steps = result.transcript
    assert steps[0].title == "UDP target" and steps[0].sent == "udp 192.0.2.10:500"
    exchanges = steps[1:]
    assert len(exchanges) == result.exchanges == len(responder.requests)
    first = exchanges[0]
    assert first.title == "IKE_SA_INIT offering every transform (ML-KEM ADDKE proposals first)"
    assert first.outcome == "accepted"
    assert first.received is not None
    assert first.received.startswith("SA selected: aes256gcm16 / prfsha384 / ecp384 + mlkem1024")
    assert "vendor IDs: " in first.received
    by_title = {s.title: s for s in exchanges}
    addke = by_title["mlkem1024 as additional key exchange on ecp384"]
    assert addke.sent is not None and "ADDKE1 mlkem1024" in addke.sent
    assert "decoy KE payload" in addke.sent
    assert by_title["Encryption 3des-cbc"].received == "NO_PROPOSAL_CHOSEN"
    assert by_title["Encryption 3des-cbc"].outcome == "refused"


def test_dh14_acceptance_and_legacy_transforms() -> None:
    responder = Responder(
        groups=[14, 2],
        encryption=[AES128CBC, DES3],
        prf=[2, 5],
        integrity=[2, 12],
        vendor_ids=[b"CISCO-DELETE-REASON"],
    )
    result = prober(FakeNetwork(udp500=responder)).probe("192.0.2.11")

    assert result is not None
    # Preferred KE (ecp384) refused, INVALID_KE asked for modp2048, the retry was accepted.
    assert result.selected is not None and result.selected.key_exchange == "modp2048"
    assert result.ke_payload_bytes == 256
    assert result.accepted_groups == ["modp2048", "modp1024"]
    assert "ecp384" in result.rejected_groups and "mlkem1024" in result.rejected_groups
    assert result.accepted_additional_key_exchanges == []
    assert result.additional_key_exchange_required is None
    assert set(result.accepted_encryption) == {"aes128-cbc", "3des-cbc"}
    assert set(result.accepted_prf) == {"prfsha1", "prfsha256"}
    assert set(result.accepted_integrity) == {"sha1-96", "sha256-128"}
    assert result.vendor == "cisco"


def test_no_proposal_chosen_falls_back_to_minimum_group() -> None:
    # Accepts only DH 2 with 3DES: the full offer's AES proposals are all refused.
    responder = Responder(groups=[2], encryption=[DES3], prf=[2], integrity=[2])
    result = prober(FakeNetwork(udp500=responder)).probe("192.0.2.12")

    assert result is not None and result.ike_version == "2.0"
    assert result.accepted_groups == ["modp1024"]
    assert "modp2048" in result.rejected_groups
    matrix = evaluate_matrix(_snapshot(result)).matrix
    assert matrix.pillars[MatrixPillar.IKE_KEX].tier is CnsaTier.EXPOSED


def test_full_refusal_is_recorded_not_enumerated_further() -> None:
    responder = Responder(groups=[99])  # nothing we offer
    result = prober(FakeNetwork(udp500=responder)).probe("192.0.2.13")
    assert result is not None and result.accepted_groups == []
    assert any("refused every offered proposal" in n for n in result.notes)
    assert len(responder.requests) == 1


def test_cookie_is_echoed() -> None:
    responder = Responder(cookie=b"\x01" * 16)
    result = prober(FakeNetwork(udp500=responder), enumerate_transforms=False).probe("192.0.2.14")
    assert result is not None and result.cookie_required
    assert result.selected is not None and result.selected.key_exchange == "ecp384"
    first, second = responder.requests[:2]
    assert second.cookie == b"\x01" * 16
    assert (second.spi, second.nonce, second.ke_data) == (first.spi, first.nonce, first.ke_data)


def test_nat_t_fallback_on_4500() -> None:
    network = FakeNetwork(udp4500=Responder())
    result = prober(network, enumerate_transforms=False).probe("192.0.2.15")
    assert result is not None and result.port == 4500
    assert [port for _, port, _ in network.channels] == [500, 4500]


def test_ikev1_only() -> None:
    result = prober(FakeNetwork(udp500=Responder(ikev1=True))).probe("192.0.2.16")
    assert result is not None and result.ike_version == "1.0"
    assert _tier(result) is CnsaTier.EXPOSED


def test_silent_host_returns_none_within_retries() -> None:
    network = FakeNetwork(udp500=Responder(silent=True))
    assert prober(network, retries=2).probe("192.0.2.17") is None
    assert [channel.sent for _, _, channel in network.channels] == [3, 3]


def test_port_errors_move_to_next_port() -> None:
    def factory(address: str, port: int) -> FakeChannel:
        if port == 500:
            raise OSError("unreachable")
        return FakeChannel(Responder(), nat_t=True)

    result = IkeProber(channel_factory=factory, enumerate_transforms=False).probe("192.0.2.18")
    assert result is not None and result.port == 4500


def test_exchange_budget_stops_enumeration() -> None:
    responder = Responder(groups=[20, 19, 14])
    result = prober(FakeNetwork(udp500=responder), max_exchanges=5).probe("192.0.2.19")
    assert result is not None and result.exchanges == 5 == len(responder.requests)
    assert any("Enumeration stopped" in n for n in result.notes)


def test_timeout_validation() -> None:
    with pytest.raises(ValueError):
        IkeProber(timeout=0)
    assert IkeProber().timeout == 3.0


def test_offer_proposals_split_aead_and_cbc() -> None:
    p = IkeProber()
    offer = Offer(("aes256gcm16", "aes256-cbc"), ("prfsha384",), ("sha384-192",), ("ecp384",))
    aead, cbc = p.proposals(offer)
    assert (TRANSFORM_INTEG, 13, None) not in aead and (TRANSFORM_INTEG, 13, None) in cbc
    assert (TRANSFORM_ENCR, 20, 256) in aead and (TRANSFORM_ENCR, 12, 256) in cbc


@pytest.mark.parametrize(
    ("group", "size"),
    [(19, 64), (20, 96), (21, 132), (31, 32), (32, 56), (14, 256), (2, 128), (37, 1568)],
)
def test_key_exchange_data_sizes(group: int, size: int) -> None:
    data = key_exchange_data(group)
    assert data is not None and len(data) == size


def test_mlkem_encapsulation_key_coefficients_are_reduced() -> None:
    data = key_exchange_data(36)
    assert data is not None and len(data) == 1184
    packed = data[:-32]
    for i in range(0, len(packed), 3):
        a = packed[i] | (packed[i + 1] & 0x0F) << 8
        b = packed[i + 1] >> 4 | packed[i + 2] << 4
        assert a < 3329 and b < 3329


def test_parse_rejects_foreign_spi_and_requests() -> None:
    responder = Responder()
    p = IkeProber()
    spi = os.urandom(8)
    proposals = p.proposals(Offer(("aes256gcm16",), ("prfsha384",), (), ("ecp384",)))
    packet = build_ike_sa_init(spi, proposals, 20, key_exchange_data(20) or b"", os.urandom(32))
    answer = responder.handle(packet)
    assert answer is not None
    assert parse_ike_response(answer, os.urandom(8)) is None
    assert parse_ike_response(packet, spi) is None  # a request, not a response
    parsed = parse_ike_response(answer, spi)
    assert parsed is not None and parsed.kind == "accepted" and parsed.ke_group == 20
    assert parse_ike_response(answer[:40], spi) is not None  # truncated: no crash


def test_vendor_id_description() -> None:
    assert describe_vendor_id(STRONGSWAN_VID) == (STRONGSWAN_VID.hex(), "strongswan")
    assert describe_vendor_id(b"FLEXVPN-SUPPORTED") == ("FLEXVPN-SUPPORTED", "cisco")
    assert describe_vendor_id(b"\x00\x01") == ("0001", None)


@pytest.fixture()
def udp_responder() -> Iterator[tuple[int, Responder]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(2.0)
    responder = Responder()
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                data, peer = sock.recvfrom(65535)
            except (TimeoutError, OSError):
                continue
            answer = responder.handle(data)
            if answer is not None:
                sock.sendto(answer, peer)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield sock.getsockname()[1], responder
    stop.set()
    sock.close()
    thread.join(timeout=3)


def test_real_udp_socket_on_loopback(udp_responder: tuple[int, Responder]) -> None:
    port, responder = udp_responder
    result = IkeProber(ports=(port,), timeout=2.0, enumerate_transforms=False).probe("127.0.0.1")
    assert result is not None and result.port == port
    assert result.selected is not None and result.selected.key_exchange == "ecp384"


def test_conftest_guard_blocks_udp_to_non_loopback() -> None:
    with pytest.raises(AssertionError, match="network connection"):
        IkeProber(ports=(500,), retries=0).probe("192.0.2.20")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        with pytest.raises(AssertionError):
            sock.sendto(b"x", ("192.0.2.20", 500))
    finally:
        sock.close()


# -- matrix --------------------------------------------------------------------------------


def _snapshot(probe: IkeProbeResult | None, **sources: str) -> HostSnapshot:
    return HostSnapshot(
        platform=PlatformInfo(vendor="unknown"),
        ike_probe=probe,
        sources={"ike": SOURCE_IKE_PROBE, **sources},
    )


def _tier(probe: IkeProbeResult, standard: EvalStandard = EvalStandard.CNSA_2_0) -> CnsaTier:
    return evaluate_matrix(_snapshot(probe), standard).matrix.pillars[MatrixPillar.IKE_KEX].tier


def _result(
    groups: list[str], addke: list[str] | None = None, required: bool | None = None
) -> IkeProbeResult:
    return IkeProbeResult(
        port=500,
        ike_version="2.0",
        accepted_groups=groups,
        accepted_additional_key_exchanges=addke or [],
        additional_key_exchange_required=required,
        accepted_encryption=["aes256gcm16"],
        accepted_prf=["prfsha384"],
    )


@pytest.mark.parametrize(
    ("groups", "addke", "required", "cnsa", "nist"),
    [
        (["ecp384"], ["mlkem1024"], True, CnsaTier.COMPLIANT, CnsaTier.COMPLIANT),
        (["ecp384"], ["mlkem768"], True, CnsaTier.TRANSITION, CnsaTier.COMPLIANT),
        (["ecp384"], ["mlkem1024"], False, CnsaTier.TRANSITION, CnsaTier.TRANSITION),
        (["ecp384"], None, None, CnsaTier.LEGACY, CnsaTier.LEGACY),
        (["ecp521"], None, None, CnsaTier.LEGACY, CnsaTier.LEGACY),
        (["ecp256"], None, None, CnsaTier.EXPOSED, CnsaTier.LEGACY),
        (["modp2048"], None, None, CnsaTier.EXPOSED, CnsaTier.LEGACY),
        (["ecp384", "modp1024"], None, None, CnsaTier.EXPOSED, CnsaTier.EXPOSED),
    ],
)
def test_ike_pillar_tiers(
    groups: list[str],
    addke: list[str] | None,
    required: bool | None,
    cnsa: CnsaTier,
    nist: CnsaTier,
) -> None:
    probe = _result(groups, addke, required)
    assert _tier(probe) is cnsa
    assert _tier(probe, EvalStandard.NIST_PQC) is nist


def test_ike_remediation_and_symmetric_transforms() -> None:
    probe = _result(["modp2048"])
    probe.accepted_encryption = ["aes256gcm16", "3des-cbc"]
    probe.accepted_integrity = ["sha1-96"]
    evaluation = evaluate_matrix(_snapshot(probe))
    ike = evaluation.matrix.pillars[MatrixPillar.IKE_KEX]
    assert ike.remediation is not None and "mlkem1024" in ike.remediation.lower()
    assert ike.support == "unsupported" and "upgrade" in ike.remediation.lower()
    assert evaluation.matrix.ike_details == ["modp2048"]
    symmetric = evaluation.matrix.symmetric
    assert symmetric is not None and symmetric.tier is CnsaTier.EXPOSED
    assert symmetric.remediation is not None and "AES-256" in symmetric.remediation
    assert {"3des-cbc", "sha1-96"} <= {a.name for a in symmetric.assessments}
    assert evaluation.matrix.cnsa_approval is CnsaTier.EXPOSED
    finding = next(f for f in evaluation.findings if f.matrix_pillar is MatrixPillar.IKE_KEX)
    assert finding.source == SOURCE_IKE_PROBE


def test_no_responder_is_not_applicable_and_unprobed_hosts_have_no_ike_pillar() -> None:
    pillars = evaluate_matrix(_snapshot(None)).matrix.pillars
    assert pillars[MatrixPillar.IKE_KEX].tier is CnsaTier.NOT_APPLICABLE
    bare = HostSnapshot(platform=PlatformInfo(vendor="unknown"))
    assert MatrixPillar.IKE_KEX not in evaluate_matrix(bare).matrix.pillars


def test_probe_result_drives_matrix_end_to_end() -> None:
    responder = Responder(groups=[20], addke=[37], require_addke=True)
    result = prober(FakeNetwork(udp500=responder)).probe("192.0.2.21")
    assert result is not None
    assert _tier(result) is CnsaTier.COMPLIANT
    optional = prober(FakeNetwork(udp500=Responder(groups=[20], addke=[37]))).probe("192.0.2.22")
    assert optional is not None and optional.additional_key_exchange_required is False
    assert _tier(optional) is CnsaTier.TRANSITION
