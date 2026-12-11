"""The certificate chain a server sends: read, classified and rated, never trust-checked."""

from __future__ import annotations

import socket
import ssl
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from certgen import chain_pem, key_pem, make_certificate, make_chain
from netpqc.api.report import host_telemetry
from netpqc.api.schemas import HostTelemetry, ReportHost
from netpqc.collectors.base import PlatformInfo
from netpqc.core.observations import CHAIN_STATUS_LABELS, SOURCE_TLS_PROBE, TlsProbeResult
from netpqc.db.models import CnsaTier, EvalStandard, MatrixPillar
from netpqc.discovery.certs import parse_certificate
from netpqc.discovery.tls_prober import TlsProber
from netpqc.evaluators import HostSnapshot
from netpqc.evaluators.cnsa2 import evaluate_matrix
from netpqc.reports.insights import Grader, probe_cards
from netpqc.standards import default_catalog
from test_tls_prober import TLS12, TLS13, X25519, FakeTlsServer


def _probe(chain: list[bytes] | None, *, leaf: bytes | None = None) -> TlsProbeResult:
    """Probe a fake classical server that sends ``chain`` (None: the old 2-tuple fetcher)."""
    server = FakeTlsServer({TLS13, TLS12}, {X25519})
    first = leaf or (chain[0] if chain else make_certificate("p384", hash_name="sha384"))

    def fetch(*_: object) -> tuple[bytes, str, list[bytes]] | tuple[bytes, str]:
        if chain is None:
            return first, "TLS_AES_256_GCM_SHA384"
        return first, "TLS_AES_256_GCM_SHA384", chain

    result = TlsProber(connector=server.connect, certificate_fetcher=fetch).probe("192.0.2.1", 443)
    assert result is not None
    return result


def _cert_pillar(result: TlsProbeResult, standard: EvalStandard = EvalStandard.CNSA_2_0):  # type: ignore[no-untyped-def]
    snapshot = HostSnapshot(
        platform=PlatformInfo(vendor="unknown"),
        tls_probes=[result],
        sources={"tls": SOURCE_TLS_PROBE},
    )
    return evaluate_matrix(snapshot, standard).matrix.pillars[MatrixPillar.CERT_KEY]


# -- what the server sent -------------------------------------------------------------


@pytest.mark.parametrize(
    ("chain", "status", "roles"),
    [
        ([make_certificate("p384", hash_name="sha384")], "self_signed", ["leaf"]),
        (make_chain(intermediate=None, root=None, send_root=False)[:1], "leaf_only", ["leaf"]),
        (make_chain(send_root=False), "partial", ["leaf", "intermediate"]),
        (make_chain(), "complete", ["leaf", "intermediate", "root"]),
    ],
)
def test_chain_status(chain: list[bytes], status: str, roles: list[str]) -> None:
    from netpqc.core.observations import chain_role

    result = _probe(chain)
    assert result.chain_status == status
    assert [chain_role(result.chain, i) for i in range(len(result.chain))] == roles
    assert len(result.chain) == len(chain)
    assert result.chain[0].subject == parse_certificate(chain[0]).subject
    summary = next(s for s in result.transcript if s.title.startswith("Certificate"))
    assert CHAIN_STATUS_LABELS[status] in (summary.received or "")


def test_fetchers_that_cannot_show_the_chain_are_called_not_visible() -> None:
    result = _probe(None)
    assert result.chain_status == "not_visible"
    assert len(result.chain) == 1  # the leaf is still rated
    assert result.certificate is not None


def test_ca_certificates_are_marked() -> None:
    result = _probe(make_chain(send_root=False))
    assert [c.is_ca for c in result.chain] == [False, True]


# -- rating -----------------------------------------------------------------------------


def test_p384_chain_is_rated_like_its_endpoint() -> None:
    # ECDSA P-384 is CNSA 1.0: not approved by CNSA 2.0, but not exposed either.
    pillar = _cert_pillar(_probe(make_chain()))
    assert pillar.tier is CnsaTier.LEGACY
    assert [a.name.split(":")[0] for a in pillar.assessments] == [
        "device.example.internal",
        "CA Issuing CA",
        "CA Root CA",
    ]


def test_p256_issuing_ca_lowers_the_rating_of_a_p384_endpoint() -> None:
    chain = make_chain(leaf="p384", intermediate="p256", root="p384", send_root=False)
    pillar = _cert_pillar(_probe(chain))
    tiers = {a.name.split(":")[0]: a.tier for a in pillar.assessments}
    assert tiers["device.example.internal"] is CnsaTier.LEGACY
    assert tiers["CA Issuing CA"] is CnsaTier.EXPOSED
    assert pillar.tier is CnsaTier.EXPOSED
    notes = " ".join(pillar.notes)
    assert "CA certificate(s) in the chain do not meet the standard" in notes
    assert "Chain sent without its root" in notes


def test_a_roots_own_signature_is_not_rated() -> None:
    # The root signs itself with SHA-256; that signature anchors nothing, so it must not count.
    assert _cert_pillar(_probe(make_chain(root_hash="sha256"))).tier is CnsaTier.LEGACY
    # The same hash on the intermediate's signature is a real weakness.
    weak = make_chain(intermediate_hash="sha256")
    assert _cert_pillar(_probe(weak)).tier is CnsaTier.EXPOSED


def test_nist_pqc_rates_a_p256_ca_as_classical_not_exposed() -> None:
    chain = make_chain(leaf="p256", intermediate="p256", root="p256", send_root=False)
    pillar = _cert_pillar(_probe(chain), EvalStandard.NIST_PQC)
    assert {a.tier for a in pillar.assessments} == {CnsaTier.LEGACY}


def test_a_self_signed_device_certificate_adds_nothing() -> None:
    leaf = make_certificate("p384", hash_name="sha384")
    pillar = _cert_pillar(_probe([leaf]))
    assert len(pillar.assessments) == 1
    assert "Self-signed certificate" in " ".join(pillar.notes)
    assert "CA certificate" not in " ".join(pillar.notes)


def test_a_chain_sent_on_two_ports_is_rated_once() -> None:
    chain = make_chain(intermediate="p256", send_root=False)
    first = _probe(chain)
    second = first.model_copy(update={"port": 8443})
    snapshot = HostSnapshot(
        platform=PlatformInfo(vendor="unknown"),
        tls_probes=[first, second],
        sources={"tls": SOURCE_TLS_PROBE},
    )
    pillar = evaluate_matrix(snapshot).matrix.pillars[MatrixPillar.CERT_KEY]
    assert [a.name.split(":")[0] for a in pillar.assessments].count("CA Issuing CA") == 1


# -- report -----------------------------------------------------------------------------


def test_report_telemetry_and_card_show_the_chain() -> None:
    result = _probe(make_chain(intermediate="p256", send_root=False))
    snapshot = HostSnapshot(
        platform=PlatformInfo(vendor="unknown"),
        tls_probes=[result],
        sources={"tls": SOURCE_TLS_PROBE},
    )
    telemetry = host_telemetry(snapshot)
    assert telemetry is not None
    tls = telemetry.tls[0]
    assert tls.chain_status == "partial"
    assert [c.role for c in tls.chain] == ["leaf", "intermediate"]
    assert tls.chain[1].public_key == "EC secp256r1"

    host = ReportHost.model_construct(telemetry=telemetry, pillar_details={}, address="192.0.2.1")
    cards = probe_cards(host, Grader(EvalStandard.CNSA_2_0, default_catalog()))
    (card,) = [c for c in cards if c.title.startswith("TLS")]
    group = next(g for g in card.groups if g.title == "Certificate chain as sent")
    labels = {g.name.split(":")[0]: g.slug for g in group.grades}
    assert labels["Intermediate"] == "exposed"
    assert labels["Leaf"] == "legacy"
    assert ("Chain", CHAIN_STATUS_LABELS["partial"]) in card.facts


def test_chain_of_an_old_scan_is_empty() -> None:
    assert HostTelemetry().tls == []  # the new fields are optional, so stored scans still load


# -- a real OpenSSL listener that sends a chain ---------------------------------------------


@pytest.fixture()
def chain_server(tmp_path: Path) -> Iterator[int]:
    chain = make_chain(leaf="p384", intermediate="p256", send_root=False)
    (tmp_path / "chain.pem").write_bytes(chain_pem(chain))
    (tmp_path / "key.pem").write_bytes(key_pem("p384"))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(tmp_path / "chain.pem", tmp_path / "key.pem")
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.2)
    stop = threading.Event()

    def handle(conn: socket.socket) -> None:
        conn.settimeout(2)
        try:
            with context.wrap_socket(conn, server_side=True):
                pass
        except (OSError, ssl.SSLError):
            pass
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


def test_the_chain_is_read_from_a_real_handshake(chain_server: int) -> None:
    result = TlsProber(timeout=2).probe("127.0.0.1", chain_server)
    assert result is not None
    assert result.chain_status == "partial"
    assert [c.public_key_algorithm for c in result.chain] == ["ec", "ec"]
    assert [c.curve for c in result.chain] == ["secp384r1", "secp256r1"]
    assert "TLSv1.3" in result.versions  # the chain is read even when TLS 1.3 encrypts it
    assert _cert_pillar(result).tier is CnsaTier.EXPOSED


# -- the whole report ---------------------------------------------------------------------


class _ChainSource:
    mode = "test"

    def collect(self, address: str, vendor: str | None) -> HostSnapshot:
        result = _probe(make_chain(intermediate="p256", send_root=False))
        return HostSnapshot(
            platform=PlatformInfo(vendor="unknown"),
            tls_probes=[result],
            sources={"tls": SOURCE_TLS_PROBE},
        )


def test_html_and_json_report_the_chain(client: TestClient) -> None:
    client.app.state.snapshot_source = _ChainSource()  # type: ignore[attr-defined]
    created = client.post("/scan", json={"targets": ["10.0.0.9"], "eval_standard": "CNSA_2_0"})
    scan_id = created.json()["scan_id"]
    html = client.get(f"/scans/{scan_id}/report", params={"format": "html"}).text
    assert "Certificate chain as sent" in html
    assert CHAIN_STATUS_LABELS["partial"] in html
    assert "Intermediate: CN=Issuing CA" in html
    report = client.get(f"/scans/{scan_id}/report").json()
    tls = report["hosts"][0]["telemetry"]["tls"][0]
    assert tls["chain_status"] == "partial"
    assert [c["role"] for c in tls["chain"]] == ["leaf", "intermediate"]
    csv_text = client.get(f"/scans/{scan_id}/report", params={"format": "csv"}).text
    assert "CA Issuing CA" in csv_text
