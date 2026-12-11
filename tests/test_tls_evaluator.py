from collections.abc import Callable

import pytest

from netpqc.collectors.base import TLSEndpoint
from netpqc.db.models import PQCStatus, Severity
from netpqc.evaluators import GateResult, evaluate_tls

GOOD_CIPHER = "TLS_AES_256_GCM_SHA384"
GOOD_CERT = "ecdsa-with-SHA384"

GateFactory = Callable[..., GateResult]  # fixture from conftest.py


def _endpoint(
    versions: list[str] | None = None,
    ciphers: list[str] | None = None,
    cert: str | None = GOOD_CERT,
    name: str = "https",
) -> TLSEndpoint:
    return TLSEndpoint(
        name=name,
        port=443,
        protocol_versions=["TLSv1.3"] if versions is None else versions,
        cipher_suites=[GOOD_CIPHER] if ciphers is None else ciphers,
        cert_signature_algorithm=cert,
    )


def test_all_checks_pass_is_ready_info(gate_for: GateFactory) -> None:
    result = evaluate_tls([_endpoint()], gate_for())
    assert result.status is PQCStatus.READY
    assert len(result.findings) == 1
    assert result.findings[0].severity is Severity.INFO


def test_tls12_when_min_is_13_is_upgradable(gate_for: GateFactory) -> None:
    # Lowest offered version counts, because clients can be downgraded to it.
    result = evaluate_tls([_endpoint(versions=["TLSv1.2", "TLSv1.3"])], gate_for())
    assert result.status is PQCStatus.UPGRADABLE
    assert result.findings[0].severity is Severity.MEDIUM
    assert "Disable TLS 1.2" in (result.findings[0].recommendation or "")


@pytest.mark.parametrize("version", ["TLSv1.0", "TLS 1.1", "SSLv3"])
def test_below_min_version_is_vulnerable(gate_for: GateFactory, version: str) -> None:
    result = evaluate_tls([_endpoint(versions=[version, "1.3"])], gate_for())
    assert result.status is PQCStatus.VULNERABLE
    assert result.findings[0].severity is Severity.HIGH


def test_cipher_not_on_ready_list_is_upgradable(gate_for: GateFactory) -> None:
    result = evaluate_tls([_endpoint(ciphers=[GOOD_CIPHER, "TLS_AES_128_GCM_SHA256"])], gate_for())
    assert result.status is PQCStatus.UPGRADABLE
    assert "TLS_AES_128_GCM_SHA256" in result.findings[0].description


@pytest.mark.parametrize(
    ("cert", "status"),
    [
        ("sha1WithRSAEncryption", PQCStatus.VULNERABLE),
        ("sha256WithRSAEncryption", PQCStatus.UPGRADABLE),
        ("ecdsa-with-SHA256", PQCStatus.READY),
        ("ML-DSA-65", PQCStatus.READY),
        ("made-up-alg", PQCStatus.UNKNOWN),
        (None, PQCStatus.UNKNOWN),
    ],
)
def test_certificate_signature(gate_for: GateFactory, cert: str | None, status: PQCStatus) -> None:
    assert evaluate_tls([_endpoint(cert=cert)], gate_for()).status is status


def test_missing_versions_or_ciphers_is_unknown(gate_for: GateFactory) -> None:
    assert evaluate_tls([_endpoint(versions=[])], gate_for()).status is PQCStatus.UNKNOWN
    assert evaluate_tls([_endpoint(ciphers=[])], gate_for()).status is PQCStatus.UNKNOWN
    assert evaluate_tls([_endpoint(versions=["TLSv9-ish"])], gate_for()).status is (
        PQCStatus.UNKNOWN
    )


@pytest.mark.parametrize("tls", [None, []])
def test_not_collected_is_unknown(gate_for: GateFactory, tls: list[TLSEndpoint] | None) -> None:
    result = evaluate_tls(tls, gate_for())
    assert result.status is PQCStatus.UNKNOWN
    assert result.findings[0].title == "No TLS endpoints collected"
    assert result.findings[0].severity is Severity.MEDIUM


def test_one_finding_per_endpoint_and_worst_wins(gate_for: GateFactory) -> None:
    endpoints = [
        _endpoint(name="https"),
        _endpoint(name="restconf", versions=["TLSv1.0"]),
    ]
    result = evaluate_tls(endpoints, gate_for())
    assert [f.pqc_status for f in result.findings] == [PQCStatus.READY, PQCStatus.VULNERABLE]
    assert result.status is PQCStatus.VULNERABLE


def test_thresholds_come_from_yaml_classic_ios(gate_for: GateFactory) -> None:
    # Classic IOS rules: min_version 1.2, no cipher or certificate rules.
    gate = gate_for(version="15.9.03", os_name="IOS", model="ISR4331")
    result = evaluate_tls([_endpoint(versions=["TLSv1.2"], ciphers=[], cert=None)], gate)
    assert result.status is PQCStatus.READY


def test_gated_transport_is_skipped(gate_for: GateFactory) -> None:
    result = evaluate_tls([_endpoint()], gate_for(model="ISR4321/K9"))
    assert result.status is PQCStatus.VULNERABLE
    assert result.findings == []
