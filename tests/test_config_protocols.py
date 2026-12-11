"""Protocols read from a device's configuration, graded by what their security rests on."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from csa_fleet import IOS_XE
from netpqc.api.schemas import ScanReport
from netpqc.core.observations import ProtocolConfig
from netpqc.db.models import CnsaTier, EvalStandard
from netpqc.evaluators import HostSnapshot
from netpqc.evaluators.cnsa2 import RiskMatrix, evaluate_matrix
from netpqc.reports import render_report_fragment
from netpqc.standards import default_catalog

CATALOG = default_catalog()
CNSA = EvalStandard.CNSA_2_0
NIST = EvalStandard.NIST_PQC


def _config(protocol: str, service: str, key_bits: int | None = None, **settings: str):
    return ProtocolConfig(protocol=protocol, service=service, settings=settings, key_bits=key_bits)


def _matrix(*configs: ProtocolConfig, standard: EvalStandard = CNSA) -> RiskMatrix:
    snapshot = HostSnapshot(platform=IOS_XE, protocol_configs=list(configs))
    return evaluate_matrix(snapshot, standard).matrix


# -- the catalog ----------------------------------------------------------------------


def test_the_catalog_defines_the_three_classes_and_the_protocols() -> None:
    config = CATALOG.config_protocols
    assert config is not None
    assert set(config.classes) == {"asymmetric", "symmetric_psk", "weak"}
    assert {"snmp", "bgp", "macsec", "radius", "tacacs", "eap", "ntp"} <= set(config.protocols)


def test_every_weak_entry_is_exposed_and_every_asymmetric_one_is_legacy() -> None:
    config = CATALOG.config_protocols
    assert config is not None
    for name, protocol in config.protocols.items():
        for key, table in protocol.settings.items():
            for value, entry in table.items():
                for standard in EvalStandard:
                    tier = CATALOG.rate_config_protocol(name, {key: value}, None, standard)[0].tier
                    if entry.klass == "asymmetric":
                        assert tier is CnsaTier.LEGACY, f"{name}.{key}={value}"
                    if entry.klass == "weak" and standard is CNSA:
                        assert tier is CnsaTier.EXPOSED, f"{name}.{key}={value}"


EXPOSED, LEGACY, COMPLIANT = CnsaTier.EXPOSED, CnsaTier.LEGACY, CnsaTier.COMPLIANT
PSK = "symmetric_psk"
TCP_AO = {"auth": "tcp-ao", "mac": "hmac-sha-256"}
MACSEC = {"cipher_suite": "gcm-aes-xpn-256", "key_source": "static"}
MACSEC_EAP = {"cipher_suite": "gcm-aes-256", "key_source": "eap"}
V3 = {"version": "v3", "level": "priv", "priv": "aes256"}


@pytest.mark.parametrize(
    ("protocol", "settings", "bits", "standard", "tier", "klass"),
    [
        ("bgp", {"auth": "md5"}, None, CNSA, EXPOSED, "weak"),
        ("bgp", TCP_AO, None, CNSA, EXPOSED, PSK),
        ("bgp", TCP_AO, None, NIST, COMPLIANT, PSK),
        ("macsec", MACSEC, 256, CNSA, COMPLIANT, PSK),
        ("macsec", MACSEC_EAP, None, CNSA, LEGACY, "asymmetric"),
        ("snmp", {**V3, "auth": "sha384"}, None, CNSA, COMPLIANT, PSK),
        ("snmp", {**V3, "auth": "sha1"}, None, CNSA, EXPOSED, "weak"),
        ("snmp", {"version": "V2C"}, None, NIST, EXPOSED, "weak"),
        ("radius", {"transport": "udp"}, None, NIST, EXPOSED, "weak"),
        ("radius", {"transport": "tls"}, None, CNSA, LEGACY, "asymmetric"),
        ("ntp", {"auth": "nts"}, None, CNSA, LEGACY, "asymmetric"),
    ],
)
def test_ratings_by_class_and_standard(
    protocol: str,
    settings: dict[str, str],
    bits: int | None,
    standard: EvalStandard,
    tier: CnsaTier,
    klass: str,
) -> None:
    ratings = CATALOG.rate_config_protocol(protocol, settings, bits, standard)
    order = [CnsaTier.COMPLIANT, CnsaTier.TRANSITION, CnsaTier.LEGACY, CnsaTier.EXPOSED]
    worst = max(ratings, key=lambda r: order.index(r.tier))
    assert (worst.tier, worst.klass) == (tier, klass)


def test_key_length_rates_a_pre_shared_key() -> None:
    def tier(bits: int, standard: EvalStandard) -> CnsaTier:
        return CATALOG.rate_config_protocol("macsec", {}, bits, standard)[0].tier

    assert tier(256, CNSA) is CnsaTier.COMPLIANT
    assert tier(128, CNSA) is CnsaTier.EXPOSED and tier(128, NIST) is CnsaTier.COMPLIANT
    assert tier(64, NIST) is CnsaTier.EXPOSED


def test_unrecognized_values_are_unknown_and_unknown_names_are_skipped() -> None:
    (rating,) = CATALOG.rate_config_protocol(
        "bgp", {"auth": "quantum-ao", "vrf": "red"}, None, CNSA
    )
    assert rating.tier is CnsaTier.UNKNOWN and rating.name == "auth=quantum-ao"
    assert CATALOG.rate_config_protocol("ospf", {"auth": "md5"}, None, CNSA) == []


# -- the matrix -----------------------------------------------------------------------


def test_no_configuration_means_no_protocol_rating() -> None:
    matrix = _matrix()
    assert matrix.protocols is None and matrix.protocol_details == []


def test_each_configuration_is_one_assessment_with_its_class() -> None:
    matrix = _matrix(
        _config("bgp", "neighbor 192.0.2.1", auth="md5"),
        _config(
            "macsec", "interface Te1/0/1", 256, cipher_suite="gcm-aes-256", key_source="static"
        ),
        _config("radius", "server 10.0.0.5", transport="tls"),
    )
    assert matrix.protocols is not None
    by_name = {a.name: a for a in matrix.protocols.assessments}
    assert by_name["BGP neighbor 192.0.2.1"].kind == "weak"
    assert by_name["MACsec interface Te1/0/1"].kind == "symmetric_psk"
    assert by_name["MACsec interface Te1/0/1"].tier is CnsaTier.COMPLIANT
    assert by_name["RADIUS server 10.0.0.5"].kind == "asymmetric"
    assert matrix.protocols.tier is CnsaTier.EXPOSED
    assert matrix.protocols.remediation and "TCP-AO" in matrix.protocols.remediation
    assert "weak" in " ".join(matrix.protocols.notes)
    assert "BGP neighbor 192.0.2.1 [EXPOSED_NON_APPROVED]" in matrix.protocol_details


def test_configured_protocols_can_lower_the_overall_rating_but_not_raise_it() -> None:
    base = _matrix().cnsa_approval
    assert _matrix(_config("snmp", "user ops", version="v1")).cnsa_approval is CnsaTier.EXPOSED
    compliant = _matrix(_config("macsec", "interface Te1/0/1", 256, cipher_suite="gcm-aes-256"))
    assert compliant.cnsa_approval is base  # a good configuration raises nothing
    unknown = _matrix(_config("ospf", "area 0", auth="md5"))
    assert unknown.cnsa_approval is base  # unrecognized protocols never lower it


def test_public_key_protocols_make_the_host_legacy_at_worst() -> None:
    matrix = _matrix(_config("eap", "dot1x", method="eap-tls"))
    assert matrix.protocols is not None and matrix.protocols.tier is CnsaTier.LEGACY
    assert matrix.cnsa_approval is not CnsaTier.COMPLIANT


def test_the_overall_finding_names_the_protocols() -> None:
    snapshot = HostSnapshot(
        platform=IOS_XE,
        protocol_configs=[_config("bgp", "neighbor 192.0.2.1", auth="md5")],
    )
    findings = evaluate_matrix(snapshot, CNSA).findings
    overall = next(f for f in findings if f.protocol == "cnsa_approval")
    assert "Configured protocols: BGP neighbor 192.0.2.1" in overall.description
    assert overall.recommendation and "TCP-AO" in overall.recommendation
    assert overall.evidence["protocols"]


def test_matrices_stored_before_this_field_still_load() -> None:
    stored = _matrix().model_dump(mode="json")
    stored.pop("protocols")
    stored.pop("protocol_details")
    assert RiskMatrix.model_validate(stored).protocols is None


# -- the report -----------------------------------------------------------------------


class _ConfigSource:
    mode = "test"

    def collect(self, address: str, vendor: str | None) -> HostSnapshot:
        return HostSnapshot(
            platform=IOS_XE,
            protocol_configs=[
                _config("bgp", "neighbor 192.0.2.1", auth="md5"),
                _config(
                    "macsec", "interface Te1/0/1", 256, cipher_suite="gcm-aes-256", key_source="eap"
                ),
            ],
            sources={"platform": "mock"},
        )


@pytest.fixture()
def report(client: TestClient) -> tuple[TestClient, int, ScanReport]:
    client.app.state.snapshot_source = _ConfigSource()  # type: ignore[attr-defined]
    created = client.post("/scan", json={"targets": ["10.0.0.9"], "eval_standard": "CNSA_2_0"})
    scan_id = created.json()["scan_id"]
    data = ScanReport.model_validate(client.get(f"/scans/{scan_id}/report").json())
    return client, scan_id, data


def test_report_lists_the_configured_protocols_with_classes(
    report: tuple[TestClient, int, ScanReport],
) -> None:
    _, _, data = report
    (host,) = data.hosts
    assert host.config_protocols is not None
    kinds = {a.name: a.kind for a in host.config_protocols.assessments}
    assert kinds == {"BGP neighbor 192.0.2.1": "weak", "MACsec interface Te1/0/1": "asymmetric"}
    assert host.protocol_details and host.cnsa_approval_status is CnsaTier.EXPOSED


def test_html_and_csv_show_the_configured_protocols(
    report: tuple[TestClient, int, ScanReport],
) -> None:
    client, scan_id, data = report
    html = render_report_fragment(data)
    assert "Configured protocols" in html and "BGP neighbor 192.0.2.1" in html
    assert "cfg-asymmetric" in html and "cfg-weak" in html
    csv_text = client.get(f"/scans/{scan_id}/report?format=csv").text
    assert "protocol_details" in csv_text.splitlines()[0]
    assert "BGP neighbor 192.0.2.1" in csv_text
