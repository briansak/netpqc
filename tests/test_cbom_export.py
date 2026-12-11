"""CycloneDX 1.6 CBOM export: schema validity, structure, API and CLI."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from csa_fleet import FleetSource
from netpqc.cli import main
from netpqc.db import session as db_session
from netpqc.db.models import EvalStandard, Host, Scan, ScanHost, ScanStatus
from netpqc.reports import CBOM_MEDIA_TYPE, build_cbom
from netpqc.runner import MockSnapshotSource

jsonschema = pytest.importorskip("jsonschema")
referencing = pytest.importorskip("referencing")

SCHEMAS = Path(__file__).parent / "data" / "cyclonedx"
TARGETS = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]


@cache
def _validator() -> Any:
    """Offline validator for the official bom-1.6 schema (and the schemas it references)."""
    from referencing.jsonschema import DRAFT7

    schemas = [
        json.loads((SCHEMAS / name).read_text())
        for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")
    ]
    registry = referencing.Registry().with_resources(
        (s["$id"], referencing.Resource.from_contents(s, default_specification=DRAFT7))
        for s in schemas
    )
    validator_cls = jsonschema.Draft7Validator
    return validator_cls(schemas[0], registry=registry, format_checker=validator_cls.FORMAT_CHECKER)


def _validate(bom: dict[str, Any]) -> None:
    errors = sorted(_validator().iter_errors(bom), key=lambda e: list(e.absolute_path))
    assert not errors, "\n".join(f"{list(e.absolute_path)}: {e.message}" for e in errors[:10])


def _walk(components: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    for component in components:
        yield component
        yield from _walk(component.get("components", []))


def _props(component: dict[str, Any]) -> dict[str, str]:
    return {p["name"]: p["value"] for p in component.get("properties", [])}


def _refs_used(bom: dict[str, Any]) -> set[str]:
    used: set[str] = set()
    for dependency in bom.get("dependencies", []):
        used |= {dependency["ref"], *dependency["dependsOn"]}
    for component in _walk(bom["components"]):
        crypto = component.get("cryptoProperties", {})
        protocol = crypto.get("protocolProperties", {})
        used |= set(protocol.get("cryptoRefArray", []))
        for refs in protocol.get("ikev2TransformTypes", {}).values():
            used |= set(refs) if isinstance(refs, list) else set()
        certificate = crypto.get("certificateProperties", {})
        used |= {certificate[k] for k in ("signatureAlgorithmRef", "subjectPublicKeyRef")
                 if k in certificate}  # fmt: skip
        material = crypto.get("relatedCryptoMaterialProperties", {})
        if "algorithmRef" in material:
            used.add(material["algorithmRef"])
    return used


def _scan(client: TestClient, **body: Any) -> int:
    client.app.state.snapshot_source = FleetSource()  # type: ignore[attr-defined]
    response = client.post("/scan", json={"targets": TARGETS, **body})
    assert response.status_code == 202, response.text
    scan_id: int = response.json()["scan_id"]
    return scan_id


def _cbom(client: TestClient, scan_id: int) -> dict[str, Any]:
    response = client.get(f"/scans/{scan_id}/report", params={"format": "cbom"})
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == CBOM_MEDIA_TYPE
    assert response.headers["content-disposition"] == (
        f'attachment; filename="netpqc-scan-{scan_id}.cdx.json"'
    )
    bom: dict[str, Any] = response.json()
    return bom


@pytest.fixture()
def fleet_bom(client: TestClient) -> dict[str, Any]:
    return _cbom(client, _scan(client, eval_standard="CNSA_2_0"))


def _device(bom: dict[str, Any], address: str) -> dict[str, Any]:
    return next(c for c in bom["components"] if _props(c).get("address") == address)


def _algorithm(bom: dict[str, Any], name: str) -> dict[str, Any]:
    return next(c for c in bom["components"] if c["bom-ref"] == f"netpqc:algorithm:{name}")


# -- structure -------------------------------------------------------------------------------


def test_cbom_is_valid_cyclonedx_16(fleet_bom: dict[str, Any]) -> None:
    _validate(fleet_bom)
    assert (fleet_bom["bomFormat"], fleet_bom["specVersion"], fleet_bom["version"]) == (
        "CycloneDX",
        "1.6",
        1,
    )
    assert uuid.UUID(fleet_bom["serialNumber"].removeprefix("urn:uuid:"))
    refs = [c["bom-ref"] for c in _walk(fleet_bom["components"])]
    assert len(refs) == len(set(refs)), "bom-refs must be unique"
    assert _refs_used(fleet_bom) <= set(refs), "every reference must resolve"


def test_validator_rejects_non_schema_fields() -> None:
    # Guards the test above: fields outside CycloneDX 1.6 must fail validation.
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "cryptographic-asset",
                "name": "TLS",
                "cryptoProperties": {"assetType": "protocol", "protocolVersion": "1.3"},
            },
            {
                "type": "cryptographic-asset",
                "name": "X25519MLKEM768",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "cryptoFunctions": ["key-exchange"],
                    },
                },
            },
        ],
    }
    messages = [e.message for e in _validator().iter_errors(bom)]
    assert any("protocolVersion" in m for m in messages)
    assert any("key-exchange" in m for m in messages)


def test_metadata(fleet_bom: dict[str, Any]) -> None:
    metadata = fleet_bom["metadata"]
    assert _props(metadata)["csa_advisory_reference"] == "PP-26-4956"
    assert _props(metadata)["evaluation_standard"] == "CNSA_2_0"
    (tool,) = metadata["tools"]["components"]
    assert (tool["type"], tool["name"]) == ("application", "netpqc")


def test_device_properties(fleet_bom: dict[str, Any]) -> None:
    devices = [c for c in fleet_bom["components"] if c["type"] == "device"]
    assert len(devices) == 3
    hybrid = _props(_device(fleet_bom, "10.0.0.1"))
    assert hybrid["cnsa_approval_status"] == "TRANSITION_HYBRID_OR_MIXED"
    assert (hybrid["hndl_exposure"], hybrid["tnfl_exposure"]) == ("low", "legacy_cnsa1")
    assert hybrid["requires_isolation"] == "false"
    assert hybrid["https_kex_status"] == "TRANSITION_HYBRID_OR_MIXED"
    legacy = _device(fleet_bom, "10.0.0.2")
    props = _props(legacy)
    assert (props["hndl_exposure"], props["tnfl_exposure"]) == ("high", "high")
    assert props["requires_isolation"] == "true"
    assert "hardware refresh" in props["isolation_reasons"]
    assert (legacy["name"], legacy["manufacturer"]["name"]) == ("access-sw", "cisco")


def test_protocol_assets(fleet_bom: dict[str, Any]) -> None:
    assets = {c["name"]: c for c in _device(fleet_bom, "10.0.0.1")["components"]}
    tls13 = assets["TLS 1.3 (tcp/443)"]["cryptoProperties"]["protocolProperties"]
    tls12 = assets["TLS 1.2 (tcp/443)"]["cryptoProperties"]["protocolProperties"]
    assert (tls13["type"], tls13["version"]) == ("tls", "1.3")
    assert "netpqc:algorithm:x25519mlkem768" in tls13["cryptoRefArray"]
    # No ML-KEM group in TLS 1.2.
    assert "netpqc:algorithm:x25519mlkem768" not in tls12["cryptoRefArray"]
    assert "netpqc:algorithm:secp384r1" in tls12["cryptoRefArray"]
    assert tls13["cipherSuites"] == [{"name": "TLS_AES_256_GCM_SHA384"}]

    ssh = assets["SSH (tcp/22)"]["cryptoProperties"]["protocolProperties"]
    assert (ssh["type"], ssh["version"]) == ("ssh", "2.0")
    assert "netpqc:algorithm:mlkem768x25519-sha256" in ssh["cryptoRefArray"]
    assert not any("ext-info" in r for r in ssh["cryptoRefArray"])  # signalling only

    ike = assets["IKEv2 (udp/500)"]["cryptoProperties"]["protocolProperties"]
    assert (ike["type"], ike["version"]) == ("ike", "2.0")
    assert ike["ikev2TransformTypes"] == {
        "encr": ["netpqc:algorithm:aes256gcm16"],
        "prf": ["netpqc:algorithm:prfsha384"],
        "ke": ["netpqc:algorithm:ecp384", "netpqc:algorithm:mlkem1024"],
    }


def test_certificate_and_key_assets(fleet_bom: dict[str, Any]) -> None:
    assets = list(_walk(_device(fleet_bom, "10.0.0.1")["components"]))
    (certificate,) = [a for a in assets if a["cryptoProperties"]["assetType"] == "certificate"]
    props = certificate["cryptoProperties"]["certificateProperties"]
    assert props["certificateFormat"] == "X.509"
    assert props["subjectName"] == "CN=device.example.internal"
    assert props["notValidAfter"].endswith("Z")
    assert props["signatureAlgorithmRef"] == "netpqc:algorithm:ecdsa-with-sha384"
    key = next(a for a in assets if a["bom-ref"] == props["subjectPublicKeyRef"])
    material = key["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert (material["type"], material["size"]) == ("public-key", 384)
    assert material["algorithmRef"] == "netpqc:algorithm:ecdsa-secp384r1"
    assert _props(key)["tier"] == "LEGACY_CNSA1"
    tls = next(a for a in assets if a["name"] == "TLS 1.3 (tcp/443)")
    assert certificate["bom-ref"] in tls["cryptoProperties"]["protocolProperties"]["cryptoRefArray"]


@pytest.mark.parametrize(
    ("name", "primitive", "classical", "nist", "functions"),
    [
        ("x25519mlkem768", "kem", 128, 3, ["keygen", "encapsulate", "decapsulate"]),
        ("mlkem1024", "kem", 256, 5, ["keygen", "encapsulate", "decapsulate"]),
        ("secp384r1", "key-agree", 192, 0, ["keygen", "keyderive"]),
        ("ecdsa-secp384r1", "signature", 192, 0, ["sign", "verify"]),
        ("rsa-2048", "signature", 112, 0, ["sign", "verify"]),
        ("aes256-gcm@openssh.com", "ae", 256, 5, ["encrypt", "decrypt", "tag"]),
        ("diffie-hellman-group14-sha1", "key-agree", 112, 0, ["keygen", "keyderive"]),
    ],
)
def test_algorithm_security_levels(
    fleet_bom: dict[str, Any],
    name: str,
    primitive: str,
    classical: int,
    nist: int,
    functions: list[str],
) -> None:
    component = _algorithm(fleet_bom, name)
    assert component["type"] == "cryptographic-asset"
    crypto = component["cryptoProperties"]
    assert crypto["assetType"] == "algorithm"
    props = crypto["algorithmProperties"]
    assert props["primitive"] == primitive
    assert props["classicalSecurityLevel"] == classical
    assert props["nistQuantumSecurityLevel"] == nist
    assert props["cryptoFunctions"] == functions


def test_algorithms_are_shared_and_rated(fleet_bom: dict[str, Any]) -> None:
    algorithms = [c for c in fleet_bom["components"] if c["type"] == "cryptographic-asset"]
    refs = [c["bom-ref"] for c in algorithms]
    assert refs == sorted(set(refs))
    mlkem = _algorithm(fleet_bom, "x25519mlkem768")
    assert mlkem["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] == "768"
    assert _props(mlkem)["tier"] == "TRANSITION_HYBRID_OR_MIXED"
    assert _props(_algorithm(fleet_bom, "mlkem1024"))["tier"] == "COMPLIANT_CNSA2"
    device = _device(fleet_bom, "10.0.0.1")
    dependencies = {d["ref"]: d["dependsOn"] for d in fleet_bom["dependencies"]}
    assert set(dependencies[device["bom-ref"]]) == {c["bom-ref"] for c in device["components"]}


def test_ikev1_device_has_no_transforms(fleet_bom: dict[str, Any]) -> None:
    (ike,) = _device(fleet_bom, "10.0.0.3")["components"]
    protocol = ike["cryptoProperties"]["protocolProperties"]
    assert protocol == {"type": "ike", "version": "1.0"}
    assert "DEPRECATED_IKE_VERSION" in [
        p["value"]
        for p in _device(fleet_bom, "10.0.0.3")["properties"]
        if p["name"] == "deprecation"
    ]


def test_nist_standard_and_failed_hosts(client: TestClient) -> None:
    class Failing(MockSnapshotSource):
        def collect(self, address: str, vendor: str | None) -> Any:
            raise ConnectionError("unreachable")

    client.app.state.snapshot_source = Failing()  # type: ignore[attr-defined]
    scan_id = client.post(
        "/scan", json={"targets": ["192.0.2.9"], "eval_standard": "NIST_PQC"}
    ).json()["scan_id"]
    bom = _cbom(client, scan_id)
    _validate(bom)
    assert _props(bom["metadata"])["evaluation_standard"] == "NIST_PQC"
    (device,) = bom["components"]
    assert "components" not in device
    props = _props(device)
    assert props["hndl_exposure"] == "not_evaluated"
    assert "ConnectionError" in props["error"]
    assert bom["dependencies"] == []


def test_build_cbom_is_deterministic_given_serial_and_time() -> None:
    host = Host(address="198.51.100.7")
    scan = Scan(id=7, targets=["198.51.100.7/32"], status=ScanStatus.PENDING)
    scan.eval_standard = EvalStandard.CNSA_2_0
    scan.scan_hosts = [ScanHost(host=host)]
    serial = uuid.UUID("3e671687-395b-41f5-a30f-a58921a69b79")
    when = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
    first = build_cbom(scan, serial_number=serial, timestamp=when)
    assert first == build_cbom(scan, serial_number=serial, timestamp=when)
    assert first["serialNumber"] == f"urn:uuid:{serial}"
    assert first["metadata"]["timestamp"] == "2026-12-09T12:00:00Z"
    _validate(first)


def test_unknown_scan_returns_404(client: TestClient) -> None:
    assert client.get("/scans/999/report", params={"format": "cbom"}).status_code == 404
    assert client.get("/scans/1/report", params={"format": "xml"}).status_code == 422


# -- CLI -------------------------------------------------------------------------------------


@pytest.fixture()
def cli_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv("NETPQC_DATABASE_URL", f"sqlite:///{tmp_path / 'cli.db'}")
    db_session.get_engine.cache_clear()
    db_session._session_factory.cache_clear()
    yield tmp_path
    db_session.get_engine.cache_clear()
    db_session._session_factory.cache_clear()


def test_cli_scan_and_report_cbom(cli_db: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["scan", *TARGETS, "--eval-standard", "CNSA_2_0", "--format", "cbom"],
                source=FleetSource())  # fmt: skip
    out, err = capsys.readouterr()
    assert code == 0 and "authorized" in err
    scanned = json.loads(out)
    _validate(scanned)
    scan_id = int(_props(scanned["metadata"])["scan_id"])

    output = cli_db / "scan.cdx.json"
    assert main(["report", str(scan_id), "--format", "cbom", "-o", str(output)]) == 0
    stored = json.loads(output.read_text())
    _validate(stored)
    assert stored["serialNumber"] != scanned["serialNumber"]  # every export is a new BOM
    assert stored["components"] == scanned["components"]

    assert main(["report", str(scan_id), "--format", "csv"]) == 0
    assert "threat_vector" in capsys.readouterr().out.splitlines()[0]
    assert main(["report", "424242"]) == 1
    assert "not found" in capsys.readouterr().err
