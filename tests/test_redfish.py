"""Redfish BMC discovery against canned payloads: certificates, protocols, security, matrix."""

from __future__ import annotations

import json
import ssl
from collections.abc import Mapping, Sequence
from typing import Any

import pytest
from pydantic import SecretStr

from certgen import make_certificate
from netpqc.collectors.base import DeviceCredentials
from netpqc.core.observations import SOURCE_REDFISH, RedfishResult, TlsProbeResult
from netpqc.core.vault import EnvCredentialProvider
from netpqc.db.models import CnsaTier, EvalStandard, MatrixPillar
from netpqc.discovery import DiscoveryOrchestrator, DiscoverySettings
from netpqc.discovery.methods import HostTarget, normalize_methods
from netpqc.discovery.redfish import (
    RedfishClient,
    parse_protocols,
    safe_path,
    security_settings,
)
from netpqc.evaluators.cnsa2 import evaluate_matrix

BMC_PASSWORD = "bmc-s3cret"
CREDS = DeviceCredentials(username="root", password=SecretStr(BMC_PASSWORD))
HTTPS_CERT = "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates/1"
LDAP_CERT = "/redfish/v1/AccountService/LDAP/Certificates/1"


def _pem(kind: str = "rsa2048") -> str:
    hash_name = "sha384" if kind == "p384" else "sha256"
    return make_certificate(kind, hash_name=hash_name, names=("idrac-abc123",), pem=True).decode()


def bmc_documents(cert_kind: str = "rsa2048") -> dict[str, dict[str, Any]]:
    return {
        "/redfish/v1/": {
            "@odata.id": "/redfish/v1/",
            "RedfishVersion": "1.17.0",
            "Vendor": "Dell",
            "Product": "Integrated Dell Remote Access Controller",
            "CertificateService": {"@odata.id": "/redfish/v1/CertificateService"},
            "Managers": {"@odata.id": "/redfish/v1/Managers"},
        },
        "/redfish/v1/CertificateService": {
            "CertificateLocations": {
                "@odata.id": "/redfish/v1/CertificateService/CertificateLocations"
            },
        },
        "/redfish/v1/CertificateService/CertificateLocations": {
            "Links": {
                "Certificates": [
                    {"@odata.id": HTTPS_CERT},
                    {"@odata.id": LDAP_CERT},
                    {"@odata.id": "https://evil.example/redfish/v1/x"},
                    {"@odata.id": "/redfish/v1/../../etc/passwd"},
                ]
            }
        },
        HTTPS_CERT: {"CertificateString": _pem(cert_kind), "CertificateType": "PEM"},
        LDAP_CERT: {"CertificateString": _pem("p384"), "CertificateType": "PEM"},
        "/redfish/v1/Managers": {"Members": [{"@odata.id": "/redfish/v1/Managers/1"}]},
        "/redfish/v1/Managers/1": {
            "Model": "15G Monolithic",
            "FirmwareVersion": "7.00.00.00",
            "NetworkProtocol": {"@odata.id": "/redfish/v1/Managers/1/NetworkProtocol"},
            "SecurityPolicy": {"@odata.id": "/redfish/v1/Managers/1/SecurityPolicy"},
        },
        "/redfish/v1/Managers/1/NetworkProtocol": {
            "HTTPS": {"ProtocolEnabled": True, "Port": 443},
            "SSH": {"ProtocolEnabled": True, "Port": 22},
            "IPMI": {"ProtocolEnabled": True, "Port": 623},
            "Telnet": {"ProtocolEnabled": False, "Port": 23},
            "SNMP": {
                "ProtocolEnabled": True,
                "Port": 161,
                "EnableSNMPv1": False,
                "EnableSNMPv2c": True,
                "EnableSNMPv3": True,
                "AuthenticationProtocol": "HMAC_SHA96",
                "EncryptionProtocol": "CFB128_AES128",
            },
            "Description": "not a protocol",
        },
        "/redfish/v1/Managers/1/SecurityPolicy": {
            "SecurityState": "Production",
            "TLS": {
                "Server": {
                    "CipherSuites": {
                        "AllowedCipherSuites": ["TLS_AES_256_GCM_SHA384", "TLS_RSA_WITH_3DES"]
                    }
                }
            },
            "SSH": {"MACAlgorithms": {"AllowedMACAlgorithms": ["hmac-sha2-512", "hmac-sha1"]}},
        },
    }


class FakeBmc:
    """HttpGet for one BMC port. Records each request URL and whether it carried credentials."""

    def __init__(
        self,
        documents: Mapping[str, dict[str, Any]],
        *,
        status: int = 200,
        error: Exception | None = None,
    ) -> None:
        self.documents = documents
        self.status = status
        self.error = error
        self.calls: list[tuple[str, bool]] = []

    def __call__(self, url: str, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
        self.calls.append((url, "Authorization" in headers))
        assert url.startswith("https://")
        path = url.split(":", 2)[2].split("/", 1)[1]
        path = "/" + path
        if self.error is not None and "Authorization" in headers:
            raise self.error
        if self.status != 200 and "Authorization" in headers:
            return self.status, b""
        document = self.documents.get(path)
        if document is None:
            return 404, b""
        return 200, json.dumps(document).encode()


def client(bmc: FakeBmc, ports: Sequence[int] = (443,), **kwargs: Any) -> RedfishClient:
    return RedfishClient(ports=ports, anonymous_get=bmc, authenticated_get=bmc, **kwargs)


def test_certificate_locations_and_network_protocol() -> None:
    bmc = FakeBmc(bmc_documents())
    result = client(bmc).probe("192.0.2.50", CREDS)

    assert result is not None and result.authenticated
    assert (result.port, result.redfish_version, result.vendor) == (443, "1.17.0", "Dell")
    assert result.model == "15G Monolithic" and result.firmware_version == "7.00.00.00"
    assert result.managers == ["/redfish/v1/Managers/1"]

    https, ldap = result.certificates
    assert https.usage == "https" and ldap.usage == "other"
    assert https.certificate is not None
    assert https.certificate.public_key_algorithm == "rsa" and https.certificate.key_bits == 2048
    assert https.certificate.self_signed and https.certificate.signature_hash == "sha256"
    assert ldap.certificate is not None and ldap.certificate.public_key_algorithm == "ec"
    assert sum("Skipped unexpected link" in n for n in result.notes) == 2

    protocols = {p.name: p for p in result.protocols}
    assert set(protocols) == {"HTTPS", "SSH", "IPMI", "Telnet", "SNMP"}
    assert protocols["IPMI"].enabled is True and protocols["IPMI"].port == 623
    assert protocols["Telnet"].enabled is False
    assert protocols["SNMP"].settings["EnableSNMPv2c"] == "true"

    assert result.security_state == "Production"
    assert result.security_settings[
        "SecurityPolicy.TLS.Server.CipherSuites.AllowedCipherSuites"
    ] == [
        "TLS_AES_256_GCM_SHA384",
        "TLS_RSA_WITH_3DES",
    ]
    # The service root is read without credentials; the rest only with them.
    assert bmc.calls[0] == ("https://192.0.2.50:443/redfish/v1/", False)
    assert all(auth for _, auth in bmc.calls[1:])
    assert not any("evil.example" in url or ".." in url for url, _ in bmc.calls)


def test_default_bmc_certificate_and_management_protocols_are_exposed() -> None:
    result = client(FakeBmc(bmc_documents())).probe("192.0.2.51", CREDS)
    assert result is not None
    snapshot = _snapshot(result)

    cnsa = evaluate_matrix(snapshot, EvalStandard.CNSA_2_0).matrix
    cert = cnsa.pillars[MatrixPillar.CERT_KEY]
    assert cert.tier is CnsaTier.EXPOSED and cert.source == SOURCE_REDFISH
    assert any("Self-signed BMC certificate" in n for n in cert.notes)
    # Only the HTTPS server certificate is rated, not the LDAP trust anchor.
    assert len(cert.assessments) == 1
    nist = evaluate_matrix(snapshot, EvalStandard.NIST_PQC).matrix
    assert nist.pillars[MatrixPillar.CERT_KEY].tier is CnsaTier.LEGACY

    management = cnsa.management
    assert management is not None and management.tier is CnsaTier.EXPOSED
    names = set(cnsa.management_details)
    assert {"IPMI (port 623)", "SNMPv2c (port 161)", "SNMP auth HMAC_SHA96"} <= names
    assert not any(n.startswith(("Telnet", "HTTPS", "SSH")) for n in names)
    assert management.remediation
    assert any("Production" in n for n in management.notes)
    assert cnsa.cnsa_approval is CnsaTier.EXPOSED

    symmetric = cnsa.symmetric
    assert symmetric is not None
    rated = {a.name: a.tier for a in symmetric.assessments}
    assert rated["hmac-sha1"] is CnsaTier.EXPOSED
    assert "TLS_RSA_WITH_3DES" in rated

    evaluation = evaluate_matrix(snapshot)
    overall = next(f for f in evaluation.findings if f.matrix_pillar is MatrixPillar.CNSA_APPROVAL)
    assert overall.evidence is not None and "management" in overall.evidence


def test_pqc_ready_bmc_is_not_downgraded_by_safe_protocols() -> None:
    documents = bmc_documents("p384")
    documents["/redfish/v1/Managers/1/NetworkProtocol"] = {
        "HTTPS": {"ProtocolEnabled": True, "Port": 443},
        "IPMI": {"ProtocolEnabled": False, "Port": 623},
    }
    documents["/redfish/v1/Managers/1/SecurityPolicy"] = {"SecurityState": "Production"}
    result = client(FakeBmc(documents)).probe("192.0.2.52", CREDS)
    assert result is not None
    matrix = evaluate_matrix(_snapshot(result)).matrix
    assert matrix.pillars[MatrixPillar.CERT_KEY].tier is CnsaTier.LEGACY
    assert matrix.management is not None and matrix.management.tier is CnsaTier.COMPLIANT
    assert matrix.management.remediation is None


def test_no_credentials_reads_only_the_service_root() -> None:
    bmc = FakeBmc(bmc_documents())
    result = client(bmc).probe("192.0.2.53", None)
    assert result is not None and not result.authenticated
    assert result.vendor == "Dell" and result.certificates == []
    assert bmc.calls == [("https://192.0.2.53:443/redfish/v1/", False)]
    assert any("NETPQC_DEVICE_REDFISH" in n for n in result.notes)


def test_auth_failure_is_a_note() -> None:
    result = client(FakeBmc(bmc_documents(), status=401)).probe("192.0.2.54", CREDS)
    assert result is not None and not result.authenticated
    assert any("authentication failed (HTTP 401)" in n for n in result.notes)
    assert BMC_PASSWORD not in json.dumps(result.model_dump())


def test_tls_verification_failure_sends_no_credentials() -> None:
    error = ssl.SSLCertVerificationError("self-signed certificate")
    bmc = FakeBmc(bmc_documents(), error=error)
    result = client(bmc).probe("192.0.2.55", CREDS)
    assert result is not None and not result.authenticated
    assert any("NETPQC_REDFISH_CA_FILE" in n for n in result.notes)


def test_second_port_and_non_redfish_listeners() -> None:
    class TwoPorts(FakeBmc):
        def __call__(
            self, url: str, headers: Mapping[str, str], timeout: float
        ) -> tuple[int, bytes]:
            if ":443/" in url:
                self.calls.append((url, False))
                return 200, b"<html>login</html>"
            return super().__call__(url, headers, timeout)

    bmc = TwoPorts(bmc_documents())
    result = client(bmc, ports=(443, 8443)).probe("2001:db8::5", None)
    assert result is not None and result.port == 8443
    assert bmc.calls[1][0] == "https://[2001:db8::5]:8443/redfish/v1/"
    assert client(FakeBmc({})).probe("192.0.2.56", CREDS) is None


def test_document_limit() -> None:
    result = client(FakeBmc(bmc_documents()), max_documents=3).probe("192.0.2.57", CREDS)
    assert result is not None and result.authenticated
    assert any("Stopped after 3 Redfish documents" in n for n in result.notes)


@pytest.mark.parametrize(
    ("path", "safe"),
    [
        ("/redfish/v1/Managers/iDRAC.Embedded.1", True),
        ("/redfish/v1/", True),
        ("/redfish/v1/../v1", False),
        ("/redfish/v2/Managers", False),
        ("/redfish/v1/Managers?$expand=*", False),
        ("//evil/redfish/v1", False),
        ("https://evil/redfish/v1/", False),
    ],
)
def test_safe_path(path: str, safe: bool) -> None:
    assert safe_path(path) is safe


def test_parsers() -> None:
    protocols = parse_protocols({"IPMI": {"ProtocolEnabled": "yes", "Port": True}, "Id": "x"})
    assert len(protocols) == 1 and protocols[0].enabled is None and protocols[0].port is None
    found, state = security_settings(
        {"SecurityState": "Wipe", "A": {"B": {"KexAlgorithms": ["curve25519-sha256", 3]}}}, "S"
    )
    assert found == {"S.A.B.KexAlgorithms": ["curve25519-sha256"]} and state == "Wipe"


# -- orchestrator ----------------------------------------------------------------------------


class FakeTls:
    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[int, ...]]] = []

    def probe_ports(
        self, address: str, ports: Sequence[int], server_name: str | None = None
    ) -> list[TlsProbeResult]:
        self.calls.append((address, tuple(ports)))
        return [TlsProbeResult(port=p, versions=["TLSv1.2"], groups=["secp384r1"]) for p in ports]


class RecordingRedfish:
    def __init__(self, inner: RedfishClient) -> None:
        self.inner = inner
        self.credentials: list[DeviceCredentials | None] = []

    def probe(self, address: str, credentials: DeviceCredentials | None) -> RedfishResult | None:
        self.credentials.append(credentials)
        return self.inner.probe(address, credentials)


def test_orchestrator_uses_scoped_bmc_credentials_only() -> None:
    provider = EnvCredentialProvider(
        {
            "NETPQC_DEVICE_USERNAME": "netops",
            "NETPQC_DEVICE_PASSWORD": "device-pass",
            "NETPQC_DEVICE_REDFISH_USERNAME": "root",
            "NETPQC_DEVICE_REDFISH_PASSWORD": BMC_PASSWORD,
        }
    )
    redfish = RecordingRedfish(client(FakeBmc(bmc_documents())))
    tls = FakeTls()
    orchestrator = DiscoveryOrchestrator(provider, redfish=redfish, tls_prober=tls)
    snapshot = orchestrator.collect_target(
        HostTarget("192.0.2.60", None, normalize_methods(["redfish"]))
    )
    assert [c.username if c else None for c in redfish.credentials] == ["root"]
    assert snapshot.platform.vendor == "dell" and snapshot.platform.os_version == "7.00.00.00"
    assert snapshot.sources["platform"] == SOURCE_REDFISH
    assert snapshot.sources["redfish"] == SOURCE_REDFISH
    assert snapshot.sources["tls"] == "tls_probe"
    assert tls.calls == [("192.0.2.60", (443,))]  # the Redfish listener's TLS posture
    assert snapshot.redfish is not None and len(snapshot.tls_probes) == 1
    assert BMC_PASSWORD not in snapshot.model_dump_json()

    # Without scoped credentials only the service root is read: the device login is not reused.
    no_bmc = EnvCredentialProvider(
        {"NETPQC_DEVICE_USERNAME": "netops", "NETPQC_DEVICE_PASSWORD": "device-pass"}
    )
    redfish = RecordingRedfish(client(FakeBmc(bmc_documents())))
    DiscoveryOrchestrator(no_bmc, redfish=redfish, tls_prober=FakeTls()).collect_target(
        HostTarget("192.0.2.61", None, normalize_methods(["redfish"]))
    )
    assert redfish.credentials == [None]


def test_orchestrator_ikev2_without_responder_is_not_applicable() -> None:
    class NoIke:
        def probe(self, address: str) -> None:
            return None

    class Tls(FakeTls):
        def probe_ports(
            self, address: str, ports: Sequence[int], server_name: str | None = None
        ) -> list[TlsProbeResult]:
            return [TlsProbeResult(port=443, versions=["TLSv1.3"], groups=["X25519MLKEM768"])]

    orchestrator = DiscoveryOrchestrator(
        EnvCredentialProvider({}), ike_prober=NoIke(), tls_prober=Tls()
    )
    snapshot = orchestrator.collect_target(
        HostTarget("192.0.2.62", None, normalize_methods(["ikev2", "tls_probe"]))
    )
    assert snapshot.sources["ike"] == "ike_probe" and snapshot.ike_probe is None
    assert any("no IKE responder" in n for n in snapshot.notes)
    pillar = evaluate_matrix(snapshot).matrix.pillars[MatrixPillar.IKE_KEX]
    assert pillar.tier is CnsaTier.NOT_APPLICABLE


def test_settings_from_env() -> None:
    settings = DiscoverySettings.from_env(
        {
            "NETPQC_IKE_PORTS": "500",
            "NETPQC_IKE_TIMEOUT": "1.5",
            "NETPQC_IKE_MAX_EXCHANGES": "20",
            "NETPQC_REDFISH_PORTS": "8443, 443",
            "NETPQC_REDFISH_VERIFY_TLS": "false",
            "NETPQC_REDFISH_CA_FILE": "/etc/bmc-ca.pem",
        }
    )
    assert settings.ike_ports == (500,) and settings.ike_timeout == 1.5
    assert settings.ike_max_exchanges == 20
    assert settings.redfish_ports == (8443, 443) and settings.redfish_verify_tls is False
    assert settings.redfish_ca_file == "/etc/bmc-ca.pem"
    defaults = DiscoverySettings.from_env({})
    assert defaults.ike_ports == (500, 4500) and defaults.ike_timeout == 3.0
    assert defaults.redfish_verify_tls is True
    with pytest.raises(ValueError):
        DiscoverySettings.from_env({"NETPQC_IKE_MAX_EXCHANGES": "0"})


def _snapshot(result: RedfishResult) -> Any:
    from netpqc.collectors.base import PlatformInfo
    from netpqc.evaluators import HostSnapshot

    return HostSnapshot(
        platform=PlatformInfo(vendor="dell"), redfish=result, sources={"redfish": SOURCE_REDFISH}
    )
