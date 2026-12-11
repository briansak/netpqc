"""Redfish (DMTF DSP0266) discovery of BMCs and chassis managers: read-only GETs.

Without credentials only the service root ``/redfish/v1/`` is read (vendor,
product, Redfish version); it is public on iDRAC, iLO, CIMC and OpenBMC.

With BMC credentials (``CredentialProvider.get_scoped(address, "redfish")``,
e.g. NETPQC_DEVICE_REDFISH_*; never the network device credentials):

- CertificateService -> CertificateLocations -> each installed certificate
  (PEM parsed: key algorithm and size, signature hash, validity).
- Managers -> each Manager -> NetworkProtocol: enabled management protocols
  (HTTPS, SSH, IPMI over LAN, SNMP versions, Telnet, ...) and their ports.
- Security resources when the service has them: the Manager's SecurityPolicy
  (DMTF), HPE iLO's SecurityService (Oem link, "SecurityState") and
  ``/redfish/v1/SecurityService``. Algorithm allow lists found there (cipher
  suites, key exchange, MACs, TLS versions) are recorded by JSON path.

Only GET is used, only for ``/redfish/v1/`` paths taken from the service's own
``@odata.id`` links, at most ``max_documents`` per host, without following
redirects. Basic credentials are sent only over a verified TLS connection
unless verification is turned off (NETPQC_REDFISH_VERIFY_TLS=false); BMCs
usually have self-signed certificates, so set NETPQC_REDFISH_CA_FILE instead.

The TLS posture actually served (versions, groups, cipher, certificate) comes
from the TLS prober, which the orchestrator runs on the Redfish port.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Sequence
from typing import Any

from netpqc.collectors.base import DeviceCredentials
from netpqc.core.observations import RedfishCertificate, RedfishProtocol, RedfishResult
from netpqc.discovery.certs import parse_certificate
from netpqc.discovery.model_driven import MAX_DOCUMENT_BYTES, HttpGet, https_get

SERVICE_ROOT = "/redfish/v1/"
DEFAULT_REDFISH_PORTS = (443, 8443)
SECURITY_SERVICE = "/redfish/v1/SecurityService"
HTTPS_CERTIFICATE_PATH = "/NetworkProtocol/HTTPS/Certificates/"
MAX_CERTIFICATES = 16
MAX_MANAGERS = 4
_PATH = re.compile(r"^/redfish/v1(/[A-Za-z0-9_.:@%=+-]+)*/?$")
_SECURITY_KEY = re.compile(
    r"cipher|keyexchange|kex|mac|hostkey|version|algorithm|curve|group", re.I
)
_MAX_LIST = 64
_MAX_DEPTH = 6


class RedfishAuthError(Exception):
    """The service refused the BMC credentials (HTTP 401/403)."""


def _link(document: object, *keys: str) -> str | None:
    """``document[k1][k2]...["@odata.id"]`` if every step exists."""
    node = document
    for key in keys:
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    if isinstance(node, dict):
        target = node.get("@odata.id")
        return target if isinstance(target, str) else None
    return None


def _members(document: object, *keys: str) -> list[str]:
    node = document
    for key in keys:
        if not isinstance(node, dict):
            return []
        node = node.get(key)
    if not isinstance(node, list):
        return []
    return [
        m["@odata.id"] for m in node if isinstance(m, dict) and isinstance(m.get("@odata.id"), str)
    ]


def safe_path(path: str) -> bool:
    """True for a plain Redfish resource path (no scheme, query, '..' or other host)."""
    return len(path) <= 512 and ".." not in path and bool(_PATH.match(path))


def parse_protocols(document: dict[str, Any]) -> list[RedfishProtocol]:
    """Each ``{"ProtocolEnabled": ..., "Port": ...}`` object of a ManagerNetworkProtocol."""
    protocols = []
    for name, value in document.items():
        if not isinstance(value, dict) or "ProtocolEnabled" not in value:
            continue
        enabled = value.get("ProtocolEnabled")
        port = value.get("Port")
        settings = {
            key: str(item).lower() if isinstance(item, bool) else str(item)
            for key, item in value.items()
            if key not in ("ProtocolEnabled", "Port") and isinstance(item, str | int | bool)
        }
        protocols.append(
            RedfishProtocol(
                name=name,
                enabled=enabled if isinstance(enabled, bool) else None,
                port=port if isinstance(port, int) and not isinstance(port, bool) else None,
                settings=settings,
            )
        )
    return protocols


def security_settings(document: object, prefix: str) -> tuple[dict[str, list[str]], str | None]:
    """Algorithm lists (by JSON path) and a SecurityState value found in a resource."""
    found: dict[str, list[str]] = {}
    state: str | None = None

    def walk(node: object, path: str, depth: int) -> None:
        nonlocal state
        if depth > _MAX_DEPTH or not isinstance(node, dict):
            return
        for key, value in node.items():
            if key.startswith("@odata") or key == "Links":
                continue
            child = f"{path}.{key}"
            if key == "SecurityState" and isinstance(value, str):
                state = value
            elif isinstance(value, list) and _SECURITY_KEY.search(child[len(prefix) :]):
                items = [v for v in value if isinstance(v, str)]
                if items:
                    found[child] = items[:_MAX_LIST]
            elif isinstance(value, dict):
                walk(value, child, depth + 1)

    walk(document, prefix, 0)
    return found, state


def _vendor(root: dict[str, Any]) -> str | None:
    vendor = root.get("Vendor")
    if isinstance(vendor, str) and vendor:
        return vendor
    oem = root.get("Oem")
    if isinstance(oem, dict):
        return next((str(key) for key in oem), None)
    return None


class RedfishClient:
    def __init__(
        self,
        *,
        ports: Sequence[int] = DEFAULT_REDFISH_PORTS,
        timeout: float = 10.0,
        verify_tls: bool = True,
        ca_file: str | None = None,
        anonymous_get: HttpGet | None = None,
        authenticated_get: HttpGet | None = None,
        max_documents: int = 64,
    ) -> None:
        self.ports = tuple(ports)
        self.timeout = timeout
        self.verify_tls = verify_tls
        # The service root carries no secrets, so it is read without verification;
        # requests with credentials use the verifying getter.
        self.anonymous_get = anonymous_get or https_get(verify=False)
        self.authenticated_get = authenticated_get or https_get(verify=verify_tls, ca_file=ca_file)
        self.max_documents = max_documents

    @staticmethod
    def _url(address: str, port: int, path: str) -> str:
        host = f"[{address}]" if ":" in address else address
        return f"https://{host}:{port}{path}"

    @staticmethod
    def _decode(status: int, body: bytes) -> dict[str, Any] | None:
        if status != 200 or not body or len(body) > MAX_DOCUMENT_BYTES:
            return None
        try:
            document = json.loads(body)
        except ValueError:
            return None
        return document if isinstance(document, dict) else None

    def probe(self, address: str, credentials: DeviceCredentials | None) -> RedfishResult | None:
        """Read one Redfish service; None if no port answered with a service root."""
        for port in self.ports:
            try:
                status, body = self.anonymous_get(
                    self._url(address, port, SERVICE_ROOT), {"Accept": "application/json"},
                    self.timeout,
                )  # fmt: skip
            except (OSError, ValueError):
                continue
            root = self._decode(status, body)
            if root is None or not ("RedfishVersion" in root or "@odata.id" in root):
                continue
            result = RedfishResult(
                port=port,
                redfish_version=root.get("RedfishVersion")
                if isinstance(root.get("RedfishVersion"), str)
                else None,
                vendor=_vendor(root),
                product=root.get("Product") if isinstance(root.get("Product"), str) else None,
            )
            if credentials is None:
                result.notes.append(
                    "No Redfish credentials (NETPQC_DEVICE_REDFISH_*): only the service root "
                    "and the TLS listener were inspected."
                )
                return result
            _Walk(self, address, port, credentials, result).run(root)
            return result
        return None


class _Walk:
    """The authenticated part of one probe."""

    def __init__(
        self,
        client: RedfishClient,
        address: str,
        port: int,
        credentials: DeviceCredentials,
        result: RedfishResult,
    ) -> None:
        self.client = client
        self.address = address
        self.port = port
        self.result = result
        token = base64.b64encode(
            f"{credentials.username}:{credentials.password.get_secret_value()}".encode()
        ).decode()
        self.headers = {
            "Accept": "application/json",
            "OData-Version": "4.0",
            "Authorization": f"Basic {token}",
        }
        self.fetched = 0

    def get(self, path: str | None) -> dict[str, Any] | None:
        if path is None:
            return None
        if not safe_path(path):
            self.result.notes.append(f"Skipped unexpected link {path[:80]!r}.")
            return None
        if self.fetched >= self.client.max_documents:
            raise _DocumentLimit
        self.fetched += 1
        try:
            status, body = self.client.authenticated_get(
                RedfishClient._url(self.address, self.port, path), self.headers, self.client.timeout
            )
        except (OSError, ValueError) as exc:
            # Includes certificate verification failures: credentials were not sent.
            raise _TransportError(type(exc).__name__) from None
        if status in (401, 403):
            raise RedfishAuthError(f"HTTP {status}")
        return RedfishClient._decode(status, body)

    def run(self, root: dict[str, Any]) -> None:
        result = self.result
        try:
            self._certificates(root)
            self._managers(root)
            self._security(self.get(SECURITY_SERVICE), "SecurityService")
            result.authenticated = True
        except RedfishAuthError as exc:
            result.authentication_failed = True
            result.notes.append(f"Redfish authentication failed ({exc}); the login is not retried.")
        except _TransportError as exc:
            result.notes.append(
                f"Authenticated Redfish requests failed ({exc}). If the BMC certificate is "
                "self-signed, set NETPQC_REDFISH_CA_FILE (or NETPQC_REDFISH_VERIFY_TLS=false "
                "on an isolated network); credentials are not sent over unverified TLS."
            )
        except _DocumentLimit:
            result.authenticated = True
            result.notes.append(
                f"Stopped after {self.client.max_documents} Redfish documents; lists may be "
                "incomplete."
            )

    def _certificates(self, root: dict[str, Any]) -> None:
        service_path = _link(root, "CertificateService")
        if service_path is None:
            self.result.notes.append("No CertificateService on this Redfish service.")
            return
        service = self.get(service_path)
        locations_path = _link(service, "CertificateLocations") or (
            service_path.rstrip("/") + "/CertificateLocations"
        )
        locations = self.get(locations_path)
        links = []
        for location in _members(locations, "Links", "Certificates"):
            if safe_path(location):
                links.append(location)
            else:
                self.result.notes.append(f"Skipped unexpected link {location[:80]!r}.")
        for location in links[:MAX_CERTIFICATES]:
            self.result.certificates.append(self._certificate(location))
        if len(links) > MAX_CERTIFICATES:
            self.result.notes.append(
                f"{len(links)} certificates installed; the first {MAX_CERTIFICATES} were read."
            )

    def _certificate(self, location: str) -> RedfishCertificate:
        usage = "https" if HTTPS_CERTIFICATE_PATH in location else "other"
        entry = RedfishCertificate(location=location, usage=usage)
        document = self.get(location)
        text = document.get("CertificateString") if document else None
        if not isinstance(text, str) or "BEGIN CERTIFICATE" not in text:
            entry.notes.append("No PEM certificate in the resource.")
            return entry
        try:
            entry.certificate = parse_certificate(text.encode())
        except ValueError as exc:
            entry.notes.append(f"Certificate could not be parsed: {exc}")
        return entry

    def _managers(self, root: dict[str, Any]) -> None:
        managers = _members(self.get(_link(root, "Managers")), "Members")
        for path in managers[:MAX_MANAGERS]:
            manager = self.get(path)
            if manager is None:
                continue
            self.result.managers.append(path)
            for key, attribute in (("Model", "model"), ("FirmwareVersion", "firmware_version")):
                value = manager.get(key)
                if isinstance(value, str) and getattr(self.result, attribute) is None:
                    setattr(self.result, attribute, value)
            protocols = self.get(_link(manager, "NetworkProtocol"))
            if protocols is not None:
                self.result.protocols += parse_protocols(protocols)
            self._security(self.get(_link(manager, "SecurityPolicy")), "SecurityPolicy")
            hpe = _link(manager, "Oem", "Hpe", "Links", "SecurityService")
            self._security(self.get(hpe), "Hpe.SecurityService")

    def _security(self, document: dict[str, Any] | None, prefix: str) -> None:
        if document is None:
            return
        found, state = security_settings(document, prefix)
        self.result.security_settings.update(found)
        if state and self.result.security_state is None:
            self.result.security_state = state


class _DocumentLimit(Exception):
    pass


class _TransportError(Exception):
    pass
