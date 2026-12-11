"""Model-driven, vendor-agnostic collection over NETCONF and RESTCONF.

Reads standard YANG data and extracts what the risk matrix needs:

- ietf-system (RFC 7317)          hostname, OS name and version
- ietf-ssh-server / ietf-ssh-common (RFC 9644)  SSH key exchange, host key,
  encryption and MAC algorithms (inside ietf-netconf-server or vendor trees)
- ietf-tls-server / ietf-tls-common (RFC 9645)  TLS versions and cipher suites
- ietf-keystore / ietf-crypto-types (RFC 9642/9640)  certificates
- openconfig-system               hostname, SSH server settings
- openconfig-lldp, ieee802-dot1ab-lldp           LLDP neighbors

Both encodings (NETCONF XML, RESTCONF JSON) become the same ``Node`` tree.
Extraction then matches leaf names wherever they appear, so vendor models
that reuse the standard leaf names are understood too (the "schema-agnostic
fallback"). Nothing found means "not collected", never "none configured".

Read-only: NETCONF RPCs pass ``ensure_read_only_netconf`` (get, get-config,
close-session) and RESTCONF requests ``ensure_read_only_restconf`` (GET under
/restconf/data/). Device XML is untrusted: documents with a DTD are rejected
and sizes are capped.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import ssl
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

from netpqc.collectors.base import (
    CollectorAuthenticationError,
    CollectorConnectionError,
    CollectorError,
    DeviceCredentials,
    Neighbor,
    PlatformInfo,
    SSHConfig,
    TLSEndpoint,
)
from netpqc.collectors.sshkeys import load_private_key
from netpqc.core.allowlist import ensure_read_only_netconf, ensure_read_only_restconf
from netpqc.core.observations import SOURCE_NETCONF, SOURCE_RESTCONF, CertificateInfo
from netpqc.discovery.certs import parse_certificate
from netpqc.discovery.fingerprint import vendor_from_sys_descr
from netpqc.discovery.neighbors import merge_neighbors

MAX_DOCUMENT_BYTES = 8 * 1024 * 1024
NETCONF_BASE_10 = "urn:ietf:params:netconf:base:1.0"
NETCONF_BASE_11 = "urn:ietf:params:netconf:base:1.1"
EOM = b"]]>]]>"

# (module namespace, top-level container) read by NETCONF; RESTCONF uses module:container.
DATA_SOURCES: tuple[tuple[str, str, str], ...] = (
    ("ietf-system", "urn:ietf:params:xml:ns:yang:ietf-system", "system-state"),
    ("ietf-system", "urn:ietf:params:xml:ns:yang:ietf-system", "system"),
    ("ietf-keystore", "urn:ietf:params:xml:ns:yang:ietf-keystore", "keystore"),
    ("ietf-netconf-server", "urn:ietf:params:xml:ns:yang:ietf-netconf-server", "netconf-server"),
    ("ietf-restconf-server", "urn:ietf:params:xml:ns:yang:ietf-restconf-server", "restconf-server"),
    ("openconfig-system", "http://openconfig.net/yang/system", "system"),
    ("openconfig-lldp", "http://openconfig.net/yang/lldp", "lldp"),
    ("ieee802-dot1ab-lldp", "urn:ieee:std:802.1AB:yang:ieee802-dot1ab-lldp", "lldp"),
)


class UnsafeDocumentError(CollectorError):
    """The device sent XML with a DTD/entity declarations, or an oversized document."""


# -- uniform tree ---------------------------------------------------------------------


@dataclass
class Node:
    name: str  # local name, module prefix removed
    text: str = ""
    children: list[Node] = field(default_factory=list)

    def iter(self, name: str) -> Iterator[Node]:
        """This node and descendants called ``name``."""
        if self.name == name:
            yield self
        for child in self.children:
            yield from child.iter(name)

    def first_text(self, *names: str) -> str | None:
        for name in names:
            for node in self.iter(name):
                if node.text:
                    return node.text
        return None

    def texts(self, name: str) -> list[str]:
        return [n.text for n in self.iter(name) if n.text]


def _local(name: str) -> str:
    return name.rsplit("}", 1)[-1].rsplit(":", 1)[-1]


def parse_xml(data: bytes | str) -> Node:
    raw = data.encode() if isinstance(data, str) else data
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise UnsafeDocumentError("XML document too large")
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        raise UnsafeDocumentError("XML with a DTD or entity declarations is refused")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise CollectorError(f"Invalid XML from device: {exc}") from exc

    def convert(element: ET.Element) -> Node:
        return Node(
            name=_local(element.tag),
            text=(element.text or "").strip(),
            children=[convert(child) for child in element],
        )

    return convert(root)


def parse_json(data: bytes | str, name: str = "data") -> Node:
    if len(data) > MAX_DOCUMENT_BYTES:
        raise UnsafeDocumentError("JSON document too large")
    try:
        value = json.loads(data)
    except ValueError as exc:
        raise CollectorError(f"Invalid JSON from device: {exc}") from exc

    def convert(key: str, item: Any) -> list[Node]:
        local = _local(key)
        if isinstance(item, dict):
            return [Node(local, "", [n for k, v in item.items() for n in convert(k, v)])]
        if isinstance(item, list):
            return [n for element in item for n in convert(key, element)]
        if isinstance(item, bool):
            return [Node(local, "true" if item else "false")]
        return [Node(local, "" if item is None else str(item))]

    if not isinstance(value, dict):
        return Node(name)
    return Node(name, "", [n for k, v in value.items() for n in convert(k, v)])


# -- extraction -----------------------------------------------------------------------


def _identity(value: str) -> str:
    """'ietf-ssh-key-exchange-algs:curve25519-sha256' -> 'curve25519-sha256'."""
    return value.strip().rsplit(":", 1)[-1]


_TLS_VERSION_NAMES = {
    "tls10": "TLSv1.0", "tls11": "TLSv1.1", "tls12": "TLSv1.2", "tls13": "TLSv1.3",
    "tls-1.0": "TLSv1.0", "tls-1.1": "TLSv1.1", "tls-1.2": "TLSv1.2", "tls-1.3": "TLSv1.3",
}  # fmt: skip


def _tls_version(value: str) -> str:
    name = _identity(value).lower()
    return _TLS_VERSION_NAMES.get(name, name)


def _cipher_suite(value: str) -> str:
    """iana-tls-cipher-suite-algs identities are lowercase with dashes."""
    name = _identity(value)
    return name.upper().replace("-", "_") if name.lower().startswith("tls-") else name


def _all(node: Node, names: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(_identity(t) for n in names for t in node.texts(n)))


def _certificates(node: Node, notes: list[str]) -> list[CertificateInfo]:
    certs: list[CertificateInfo] = []
    for text in node.texts("cert-data") + node.texts("cert"):
        try:
            der = base64.b64decode(re.sub(r"\s+", "", text), validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            certs.append(parse_certificate(der))
            continue
        except ValueError:
            pass
        try:  # RFC 9640 end-entity-cert-cms: a certs-only CMS SignedData
            for cert in pkcs7.load_der_pkcs7_certificates(der):
                certs.append(parse_certificate(cert.public_bytes(Encoding.DER)))
        except ValueError:
            notes.append("A keystore certificate could not be parsed.")
    return certs


@dataclass
class ModelDrivenResult:
    source: str
    platform: PlatformInfo | None = None
    ssh: SSHConfig | None = None
    tls: list[TLSEndpoint] = field(default_factory=list)
    tls_collected: bool = False
    certificates: list[CertificateInfo] = field(default_factory=list)
    neighbors: list[Neighbor] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def extract(documents: Sequence[Node], source: str, vendor: str | None = None) -> ModelDrivenResult:
    """Everything the matrix can use from a set of YANG documents."""
    root = Node("root", "", list(documents))
    result = ModelDrivenResult(source=source)

    os_name = root.first_text("os-name")
    os_version = root.first_text("os-version", "software-version")
    hostname = root.first_text("hostname")
    if os_name or os_version or hostname:
        detected = vendor or vendor_from_sys_descr(os_name) or "unknown"
        result.platform = PlatformInfo(
            vendor=detected, hostname=hostname, os_name=os_name, os_version=os_version,
            model=root.first_text("machine"),
        )  # fmt: skip

    kex = _all(root, ("key-exchange-alg", "key-exchange-algorithms", "kex-algorithms"))
    host_keys = _all(root, ("host-key-alg", "host-key-algorithms"))
    ciphers = _all(root, ("encryption-alg", "ciphers", "cipher"))
    macs = _all(root, ("mac-alg", "macs", "mac"))
    ssh_nodes = [n for name in ("ssh-server", "ssh") for n in root.iter(name)]
    if kex or host_keys or ciphers or macs or ssh_nodes:
        enabled_text = root.first_text("enable", "enabled")
        result.ssh = SSHConfig(
            enabled=enabled_text != "false",
            protocol_version="2.0" if ssh_nodes or kex else None,
            kex_algorithms=kex,
            host_key_algorithms=host_keys,
            encryption_algorithms=ciphers,
            mac_algorithms=macs,
        )

    for index, tls in enumerate(n for name in ("tls-server-parameters",) for n in root.iter(name)):
        result.tls_collected = True
        result.tls.append(
            TLSEndpoint(
                name=f"{source}-tls-{index + 1}",
                port=int(p)
                if (p := tls.first_text("local-port", "port")) and p.isdigit()
                else None,
                protocol_versions=[_tls_version(v) for v in tls.texts("tls-version")],
                cipher_suites=[_cipher_suite(c) for c in tls.texts("cipher-suite")],
                key_exchange_groups=_all(tls, ("supported-group", "named-group", "group")),
            )
        )

    result.certificates = _certificates(root, result.notes)
    # openconfig-lldp and IEEE 802.1AB may both describe the same neighbor.
    result.neighbors = merge_neighbors(parse_yang_lldp(root, source))
    return result


def parse_yang_lldp(root: Node, source: str) -> list[Neighbor]:
    """Neighbors from openconfig-lldp (neighbors/neighbor) or IEEE 802.1AB (remote-systems-data)."""
    neighbors: list[Neighbor] = []
    for container in ("neighbor", "remote-systems-data"):
        for node in root.iter(container):
            name = node.first_text("system-name")
            chassis = node.first_text("chassis-id")
            if not (name or chassis):
                continue
            neighbors.append(
                Neighbor(
                    protocol="lldp",
                    device_id=name or chassis or "",
                    chassis_id=chassis,
                    address=node.first_text("management-address", "address"),
                    remote_interface=node.first_text("port-id"),
                    software=node.first_text("system-description"),
                    source=source,
                )
            )
    return neighbors


# -- NETCONF --------------------------------------------------------------------------


class NetconfChannel(Protocol):
    def sendall(self, data: bytes, /) -> None: ...
    def recv(self, size: int, /) -> bytes: ...
    def close(self) -> None: ...


ChannelFactory = Callable[[str, int, DeviceCredentials, float], NetconfChannel]


def _paramiko_channel(
    address: str, port: int, credentials: DeviceCredentials, timeout: float
) -> NetconfChannel:
    """NETCONF over SSH (RFC 6242) using paramiko's "netconf" subsystem."""
    import paramiko

    client = paramiko.SSHClient()
    # Same trust model as the CLI collector: lab devices rarely have known host keys.
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            address,
            port=port,
            username=credentials.username,
            password=credentials.password_for_ssh(),  # None with a key: one attempt
            pkey=load_private_key(credentials),
            timeout=timeout,
            auth_timeout=timeout,
            banner_timeout=timeout,
            look_for_keys=False,
            allow_agent=False,
        )
        transport = client.get_transport()
        if transport is None:
            raise CollectorConnectionError(f"NETCONF transport to {address} closed")
        channel = transport.open_session(timeout=timeout)
        channel.settimeout(timeout)
        channel.invoke_subsystem("netconf")
    except paramiko.AuthenticationException:
        client.close()
        raise CollectorAuthenticationError(
            f"NETCONF authentication to {address} failed for user {credentials.username!r}; "
            "the login is not retried"
        ) from None
    except (paramiko.SSHException, OSError) as exc:
        client.close()
        raise CollectorConnectionError(f"NETCONF connect to {address} failed: {exc}") from exc

    class _Channel:
        def sendall(self, data: bytes, /) -> None:
            channel.sendall(data)

        def recv(self, size: int, /) -> bytes:
            return bytes(channel.recv(size))

        def close(self) -> None:
            channel.close()
            client.close()

    return _Channel()


class NetconfSession:
    """Minimal RFC 6241/6242 client: hello, then allowlisted RPCs only."""

    def __init__(self, channel: NetconfChannel) -> None:
        self.channel = channel
        self.buffer = b""
        self.chunked = False
        self.message_id = 0
        self.capabilities: list[str] = []

    def _read_eom(self) -> bytes:
        while EOM not in self.buffer:
            self._fill()
        message, self.buffer = self.buffer.split(EOM, 1)
        return message

    def _fill(self) -> None:
        chunk = self.channel.recv(65536)
        if not chunk:
            raise CollectorConnectionError("NETCONF session closed by device")
        self.buffer += chunk
        if len(self.buffer) > MAX_DOCUMENT_BYTES:
            raise UnsafeDocumentError("NETCONF reply too large")

    def _read_chunked(self) -> bytes:
        """RFC 6242 4.2: \\n#<size>\\n<data> ... \\n##\\n"""
        message = b""
        while True:
            while not re.match(rb"\n#(\d+|#)\n", self.buffer):
                if len(self.buffer) > 16 and not self.buffer.startswith(b"\n#"):
                    raise CollectorError("Invalid NETCONF chunk framing")
                self._fill()
            header = re.match(rb"\n#(\d+|#)\n", self.buffer)
            assert header is not None
            self.buffer = self.buffer[header.end() :]
            if header.group(1) == b"#":
                return message
            size = int(header.group(1))
            while len(self.buffer) < size:
                self._fill()
            message += self.buffer[:size]
            self.buffer = self.buffer[size:]

    def _send(self, xml: str) -> None:
        data = xml.encode()
        if self.chunked:
            self.channel.sendall(b"\n#%d\n" % len(data) + data + b"\n##\n")
        else:
            self.channel.sendall(data + EOM)

    def hello(self) -> None:
        self.channel.sendall(
            (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities>'
                f"<capability>{NETCONF_BASE_10}</capability>"
                f"<capability>{NETCONF_BASE_11}</capability>"
                "</capabilities></hello>"
            ).encode()
            + EOM
        )
        server = parse_xml(self._read_eom())
        self.capabilities = server.texts("capability")
        self.chunked = NETCONF_BASE_11 in self.capabilities

    def rpc(self, operation: str, body: str = "") -> Node:
        """Send <operation>body</operation>; return the <rpc-reply> tree."""
        ensure_read_only_netconf(operation)
        self.message_id += 1
        self._send(
            f'<rpc message-id="{self.message_id}" '
            f'xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
            f"<{operation}>{body}</{operation}></rpc>"
        )
        reply = parse_xml(self._read_chunked() if self.chunked else self._read_eom())
        if any(True for _ in reply.iter("rpc-error")):
            message = reply.first_text("error-message", "error-tag") or "rpc-error"
            raise CollectorError(f"NETCONF {operation} failed: {message}")
        return reply

    def get(self, namespace: str, container: str) -> Node:
        return self.rpc(
            "get", f'<filter type="subtree"><{container} xmlns="{namespace}"/></filter>'
        )

    def close(self) -> None:
        try:
            self.rpc("close-session")
        except CollectorError:
            pass
        finally:
            self.channel.close()


class NetconfCollector:
    def __init__(
        self,
        *,
        port: int = 830,
        timeout: float = 30.0,
        channel_factory: ChannelFactory = _paramiko_channel,
    ) -> None:
        self.port = port
        self.timeout = timeout
        self.channel_factory = channel_factory

    def collect(
        self, address: str, credentials: DeviceCredentials, vendor: str | None = None
    ) -> ModelDrivenResult:
        session = NetconfSession(
            self.channel_factory(address, self.port, credentials, self.timeout)
        )
        documents: list[Node] = []
        notes: list[str] = []
        try:
            session.hello()
            for module, namespace, container in DATA_SOURCES:
                try:
                    documents.append(session.get(namespace, container))
                except CollectorError as exc:
                    notes.append(f"{module}:{container} not available ({exc})")
        finally:
            session.close()
        result = extract(documents, SOURCE_NETCONF, vendor)
        result.notes = notes + result.notes
        return result


# -- RESTCONF -------------------------------------------------------------------------

HttpGet = Callable[[str, Mapping[str, str], float], tuple[int, bytes]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: they could carry the Authorization header elsewhere."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def https_get(verify: bool = True, ca_file: str | None = None) -> HttpGet:
    context = ssl.create_default_context(cafile=ca_file)
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context), _NoRedirect()
    )

    def get(url: str, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
        request = urllib.request.Request(url, headers=dict(headers), method="GET")
        try:
            with opener.open(request, timeout=timeout) as response:
                return int(response.status), response.read(MAX_DOCUMENT_BYTES + 1)
        except urllib.error.HTTPError as exc:
            return exc.code, b""

    return get


class RestconfCollector:
    def __init__(
        self, *, port: int = 443, timeout: float = 30.0, http_get: HttpGet | None = None,
        verify_tls: bool = True,
    ) -> None:  # fmt: skip
        self.port = port
        self.timeout = timeout
        self.http_get = http_get or https_get(verify=verify_tls)

    def collect(
        self, address: str, credentials: DeviceCredentials, vendor: str | None = None
    ) -> ModelDrivenResult:
        if not credentials.has_password:
            raise CollectorConnectionError("RESTCONF needs a password; key logins are SSH only")
        token = base64.b64encode(
            f"{credentials.username}:{credentials.password.get_secret_value()}".encode()
        ).decode()
        headers = {"Accept": "application/yang-data+json", "Authorization": f"Basic {token}"}
        host = f"[{address}]" if ":" in address else address
        documents: list[Node] = []
        notes: list[str] = []
        seen: set[str] = set()
        for module, _, container in DATA_SOURCES:
            path = ensure_read_only_restconf("GET", f"/restconf/data/{module}:{container}")
            if path in seen:
                continue
            seen.add(path)
            try:
                status, body = self.http_get(
                    f"https://{host}:{self.port}{path}", headers, self.timeout
                )
            except (OSError, ValueError) as exc:
                raise CollectorConnectionError(
                    f"RESTCONF request to {address} failed: {type(exc).__name__}"
                ) from None
            if status == 401:
                raise CollectorAuthenticationError(
                    f"RESTCONF authentication to {address} failed for user "
                    f"{credentials.username!r}; the login is not retried"
                )
            if status != 200 or not body:
                notes.append(f"{module}:{container} not available (HTTP {status})")
                continue
            documents.append(parse_json(body, container))
        result = extract(documents, SOURCE_RESTCONF, vendor)
        result.notes = notes + result.notes
        return result
