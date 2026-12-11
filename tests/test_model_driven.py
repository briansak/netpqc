"""NETCONF / RESTCONF collection: framing, read-only allowlist, YANG extraction."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Mapping

import pytest

from certgen import make_certificate
from netpqc.collectors.base import CollectorConnectionError, CollectorError, DeviceCredentials
from netpqc.core.allowlist import (
    CommandNotAllowedError,
    ensure_read_only_netconf,
    ensure_read_only_restconf,
)
from netpqc.discovery.model_driven import (
    EOM,
    NetconfCollector,
    NetconfSession,
    RestconfCollector,
    UnsafeDocumentError,
    parse_json,
    parse_xml,
)

CREDS = DeviceCredentials(username="netops", password="s3cret-pass")
NC = "urn:ietf:params:xml:ns:netconf:base:1.0"
OPENCONFIG_SYSTEM = "http://openconfig.net/yang/system"
CERT_B64 = base64.b64encode(make_certificate("p384", hash_name="sha384")).decode()

DATA = {
    "system-state": """
      <system-state xmlns="urn:ietf:params:xml:ns:yang:ietf-system">
        <platform><os-name>Cisco IOS XE Software</os-name><os-version>17.12.2</os-version>
          <machine>C9300-48P</machine></platform>
      </system-state>""",
    "system": """
      <system xmlns="urn:ietf:params:xml:ns:yang:ietf-system">
        <hostname>core-sw1</hostname>
      </system>""",
    "netconf-server": """
      <netconf-server xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-server"
          xmlns:kea="urn:ietf:params:xml:ns:yang:iana-ssh-key-exchange-algs">
        <listen><endpoints><endpoint><name>ssh</name><ssh><ssh-server-parameters>
          <transport-params>
            <host-key><host-key-alg>ecdsa-sha2-nistp384</host-key-alg></host-key>
            <key-exchange>
              <key-exchange-alg>kea:mlkem768x25519-sha256</key-exchange-alg>
              <key-exchange-alg>kea:ecdh-sha2-nistp384</key-exchange-alg>
            </key-exchange>
            <encryption><encryption-alg>aes256-gcm@openssh.com</encryption-alg></encryption>
            <mac><mac-alg>hmac-sha2-512</mac-alg></mac>
          </transport-params>
        </ssh-server-parameters></ssh></endpoint></endpoints></listen>
      </netconf-server>""",
    "keystore": f"""
      <keystore xmlns="urn:ietf:params:xml:ns:yang:ietf-keystore"><asymmetric-keys>
        <asymmetric-key><name>web</name><certificates><certificate><name>web-cert</name>
          <cert-data>{CERT_B64}</cert-data></certificate></certificates></asymmetric-key>
      </asymmetric-keys></keystore>""",
    "restconf-server": """
      <restconf-server xmlns="urn:ietf:params:xml:ns:yang:ietf-restconf-server">
        <listen><endpoints><endpoint><name>https</name><https><tls-server-parameters>
          <hello-params>
            <tls-versions><tls-version>tlsvzn:tls13</tls-version></tls-versions>
            <cipher-suites><cipher-suite>tls-aes-256-gcm-sha384</cipher-suite></cipher-suites>
          </hello-params>
        </tls-server-parameters></https></endpoint></endpoints></listen>
      </restconf-server>""",
    "lldp": """
      <lldp xmlns="http://openconfig.net/yang/lldp"><interfaces><interface><name>Gi1/0/1</name>
        <neighbors><neighbor><id>1</id><state>
          <system-name>dist-sw2</system-name><chassis-id>00:11:22:33:44:55</chassis-id>
          <port-id>Gi1/0/48</port-id><management-address>10.0.0.2</management-address>
        </state></neighbor></neighbors>
      </interface></interfaces></lldp>""",
}


class FakeNetconf:
    """A NETCONF server over an in-memory channel, with RFC 6242 framing."""

    def __init__(self, data: Mapping[str, str], *, base11: bool = True) -> None:
        self.data = data
        self.base11 = base11
        self.chunked = False
        self.hello_seen = False
        self.operations: list[str] = []
        self.raw: list[bytes] = []
        self.inbox = b""
        capabilities = "<capability>urn:ietf:params:netconf:base:1.0</capability>"
        if base11:
            capabilities += "<capability>urn:ietf:params:netconf:base:1.1</capability>"
        self.outbox = (
            f'<hello xmlns="{NC}"><capabilities>{capabilities}</capabilities>'
            "<session-id>7</session-id></hello>"
        ).encode() + EOM
        self.closed = False

    def _reply(self, request: str) -> str:
        message_id = re.search(r'message-id="(\d+)"', request)
        operation = re.search(r"<rpc [^>]*><([\w-]+)", request)
        assert message_id and operation
        self.operations.append(operation.group(1))
        head = f'<rpc-reply message-id="{message_id.group(1)}" xmlns="{NC}">'
        if operation.group(1) == "close-session":
            return head + "<ok/></rpc-reply>"
        container = re.search(r'<filter type="subtree"><([\w-]+) xmlns="([^"]+)"', request)
        assert container
        name, namespace = container.groups()
        # This device implements ietf-system but not openconfig-system.
        body = None if namespace == OPENCONFIG_SYSTEM else self.data.get(name)
        if body is None:
            return head + "<rpc-error><error-tag>invalid-value</error-tag></rpc-error></rpc-reply>"
        return head + f"<data>{body}</data></rpc-reply>"

    def _frame(self, xml: str) -> bytes:
        data = xml.encode()
        if not self.chunked:
            return data + EOM
        half = len(data) // 2  # two chunks, to exercise reassembly
        return b"\n#%d\n%s\n#%d\n%s\n##\n" % (half, data[:half], len(data) - half, data[half:])

    def sendall(self, data: bytes, /) -> None:
        self.raw.append(data)
        self.inbox += data
        if not self.hello_seen:
            if EOM in self.inbox:
                self.hello_seen = True
                self.inbox = b""
                self.chunked = self.base11
            return
        if self.chunked:
            match = re.fullmatch(rb"\n#(\d+)\n(.*)\n##\n", self.inbox, re.DOTALL)
            if not match:
                return
            request = match.group(2)
        else:
            if EOM not in self.inbox:
                return
            request = self.inbox.split(EOM, 1)[0]
        self.inbox = b""
        self.outbox += self._frame(self._reply(request.decode()))

    def recv(self, size: int, /) -> bytes:
        chunk, self.outbox = self.outbox[:size], self.outbox[size:]
        return chunk

    def close(self) -> None:
        self.closed = True


@pytest.mark.parametrize("base11", [True, False])
def test_netconf_collect_extracts_matrix_inputs(base11: bool) -> None:
    server = FakeNetconf(DATA, base11=base11)
    result = NetconfCollector(channel_factory=lambda *_: server).collect("192.0.2.1", CREDS)

    assert set(server.operations) == {"get", "close-session"}
    assert server.closed
    framed = server.raw[1]
    assert framed.startswith(b"\n#") if base11 else framed.endswith(EOM)

    assert result.source == "netconf"
    assert result.platform is not None
    assert (result.platform.vendor, result.platform.hostname) == ("cisco", "core-sw1")
    assert result.platform.os_version == "17.12.2"
    assert result.ssh is not None
    assert result.ssh.kex_algorithms == ["mlkem768x25519-sha256", "ecdh-sha2-nistp384"]
    assert result.ssh.host_key_algorithms == ["ecdsa-sha2-nistp384"]
    assert result.tls_collected
    assert result.tls[0].protocol_versions == ["TLSv1.3"]
    assert result.tls[0].cipher_suites == ["TLS_AES_256_GCM_SHA384"]
    (cert,) = result.certificates
    assert (cert.curve, cert.signature_hash) == ("secp384r1", "sha384")
    (neighbor,) = result.neighbors
    assert (neighbor.device_id, neighbor.address, neighbor.source) == (
        "dist-sw2",
        "10.0.0.2",
        "netconf",
    )
    # Containers the device does not implement become notes, not failures.
    assert any("openconfig-system:system not available" in n for n in result.notes)


def test_netconf_refuses_write_operations() -> None:
    server = FakeNetconf(DATA)
    session = NetconfSession(server)
    session.hello()
    with pytest.raises(CommandNotAllowedError):
        session.rpc("edit-config", "<target><running/></target>")
    with pytest.raises(CommandNotAllowedError):
        ensure_read_only_netconf("copy-config")
    assert server.raw[1:] == []  # nothing was sent


def test_netconf_rpc_error() -> None:
    session = NetconfSession(FakeNetconf({}))
    session.hello()
    with pytest.raises(CollectorError, match="invalid-value"):
        session.get("urn:example", "missing")


def test_untrusted_xml_is_refused() -> None:
    with pytest.raises(UnsafeDocumentError):
        parse_xml('<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>')
    with pytest.raises(UnsafeDocumentError):
        parse_xml(b"<x>" + b"a" * (9 * 1024 * 1024) + b"</x>")
    with pytest.raises(CollectorError):
        parse_xml("<unclosed>")


def test_parse_json_matches_xml_tree() -> None:
    root = parse_json(json.dumps({"ietf-system:system": {"hostname": "edge1", "ntp": [{"a": 1}]}}))
    assert root.first_text("hostname") == "edge1"
    assert parse_json("[1, 2]").children == []


# -- RESTCONF ------------------------------------------------------------------------------

RESTCONF_DATA = {
    "/restconf/data/ietf-system:system-state": {
        "ietf-system:system-state": {"platform": {"os-name": "Arista EOS", "os-version": "4.32"}}
    },
    "/restconf/data/ietf-netconf-server:netconf-server": {
        "ietf-netconf-server:netconf-server": {
            "listen": {"endpoints": {"endpoint": [{"name": "ssh", "ssh": {
                "ssh-server-parameters": {"transport-params": {"key-exchange": {
                    "key-exchange-alg": ["iana-ssh-key-exchange-algs:curve25519-sha256"]
                }}}
            }}]}}
        }
    },
}  # fmt: skip


def test_restconf_collect() -> None:
    requests: list[tuple[str, dict[str, str]]] = []

    def http_get(url: str, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
        requests.append((url, dict(headers)))
        path = url.split(":443", 1)[1]
        body = RESTCONF_DATA.get(path)
        return (200, json.dumps(body).encode()) if body else (404, b"")

    result = RestconfCollector(http_get=http_get).collect("192.0.2.1", CREDS)
    assert result.source == "restconf"
    assert result.platform is not None and result.platform.vendor == "arista"
    assert result.ssh is not None and result.ssh.kex_algorithms == ["curve25519-sha256"]
    assert any("HTTP 404" in note for note in result.notes)
    url, headers = requests[0]
    assert url.startswith("https://192.0.2.1:443/restconf/data/")
    assert headers["Accept"] == "application/yang-data+json"
    assert headers["Authorization"].startswith("Basic ")


def test_restconf_auth_failure_and_transport_errors_hide_credentials() -> None:
    def unauthorized(url: str, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
        return 401, b""

    with pytest.raises(CollectorConnectionError, match="authentication") as exc_info:
        RestconfCollector(http_get=unauthorized).collect("192.0.2.1", CREDS)
    assert "s3cret" not in str(exc_info.value)

    def unreachable(url: str, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
        raise ConnectionRefusedError("refused")

    with pytest.raises(CollectorConnectionError, match="ConnectionRefusedError"):
        RestconfCollector(http_get=unreachable).collect("2001:db8::1", CREDS)


@pytest.mark.parametrize(
    ("method", "path", "allowed"),
    [
        ("GET", "/restconf/data/ietf-system:system", True),
        ("GET", "/restconf/data/ietf-system:system?depth=2&content=config", True),
        ("get", "/.well-known/host-meta", True),
        ("POST", "/restconf/data/ietf-system:system", False),
        ("DELETE", "/restconf/data/ietf-system:system", False),
        ("GET", "/restconf/operations/ietf-system:system-restart", False),
        ("GET", "/restconf/data/../operations/x", False),
        ("GET", "/restconf/data/x?insert=first", False),
    ],
)
def test_restconf_allowlist(method: str, path: str, allowed: bool) -> None:
    if allowed:
        assert ensure_read_only_restconf(method, path) == path
    else:
        with pytest.raises(CommandNotAllowedError):
            ensure_read_only_restconf(method, path)
