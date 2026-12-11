"""Connect IPAM: dashboard connections to NetBox / Nautobot (``PUT /ipam/{kind}``)."""

from __future__ import annotations

import logging
import socket
import ssl
import urllib.error
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from conftest import ClientFactory
from netpqc.api.ipam_connections import IpamConnections
from netpqc.discovery.ipam import (
    IpamClient,
    IpamError,
    IpamKind,
    IpamSettings,
    normalize_ipam_url,
)
from test_ipam import BASE, FLEET, IPS, TOKEN, FakeIpam

KEY = "k" * 32


def connect(client: TestClient, kind: str = "netbox", **fields: Any) -> Any:
    body = {"url": BASE, "token": TOKEN, **fields}
    return client.put(f"/ipam/{kind}", json=body)


@pytest.fixture()
def api(make_client: ClientFactory) -> tuple[TestClient, FakeIpam]:
    """A client whose IPAM requests go to a fake NetBox."""
    client = make_client()
    fake = FakeIpam(FLEET, IPS)
    client.app.state.ipam_connections.http_get = fake  # type: ignore[attr-defined]
    return client, fake


# -- address normalization ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("netbox.example.net", "https://netbox.example.net"),
        ("  netbox.example.net/  ", "https://netbox.example.net"),
        ("10.0.0.5:8443", "https://10.0.0.5:8443"),
        ("[2001:db8::5]:8443", "https://[2001:db8::5]:8443"),
        ("https://netbox.example.net/netbox/", "https://netbox.example.net/netbox"),
        ("http://netbox.lab", "http://netbox.lab"),
    ],
)
def test_normalize_ipam_url(raw: str, expected: str) -> None:
    assert normalize_ipam_url(raw) == expected


def test_the_default_scheme_can_be_http() -> None:
    assert normalize_ipam_url("netbox.lab:8000", "http") == "http://netbox.lab:8000"
    assert normalize_ipam_url("https://netbox.lab", "http") == "https://netbox.lab"  # as typed


@pytest.mark.parametrize("raw", ["", "   "])
def test_empty_address_is_rejected(raw: str) -> None:
    with pytest.raises(ValueError, match="empty"):
        normalize_ipam_url(raw)


# -- connecting ------------------------------------------------------------------------------


def test_connect_tests_the_token_and_lists_the_connection(api: tuple[TestClient, FakeIpam]) -> None:
    client, fake = api
    assert client.get("/ipam").json() == []
    response = connect(client, url="netbox.example.internal")
    assert response.status_code == 200
    assert response.json() == {
        "kind": "netbox",
        "url": BASE,  # a bare host gets https://
        "origin": "session",
        "verify_tls": True,
        "allow_http": False,
        "device_count": len(FLEET),
    }
    # The test query is one device, authenticated with the token as given.
    url, query, headers = fake.calls[0]
    assert url.startswith(f"{BASE}/api/dcim/devices/") and query["limit"] == ["1"]
    assert headers["Authorization"] == f"Token {TOKEN}"
    listed = client.get("/ipam").json()
    assert listed == [{**response.json(), "device_count": None}]


def test_the_token_is_never_returned_or_logged(
    api: tuple[TestClient, FakeIpam], caplog: pytest.LogCaptureFixture
) -> None:
    client, _ = api
    caplog.set_level(logging.DEBUG)
    responses = [connect(client), client.get("/ipam"), connect(client, token=TOKEN + "x")]
    assert all(TOKEN not in r.text for r in responses)
    assert TOKEN not in " ".join(r.getMessage() for r in caplog.records)
    connections: IpamConnections = client.app.state.ipam_connections  # type: ignore[attr-defined]
    assert all(TOKEN not in repr(s) and TOKEN not in str(s) for s, _ in connections.listing())


def test_a_connection_feeds_the_ipam_pull(api: tuple[TestClient, FakeIpam]) -> None:
    client, fake = api
    before = client.post("/scans/ipam-sync", json={"site": ["dc1"], "dry_run": True})
    assert before.status_code == 400 and "Connect IPAM" in before.json()["detail"]
    assert connect(client).status_code == 200
    response = client.post("/scans/ipam-sync", json={"site": ["dc1"], "dry_run": True})
    assert response.status_code == 200
    body = response.json()
    assert body["source"] == "netbox" and body["device_count"] == len(FLEET)
    assert "10.0.0.1" in [t["address"] for t in body["targets"]]
    assert fake.calls[-1][2]["Authorization"] == f"Token {TOKEN}"


def test_pulled_hosts_launch_as_targets_with_their_dcim_metadata(
    api: tuple[TestClient, FakeIpam],
) -> None:
    """What the New Scan dialog sends: a pulled host as a target with vendor and inventory."""
    client, _ = api
    connect(client)
    staged = client.post("/scans/ipam-sync", json={"site": ["dc1"], "dry_run": True}).json()
    edge = next(t for t in staged["targets"] if t["address"] == "10.0.0.1")
    body = {
        "targets": [
            {
                "target": edge["address"],
                "vendor": edge["vendor"],
                "discovery_methods": ["tls_probe", "ikev2"],
                "inventory": edge["inventory"],
            },
            "192.0.2.50",  # typed by hand, no metadata
        ]
    }
    scan_id = client.post("/scan", json=body).json()["scan_id"]
    hosts = {h["address"]: h for h in client.get(f"/scans/{scan_id}").json()["hosts"]}
    assert hosts["10.0.0.1"]["inventory"]["name"] == "edge-fw-1"
    assert hosts["10.0.0.1"]["inventory"]["site"] == "dc1"
    assert hosts["10.0.0.1"]["discovered_via"] == "ipam:netbox"
    assert hosts["192.0.2.50"]["inventory"] is None


def test_a_rejected_token_is_reported_and_not_stored(make_client: ClientFactory) -> None:
    client = make_client()
    client.app.state.ipam_connections.http_get = FakeIpam([], status=403)  # type: ignore[attr-defined]
    response = connect(client)
    assert response.status_code == 502
    assert "rejected the API token" in response.json()["detail"] and TOKEN not in response.text
    assert client.get("/ipam").json() == []


def test_an_unreachable_server_is_reported(make_client: ClientFactory) -> None:
    client = make_client()

    def unreachable(url: str, headers: Any, timeout: float) -> tuple[int, bytes]:
        raise ConnectionRefusedError(TOKEN)  # even if an error carried it, it is not echoed

    client.app.state.ipam_connections.http_get = unreachable  # type: ignore[attr-defined]
    response = connect(client)
    assert response.status_code == 502
    assert "connection refused" in response.json()["detail"] and TOKEN not in response.text
    assert client.get("/ipam").json() == []


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"url": "http://netbox.lab"}, "https"),
        ({"url": "https://user:pw@netbox.lab"}, "plain base URL"),
        ({"url": "https://netbox.lab/?x=1"}, "plain base URL"),
        ({"url": "ftp://netbox.lab"}, "https"),
        ({"url": "https://"}, "plain base URL"),
    ],
)
def test_bad_connections_are_rejected(
    api: tuple[TestClient, FakeIpam], fields: dict[str, str], message: str
) -> None:
    client, fake = api
    response = connect(client, **fields)
    assert response.status_code == 400 and message in response.json()["detail"]
    assert fake.calls == [] and client.get("/ipam").json() == []  # nothing was contacted or stored


def test_a_pasted_token_is_trimmed(api: tuple[TestClient, FakeIpam]) -> None:
    client, fake = api
    assert connect(client, token=f"  {TOKEN}\n").status_code == 200
    assert fake.calls[0][2]["Authorization"] == f"Token {TOKEN}"


def test_plain_http_needs_the_explicit_option(api: tuple[TestClient, FakeIpam]) -> None:
    client, _ = api
    # Without the option an http:// address is refused; with it, a bare host means http.
    assert connect(client, url="http://netbox.lab:8000").status_code == 400
    response = connect(client, url="netbox.lab:8000", allow_http=True, verify_tls=False)
    assert response.status_code == 200
    assert response.json()["url"] == "http://netbox.lab:8000"
    assert response.json()["allow_http"] is True and response.json()["verify_tls"] is False


@pytest.mark.parametrize(
    ("kind", "body"),
    [
        ("netbox", {"url": BASE}),  # no token
        ("netbox", {"token": TOKEN}),  # no address
        ("netbox", {"url": "", "token": TOKEN}),
        ("netbox", {"url": BASE, "token": ""}),
        ("netbox", {"url": BASE, "token": "   "}),
        ("netbox", {"url": BASE, "token": "abc def"}),
        ("netbox", {"url": BASE, "token": "abc\r\nX-Evil: 1"}),
        ("netbox", {"url": BASE, "token": "tökén"}),
        ("netbox", {"url": BASE, "token": TOKEN, "extra": 1}),
        ("racktables", {"url": BASE, "token": TOKEN}),
    ],
)
def test_malformed_requests_are_422(
    api: tuple[TestClient, FakeIpam], kind: str, body: dict[str, Any]
) -> None:
    client, fake = api
    assert client.put(f"/ipam/{kind}", json=body).status_code == 422
    assert fake.calls == []


def test_nautobot_can_be_connected_next_to_netbox(api: tuple[TestClient, FakeIpam]) -> None:
    client, _ = api
    connect(client, "netbox")
    connect(client, "nautobot", url="https://nautobot.example.internal")
    assert [c["kind"] for c in client.get("/ipam").json()] == ["netbox", "nautobot"]


# -- session versus environment ------------------------------------------------------------------


def test_the_environment_is_listed_and_a_session_connection_overrides_it(
    make_client: ClientFactory,
) -> None:
    client = make_client(
        NETPQC_NETBOX_URL="https://env.example.internal", NETPQC_NETBOX_TOKEN=TOKEN
    )
    fake = FakeIpam(FLEET, IPS)
    client.app.state.ipam_connections.http_get = fake  # type: ignore[attr-defined]
    listed = client.get("/ipam").json()
    assert [(c["origin"], c["url"]) for c in listed] == [
        ("environment", "https://env.example")
    ] or [(c["origin"], c["url"]) for c in listed] == [
        ("environment", "https://env.example.internal")
    ]
    assert TOKEN not in client.get("/ipam").text
    # Connecting in the dashboard takes over for this server run ...
    assert connect(client, url="https://session.example.internal").status_code == 200
    listed = client.get("/ipam").json()
    assert [(c["origin"], c["url"]) for c in listed] == [
        ("session", "https://session.example.internal")
    ]
    client.post("/scans/ipam-sync", json={"site": ["dc1"], "dry_run": True})
    assert fake.calls[-1][0].startswith("https://session.example.internal/")
    # ... and disconnecting returns to the environment's.
    assert client.delete("/ipam/netbox").status_code == 204
    assert [c["origin"] for c in client.get("/ipam").json()] == ["environment"]


def test_disconnect(api: tuple[TestClient, FakeIpam]) -> None:
    client, _ = api
    connect(client)
    assert client.delete("/ipam/netbox").status_code == 204
    assert client.get("/ipam").json() == []
    again = client.delete("/ipam/netbox")
    assert again.status_code == 404 and "No dashboard connection" in again.json()["detail"]


def test_an_environment_connection_cannot_be_removed_from_the_dashboard(
    make_client: ClientFactory,
) -> None:
    client = make_client(
        NETPQC_NETBOX_URL="https://env.example.internal", NETPQC_NETBOX_TOKEN=TOKEN
    )
    assert client.delete("/ipam/netbox").status_code == 404
    assert len(client.get("/ipam").json()) == 1


def test_a_broken_environment_does_not_break_the_listing(make_client: ClientFactory) -> None:
    client = make_client(NETPQC_NETBOX_URL="https://env.example.internal")  # no token
    assert client.get("/ipam").json() == []


def test_connections_are_forgotten_with_the_server(make_client: ClientFactory) -> None:
    first = make_client()
    first.app.state.ipam_connections.http_get = FakeIpam(FLEET, IPS)  # type: ignore[attr-defined]
    connect(first)
    assert len(first.get("/ipam").json()) == 1
    # A new app lifespan (a restart) starts with none: nothing is persisted.
    assert IpamConnections().listing() == []


# -- authentication ------------------------------------------------------------------------------


def test_ipam_routes_need_the_api_key(make_client: ClientFactory) -> None:
    client = make_client(NETPQC_API_KEYS=KEY)
    client.app.state.ipam_connections.http_get = FakeIpam(FLEET, IPS)  # type: ignore[attr-defined]
    body = {"url": BASE, "token": TOKEN}
    assert client.get("/ipam").status_code == 401
    assert client.put("/ipam/netbox", json=body).status_code == 401
    assert client.delete("/ipam/netbox").status_code == 401
    headers = {"X-API-Key": KEY}
    assert client.put("/ipam/netbox", json=body, headers=headers).status_code == 200
    assert client.get("/ipam", headers=headers).status_code == 200
    assert client.delete("/ipam/netbox", headers=headers).status_code == 204


# -- the client check and the connection store ----------------------------------------------------


def _client(fake: FakeIpam, kind: IpamKind = "netbox") -> IpamClient:
    return IpamClient(IpamSettings(kind=kind, url=BASE, token=SecretStr(TOKEN)), http_get=fake)


def test_check_returns_the_device_count() -> None:
    assert _client(FakeIpam(FLEET)).check() == len(FLEET)
    assert _client(FakeIpam([])).check() == 0


def test_check_errors_never_contain_the_token() -> None:
    with pytest.raises(IpamError, match="rejected") as rejected:
        _client(FakeIpam([], status=401)).check()
    assert TOKEN not in str(rejected.value)
    with pytest.raises(IpamError, match="HTTP 404"):
        _client(FakeIpam([], status=404)).check()


def test_connections_default_to_netbox_then_nautobot() -> None:
    env = {
        "NETPQC_NAUTOBOT_URL": "https://nautobot.example.internal",
        "NETPQC_NAUTOBOT_TOKEN": TOKEN,
    }
    connections = IpamConnections(env)
    client = connections.client()
    assert client is not None and client.kind == "nautobot"
    connections.connect(IpamSettings(kind="netbox", url=BASE, token=SecretStr(TOKEN)))
    default = connections.client()
    assert default is not None and default.kind == "netbox"
    assert connections.client("nautobot") is not None
    assert IpamConnections({}).client() is None
    assert [(s.kind, origin) for s, origin in connections.listing()] == [
        ("netbox", "session"),
        ("nautobot", "environment"),
    ]


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (ssl.SSLCertVerificationError("certificate verify failed"), "could not be verified"),
        (ssl.SSLError("wrong version number"), "TLS handshake failed"),
        (socket.gaierror(8, "nodename nor servname provided"), "host name not found"),
        (ConnectionRefusedError(61, "Connection refused"), "connection refused"),
        (TimeoutError("timed out"), "timed out"),
        (urllib.error.URLError(ConnectionRefusedError(61, "refused")), "connection refused"),
        (urllib.error.URLError(ssl.SSLCertVerificationError("x")), "could not be verified"),
        (OSError("odd"), "OSError"),
        (ValueError(TOKEN), "ValueError"),
    ],
)
def test_failures_are_described_without_leaking(error: Exception, expected: str) -> None:
    def failing(url: str, headers: Any, timeout: float) -> tuple[int, bytes]:
        raise error

    settings = IpamSettings(kind="netbox", url=BASE, token=SecretStr(TOKEN))
    with pytest.raises(IpamError, match="netbox request failed") as raised:
        IpamClient(settings, http_get=failing).check()
    assert expected in str(raised.value) and TOKEN not in str(raised.value)


# -- the dashboard script ------------------------------------------------------------------------


def test_dashboard_script_connects_and_pulls_through_the_api(client: TestClient) -> None:
    script = client.get("/ui/static/dashboard.js").text
    # Connect / disconnect / list, and the dry-run pull that feeds the Targets box.
    assert 'sendJson("PUT", "/ipam/"' in script
    assert 'request("/ipam")' in script and 'method: "DELETE"' in script
    assert "dry_run: true" in script and '"/scans/ipam-sync"' in script
    # Pulled hosts keep their DCIM metadata when launched; the token field is cleared.
    assert "spec.inventory = pulled.inventory" in script
    assert 'form.elements.token.value = ""' in script
    # The token is only read from the form for the connect request, never kept in the page state.
    assert "state.token" not in script and "token: token" in script
