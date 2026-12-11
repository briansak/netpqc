"""NetBox / Nautobot ingestion: pagination, filters, addresses, metadata, API and CLI."""

from __future__ import annotations

import csv
import io
import json
import urllib.parse
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError
from sqlalchemy import inspect

from conftest import ClientFactory
from netpqc.cli import main
from netpqc.db import session as db_session
from netpqc.discovery.ipam import (
    DeviceInventory,
    IpamClient,
    IpamError,
    IpamFilters,
    IpamKind,
    IpamSettings,
    auto_methods,
    ipam_client_from_env,
    netpqc_vendor,
)

TOKEN = "0123456789abcdef0123456789abcdef01234567"
BASE = "https://netbox.example.internal"


def device(
    ident: int,
    name: str,
    role: str = "router",
    primary: str | None = None,
    oob: str | None = None,
    manufacturer: str = "Cisco",
    platform: str = "cisco-ios-xe",
    **extra: Any,
) -> dict[str, Any]:
    return {
        "id": ident,
        "name": name,
        "device_type": {"model": "C8300", "manufacturer": {"name": manufacturer, "slug": "x"}},
        "role": {"slug": role, "name": role.title()},
        "platform": {"slug": platform, "name": platform},
        "site": {"slug": "dc1", "name": "DC 1"},
        "rack": {"name": "R12", "display": "R12"},
        "position": 40.0,
        "tenant": {"slug": "netops"},
        "tags": [{"slug": "pqc-wave1", "name": "PQC wave 1"}],
        "primary_ip": {"address": primary} if primary else None,
        "oob_ip": {"address": oob} if oob else None,
        "url": f"{BASE}/api/dcim/devices/{ident}/",
        "display_url": f"{BASE}/dcim/devices/{ident}/",
        **extra,
    }


class FakeIpam:
    """HttpGet for a NetBox API: devices in pages of ``page``, IP addresses per device."""

    def __init__(
        self,
        devices: list[dict[str, Any]],
        ips: Mapping[str, list[dict[str, Any]]] | None = None,
        *,
        page: int = 2,
        next_host: str = BASE,
        status: int = 200,
        base_path: str = "",
    ) -> None:
        self.devices = devices
        self.ips = ips or {}
        self.page = page
        self.next_host = next_host
        self.status = status
        self.base_path = base_path
        self.calls: list[tuple[str, dict[str, list[str]], dict[str, str]]] = []

    def __call__(self, url: str, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
        parts = urllib.parse.urlsplit(url)
        query = urllib.parse.parse_qs(parts.query)
        self.calls.append((url, query, dict(headers)))
        if self.status != 200:
            return self.status, b'{"detail": "Invalid token"}'
        path = parts.path.removeprefix(self.base_path)
        if path == "/api/dcim/devices/":
            items = self.devices
        elif path == "/api/ipam/ip-addresses/":
            items = self.ips.get(query["device_id"][0], [])
        else:
            return 404, b""
        offset = int(query.get("offset", ["0"])[0])
        chunk = items[offset : offset + self.page]
        following = None
        if offset + self.page < len(items):
            params = {k: v for k, v in query.items() if k != "offset"}
            params["offset"] = [str(offset + self.page)]
            following = f"{self.next_host}{self.base_path}{path}?" + urllib.parse.urlencode(
                params, doseq=True
            )
        body = {"count": len(items), "next": following, "previous": None, "results": chunk}
        return 200, json.dumps(body).encode()


def ipam(
    fake: FakeIpam, kind: IpamKind = "netbox", url: str = BASE, token: str = TOKEN, **kw: Any
) -> IpamClient:
    settings = IpamSettings(kind=kind, url=url, token=SecretStr(token))
    return IpamClient(settings, http_get=fake, **kw)


FLEET = [
    device(1, "edge-fw-1", "firewall", "10.0.0.1/24", "10.9.0.1/24"),
    device(2, "core-rtr-1", "router", "10.0.0.2/24"),
    device(3, "access-sw-1", "switch", None),  # no primary IP: looked up
    device(4, "srv-bmc-1", "server", None, "10.9.0.4/24", manufacturer="Dell", platform="idrac"),
    device(5, "lab-sw", "switch", "fe80::1/64"),  # link-local only: unusable
    device(6, "vpn-1", "vpn-gateway", "2001:db8::6/64", manufacturer="Juniper", platform="junos"),
]
IPS: dict[str, list[dict[str, Any]]] = {
    "3": [
        {"address": "10.0.0.254/24", "status": {"value": "active"}, "role": {"value": "vip"}},
        {"address": "10.0.0.3/24", "status": {"value": "active"}, "role": None},
        {"address": "2001:db8::3/64", "status": {"value": "active"}},
        {"address": "10.0.0.33/24", "status": {"value": "deprecated"}},
    ],
}


def test_netbox_pagination_metadata_and_addresses() -> None:
    fake = FakeIpam(FLEET, IPS)
    inventory = ipam(fake).devices(IpamFilters(site=["dc1"], role=["firewall", "router"]))

    assert inventory.source == "netbox" and inventory.device_count == 6
    assert not inventory.truncated
    by_name = {r.inventory.name: r for r in inventory.records}
    assert [r.address for r in inventory.records] == [
        "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.9.0.4", "2001:db8::6",
    ]  # fmt: skip
    fw = by_name["edge-fw-1"]
    assert fw.vendor == "cisco"
    assert fw.inventory.model_dump(exclude_none=True) == {
        "source": "netbox",
        "device_id": "1",
        "name": "edge-fw-1",
        "manufacturer": "Cisco",
        "platform": "cisco-ios-xe",
        "role": "firewall",
        "site": "dc1",
        "rack": "R12",
        "position": "40.0",
        "tenant": "netops",
        "tags": ["pqc-wave1"],
        "url": f"{BASE}/dcim/devices/1/",
        "oob": False,
    }
    # No primary IP: the active, non-VIP IPv4 address from IPAM; no primary or OOB at all: OOB.
    assert by_name["access-sw-1"].address == "10.0.0.3"
    assert by_name["srv-bmc-1"].inventory.oob and by_name["srv-bmc-1"].vendor is None
    assert by_name["vpn-1"].vendor is None  # juniper has no registered collector
    assert [s.device for s in inventory.skipped] == ["lab-sw"]

    device_calls = [q for url, q, _ in fake.calls if "/dcim/devices/" in url]
    assert len(device_calls) == 3  # pages of two
    first = device_calls[0]
    assert first["site"] == ["dc1"] and first["role"] == ["firewall", "router"]
    assert first["status"] == ["active"] and first["limit"] == ["100"]
    headers = fake.calls[0][2]
    assert headers["Authorization"] == f"Token {TOKEN}"


def test_pagination_links_are_reanchored_to_the_configured_origin() -> None:
    fake = FakeIpam(FLEET[:3], IPS, page=1, next_host="https://attacker.example")
    inventory = ipam(fake).devices(IpamFilters(role=["router"]))
    assert len(inventory.records) == 3
    assert all(url.startswith(f"{BASE}/api/") for url, _, _ in fake.calls)


def test_pagination_link_outside_the_api_is_refused() -> None:
    class Escaping(FakeIpam):
        def __call__(
            self, url: str, headers: Mapping[str, str], timeout: float
        ) -> tuple[int, bytes]:
            self.calls.append((url, {}, dict(headers)))
            body = {"results": [], "next": "https://netbox.example.internal/admin/?x=1"}
            return 200, json.dumps(body).encode()

    with pytest.raises(IpamError, match="outside its API"):
        ipam(Escaping([])).devices(IpamFilters(role=["router"]))


def test_base_path_is_kept() -> None:
    fake = FakeIpam(FLEET[:3], IPS, page=1, base_path="/netbox")
    inventory = ipam(fake, url=f"{BASE}/netbox/").devices(IpamFilters(tag=["pqc-wave1"]))
    assert len(inventory.records) == 3
    assert all(url.startswith(f"{BASE}/netbox/api/") for url, _, _ in fake.calls)
    assert fake.calls[0][1]["tag"] == ["pqc-wave1"]


def test_nautobot_filters_and_fields() -> None:
    nautobot_device = device(
        "5f0c-uuid",  # type: ignore[arg-type]
        "dc1-fw",
        "firewall",
        "10.1.0.1/24",
        location={"name": "DC1"},
        status={"name": "Active"},
    )
    del nautobot_device["role"]
    nautobot_device["role"] = {"name": "Firewall"}
    fake = FakeIpam([nautobot_device])
    inventory = ipam(fake, kind="nautobot").devices(
        IpamFilters(site=["DC1"], tag=["pqc"], status="active")
    )
    query = fake.calls[0][1]
    assert query["location"] == ["DC1"] and query["tags"] == ["pqc"]
    assert query["status"] == ["Active"] and query["depth"] == ["2"]
    assert "site" not in query
    record = inventory.records[0]
    assert record.inventory.site == "DC1" and record.inventory.role == "Firewall"
    assert record.inventory.device_id == "5f0c-uuid"


def test_prefer_and_include_oob() -> None:
    fake = FakeIpam(FLEET[:1])
    preferred = ipam(fake).devices(IpamFilters(role=["firewall"]), prefer_oob=True)
    assert [(r.address, r.inventory.oob) for r in preferred.records] == [("10.9.0.1", True)]
    both = ipam(fake).devices(IpamFilters(role=["firewall"]), include_oob=True)
    assert [(r.address, r.inventory.oob) for r in both.records] == [
        ("10.0.0.1", False),
        ("10.9.0.1", True),
    ]


def test_truncation_and_lookup_cap() -> None:
    many = [device(i, f"sw-{i}", "switch", None) for i in range(1, 8)]
    inventory = ipam(FakeIpam(many, page=3), max_devices=5, max_ip_lookups=2).devices(
        IpamFilters(role=["switch"])
    )
    assert inventory.truncated and inventory.device_count == 6  # max_devices + 1 fetched
    reasons = [s.reason for s in inventory.skipped]
    assert any("capped at 2" in r for r in reasons)


def test_errors_never_contain_the_token() -> None:
    for status in (401, 403, 500):
        with pytest.raises(IpamError) as excinfo:
            ipam(FakeIpam([], status=status)).devices(IpamFilters(role=["router"]))
        assert TOKEN not in str(excinfo.value)

    def broken(url: str, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
        raise OSError(f"connect failed with {headers['Authorization']}")

    with pytest.raises(IpamError) as excinfo:
        IpamClient(
            IpamSettings(kind="netbox", url=BASE, token=SecretStr(TOKEN)), http_get=broken
        ).devices(IpamFilters(role=["router"]))
    assert TOKEN not in str(excinfo.value) and "OSError" in str(excinfo.value)
    assert TOKEN not in repr(IpamSettings(kind="netbox", url=BASE, token=SecretStr(TOKEN)))


def test_v2_tokens_use_bearer() -> None:
    fake = FakeIpam([])
    ipam(fake, token="nbt_abc.def").devices(IpamFilters(role=["router"]))
    assert fake.calls[0][2]["Authorization"] == "Bearer nbt_abc.def"


def test_invalid_json_and_filters() -> None:
    def html(url: str, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
        return 200, b"<html>login</html>"

    settings = IpamSettings(kind="netbox", url=BASE, token=SecretStr(TOKEN))
    with pytest.raises(IpamError, match="invalid JSON"):
        IpamClient(settings, http_get=html).devices(IpamFilters(role=["router"]))
    with pytest.raises(IpamError, match="At least one"):
        IpamClient(settings, http_get=html).devices(IpamFilters())
    with pytest.raises(ValidationError):
        IpamFilters(site=["dc1&limit=0"])


@pytest.mark.parametrize(
    ("env", "error"),
    [
        ({"NETPQC_NETBOX_URL": "http://netbox", "NETPQC_NETBOX_TOKEN": TOKEN}, "https"),
        ({"NETPQC_NETBOX_URL": "https://u:p@netbox", "NETPQC_NETBOX_TOKEN": TOKEN}, "plain"),
        ({"NETPQC_NETBOX_URL": "https://netbox"}, "TOKEN is not"),
    ],
)
def test_settings_validation(env: dict[str, str], error: str) -> None:
    with pytest.raises(ValueError, match=error):
        IpamSettings.from_env(env)


def test_settings_from_env() -> None:
    assert IpamSettings.from_env({}) is None
    nautobot = IpamSettings.from_env(
        {
            "NETPQC_NAUTOBOT_URL": "https://nautobot.example",
            "NETPQC_NAUTOBOT_TOKEN": TOKEN,
            "NETPQC_IPAM_VERIFY_TLS": "false",
        }
    )
    assert nautobot is not None and nautobot.kind == "nautobot" and not nautobot.verify_tls
    plain = IpamSettings.from_env(
        {
            "NETPQC_NETBOX_URL": "http://netbox.lab",
            "NETPQC_NETBOX_TOKEN": TOKEN,
            "NETPQC_IPAM_ALLOW_HTTP": "true",
        }
    )
    assert plain is not None and plain.kind == "netbox"
    assert ipam_client_from_env(environ={}) is None


def test_auto_methods_and_vendor_mapping() -> None:
    def inv(role: str, *tags: str, oob: bool = False) -> DeviceInventory:
        return DeviceInventory(source="netbox", role=role, tags=list(tags), oob=oob)

    assert auto_methods(inv("firewall")) == ["ikev2"]
    assert auto_methods(inv("wan", "sd-wan")) == ["ikev2"]
    assert auto_methods(inv("Edge Router")) == []  # tokens: edge, router
    assert auto_methods(inv("edge-router")) == ["ikev2"]
    assert auto_methods(inv("server", "idrac")) == ["redfish"]
    assert auto_methods(inv("firewall", oob=True)) == ["redfish"]
    assert auto_methods(inv("switch")) == []
    assert netpqc_vendor("Cisco Systems") == "cisco"
    assert netpqc_vendor(None, "iosxe") == "cisco"
    assert netpqc_vendor("Arista", "eos") is None


# -- API ---------------------------------------------------------------------------------


class StaticIpam:
    def __init__(self, fake: FakeIpam, kind: IpamKind = "netbox") -> None:
        self.client = ipam(fake, kind=kind)
        self.kind = kind
        self.requested: list[IpamKind | None] = []

    def factory(self, kind: IpamKind | None) -> IpamClient | None:
        self.requested.append(kind)
        return self.client


@pytest.fixture()
def ipam_api(make_client: ClientFactory) -> Iterator[tuple[TestClient, StaticIpam]]:
    client = make_client()
    static = StaticIpam(FakeIpam(FLEET, IPS))
    client.app.state.ipam_client_factory = static.factory  # type: ignore[attr-defined]
    yield client, static


def test_ipam_sync_dry_run(ipam_api: tuple[TestClient, StaticIpam]) -> None:
    client, static = ipam_api
    response = client.post(
        "/scans/ipam-sync", json={"site": ["dc1"], "role": ["firewall", "router"], "dry_run": True}
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["scan"] is None and body["device_count"] == 6
    methods = {t["inventory"]["name"]: t["discovery_methods"] for t in body["targets"]}
    assert methods["edge-fw-1"] == ["ssh", "ikev2"]
    assert methods["core-rtr-1"] == ["ssh"]
    assert methods["srv-bmc-1"] == ["redfish"]  # OOB address: no device credentials tried
    assert methods["vpn-1"] == ["ssh", "ikev2"]
    assert body["skipped"] == [
        {"device": "lab-sw", "reason": "no usable primary, OOB or assigned IP"}
    ]
    assert client.get("/scans").json() == []  # nothing stored
    assert TOKEN not in response.text


def test_ipam_sync_creates_a_scan_with_inventory(ipam_api: tuple[TestClient, StaticIpam]) -> None:
    client, _ = ipam_api
    response = client.post(
        "/scans/ipam-sync",
        json={
            "site": ["dc1"],
            "discovery_methods": ["ssh", "tls_probe"],
            "eval_standard": "CNSA_2_0",
        },
    )
    assert response.status_code == 202, response.text
    scan = response.json()["scan"]
    assert scan["host_count"] == 5
    detail = client.get(f"/scans/{scan['scan_id']}").json()
    assert detail["ipam"]["source"] == "netbox"
    assert detail["ipam"]["filters"] == {"site": ["dc1"]}
    assert detail["ipam"]["staged"] == 5 and detail["ipam"]["skipped"] == 1
    hosts = {h["address"]: h for h in detail["hosts"]}
    fw = hosts["10.0.0.1"]
    assert fw["discovered_via"] == "ipam:netbox"
    assert fw["discovery_methods"] == ["ssh", "tls_probe", "ikev2"]
    assert fw["vendor_hint"] == "cisco"
    assert fw["inventory"]["rack"] == "R12" and fw["inventory"]["role"] == "firewall"

    report = client.get(f"/scans/{scan['scan_id']}/report").json()
    assert report["scan"]["ipam"]["source"] == "netbox"
    report_fw = next(h for h in report["hosts"] if h["address"] == "10.0.0.1")
    assert report_fw["inventory"]["site"] == "dc1"
    text = client.get(f"/scans/{scan['scan_id']}/report", params={"format": "csv"}).text
    rows = list(csv.DictReader(io.StringIO(text)))
    assert {"ike_kex_status", "ike_details", "management_details", "inventory"} <= set(rows[0])
    fw_row = next(r for r in rows if r["address"] == "10.0.0.1")
    assert "rack=R12" in fw_row["inventory"] and "site=dc1" in fw_row["inventory"]
    assert TOKEN not in text


def test_ipam_sync_errors(make_client: ClientFactory) -> None:
    client = make_client()
    state = client.app.state  # type: ignore[attr-defined]
    response = client.post("/scans/ipam-sync", json={"site": ["dc1"]})
    assert response.status_code == 400 and "NETPQC_NETBOX_URL" in response.text

    state.ipam_client_factory = StaticIpam(FakeIpam([], status=403)).factory
    response = client.post("/scans/ipam-sync", json={"site": ["dc1"]})
    assert response.status_code == 502 and "rejected the API token" in response.text
    assert TOKEN not in response.text

    state.ipam_client_factory = StaticIpam(FakeIpam([])).factory
    assert client.post("/scans/ipam-sync", json={"site": ["dc1"]}).status_code == 404
    assert client.post("/scans/ipam-sync", json={}).status_code == 422
    crawl = {"site": ["dc1"], "discovery_methods": ["ssh", "lldp_crawl"]}
    assert client.post("/scans/ipam-sync", json=crawl).status_code == 422

    def bad_config(kind: IpamKind | None) -> IpamClient | None:
        raise ValueError("IPAM URL must use https")

    state.ipam_client_factory = bad_config
    response = client.post("/scans/ipam-sync", json={"site": ["dc1"]})
    assert response.status_code == 400 and "https" in response.text


def test_ipam_sync_from_environment(make_client: ClientFactory) -> None:
    client = make_client(NETPQC_NETBOX_URL="http://netbox.lab", NETPQC_NETBOX_TOKEN=TOKEN)
    response = client.post("/scans/ipam-sync", json={"site": ["dc1"]})
    assert response.status_code == 400 and "https" in response.text


def test_ipam_sync_requires_api_key(make_client: ClientFactory) -> None:
    client = make_client(NETPQC_API_KEYS="k" * 32)
    assert client.post("/scans/ipam-sync", json={"site": ["dc1"]}).status_code == 401


def test_scan_request_inventory_only_for_single_hosts(client: TestClient) -> None:
    inventory = {"source": "manual", "site": "lab"}
    ok = client.post("/scan", json={"targets": [{"target": "10.0.0.9", "inventory": inventory}]})
    assert ok.status_code == 202
    detail = client.get(f"/scans/{ok.json()['scan_id']}").json()
    assert detail["hosts"][0]["inventory"]["site"] == "lab"
    assert detail["hosts"][0]["discovered_via"] == "ipam:manual"
    ranged = client.post(
        "/scan", json={"targets": [{"target": "10.0.0.0/30", "inventory": inventory}]}
    )
    assert ranged.status_code == 422


def test_migration_0004_round_trip(client: TestClient) -> None:
    config = db_session.alembic_config()
    with db_session.get_engine().begin() as connection:
        config.attributes["connection"] = connection

        def columns(table: str) -> set[str]:
            return {c["name"] for c in inspect(connection).get_columns(table)}

        command.downgrade(config, "0003")
        assert "inventory" not in columns("scan_hosts") and "ipam" not in columns("scans")
        command.upgrade(config, "head")
        assert "inventory" in columns("scan_hosts") and "ipam" in columns("scans")


# -- CLI ---------------------------------------------------------------------------------


@pytest.fixture()
def cli_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv("NETPQC_DATABASE_URL", f"sqlite:///{tmp_path / 'cli.db'}")
    monkeypatch.setenv("NETPQC_USE_MOCK", "true")
    db_session.get_engine.cache_clear()
    db_session._session_factory.cache_clear()
    yield tmp_path
    db_session.get_engine.cache_clear()
    db_session._session_factory.cache_clear()


def test_cli_netbox_dry_run(cli_db: Path, capsys: pytest.CaptureFixture[str]) -> None:
    static = StaticIpam(FakeIpam(FLEET, IPS))
    code = main(
        ["scan", "--netbox-site", "dc1", "--netbox-role", "router,firewall,switch", "--dry-run"],
        ipam_factory=static.factory,
    )
    out, err = capsys.readouterr()
    assert code == 0
    body = json.loads(out)
    assert len(body["targets"]) == 5 and body["scan"] is None
    assert "skipped lab-sw" in err
    query = next(q for url, q, _ in static.client.http_get.calls if "devices" in url)  # type: ignore[attr-defined]
    assert query["role"] == ["router", "firewall", "switch"]


def test_cli_netbox_scan(cli_db: Path, capsys: pytest.CaptureFixture[str]) -> None:
    static = StaticIpam(FakeIpam(FLEET, IPS), kind="nautobot")
    code = main(
        [
            "scan", "--netbox-site", "dc1", "--ipam-source", "nautobot",
            "--no-auto-methods", "-m", "ssh", "--eval-standard", "CNSA_2_0",
        ],
        ipam_factory=static.factory,
    )  # fmt: skip
    out, err = capsys.readouterr()
    assert code == 0, err
    assert static.requested == ["nautobot"]
    assert "authorized" in err
    report = json.loads(out)
    assert report["scan"]["ipam"]["source"] == "nautobot"
    hosts = {h["address"]: h for h in report["hosts"]}
    assert hosts["10.0.0.1"]["discovered_via"] == "ipam:nautobot"


def test_cli_netbox_errors(cli_db: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def none(kind: IpamKind | None) -> IpamClient | None:
        return None

    assert main(["scan", "--netbox-site", "dc1"], ipam_factory=none) == 2
    assert "no IPAM configured" in capsys.readouterr().err
    assert main(["scan", "10.0.0.1", "--netbox-site", "dc1"], ipam_factory=none) == 2
    assert main(["scan", "10.0.0.1", "--dry-run"], ipam_factory=none) == 2
    failing = StaticIpam(FakeIpam([], status=401))
    assert main(["scan", "--netbox-site", "dc1"], ipam_factory=failing.factory) == 1
    assert TOKEN not in capsys.readouterr().err
