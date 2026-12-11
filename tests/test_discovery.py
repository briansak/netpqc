"""Discovery orchestrator: detection, credentials, throttling, timeouts, errors.

Collectors are CiscoCollector in mock mode; nothing leaves the machine. The SSH
banner test talks to a throwaway server on 127.0.0.1.
"""

import logging
import socket
import threading
import time
from collections.abc import Iterator, Mapping
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

from netpqc.collectors import BaseCollector, CiscoCollector, DeviceCredentials
from netpqc.collectors import cisco as cisco_module
from netpqc.collectors.base import CollectorConnectionError, PlatformInfo
from netpqc.core.vault import EnvCredentialProvider
from netpqc.db import session as db_session
from netpqc.db.models import Base
from netpqc.discovery import (
    Detection,
    DiscoveryOrchestrator,
    DiscoverySettings,
    HostCollectionError,
    VendorDetector,
    merge_neighbors,
    parse_cdp_cache_table,
    read_ssh_banner,
    vendor_from_ssh_banner,
    vendor_from_sys_descr,
)
from netpqc.discovery import orchestrator as orchestrator_module
from netpqc.discovery.neighbors import CDP_CACHE_ENTRY_OID
from netpqc.runner import MOCK_NOTE, MockSnapshotSource, select_snapshot_source

PASSWORD = "s3cret-pass"
CREDS_ENV = {"NETPQC_DEVICE_USERNAME": "netops", "NETPQC_DEVICE_PASSWORD": PASSWORD}
PROVIDER = EnvCredentialProvider(CREDS_ENV)


def mock_factory(
    address: str, creds: DeviceCredentials, vendor: str, settings: DiscoverySettings
) -> BaseCollector:
    return CiscoCollector(address, creds, mock=True)


class FixedDetector(VendorDetector):
    def __init__(self, vendor: str | None) -> None:
        super().__init__()
        self.vendor = vendor

    def detect(self, address: str) -> Detection:
        return Detection(self.vendor, "ssh-banner", "SSH-2.0-Cisco-1.25")


def _orchestrator(**kwargs: object) -> DiscoveryOrchestrator:
    kwargs.setdefault("collector_factory", mock_factory)
    return DiscoveryOrchestrator(PROVIDER, **kwargs)  # type: ignore[arg-type]


# -- fingerprinting -------------------------------------------------------------


def test_vendor_patterns() -> None:
    assert vendor_from_sys_descr("Cisco IOS Software, C2960X Software") == "cisco"
    assert vendor_from_sys_descr("Juniper Networks, Inc. ex4300 ... JUNOS 21.4R3") == "juniper"
    assert vendor_from_sys_descr("Arista Networks EOS version 4.30") == "arista"
    assert vendor_from_sys_descr(None) is None
    assert vendor_from_ssh_banner("SSH-2.0-Cisco-1.25") == "cisco"
    assert vendor_from_ssh_banner("SSH-2.0-OpenSSH_9.6") is None


@pytest.fixture()
def banner_server() -> Iterator[int]:
    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]

    def serve() -> None:
        conn, _ = server.accept()
        with conn:
            conn.sendall(b"Welcome\r\nSSH-2.0-Cisco-1.25\r\n")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield port
    server.close()
    thread.join(timeout=1)


def test_read_ssh_banner_from_local_server(banner_server: int) -> None:
    assert read_ssh_banner("127.0.0.1", banner_server, 1.0) == "SSH-2.0-Cisco-1.25"


def test_read_ssh_banner_closed_port_is_none() -> None:
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    assert read_ssh_banner("127.0.0.1", port, 0.5) is None


class FakeSnmp:
    def __init__(self, sys_descr: str | None, rows: Mapping[str, bytes | str] | None = None):
        self.sys_descr = sys_descr
        self.rows = rows or {}

    def get(self, address: str, oid: str) -> str | None:
        return self.sys_descr

    def walk(self, address: str, oid: str) -> Mapping[str, bytes | str]:
        return self.rows


def test_detector_prefers_snmp_then_banner() -> None:
    def banner(address: str, port: int, timeout: float) -> str | None:
        return "SSH-2.0-Cisco-1.25"

    snmp = FakeSnmp("Juniper Networks JUNOS")
    assert VendorDetector(snmp=snmp, banner_reader=banner).detect("x").method == "snmp_sysdescr"
    assert VendorDetector(snmp=FakeSnmp(None), banner_reader=banner).detect("x") == (
        Detection("cisco", "ssh_banner", "SSH-2.0-Cisco-1.25")
    )
    unknown = VendorDetector(banner_reader=lambda a, p, t: None).detect("x")
    assert unknown.vendor is None


# -- one host -------------------------------------------------------------------


def test_collect_with_hint_records_neighbors_without_scanning_them() -> None:
    snapshot = _orchestrator().collect("192.0.2.1", "cisco")
    assert snapshot.platform.hostname == "core-sw1"
    assert [n.device_id for n in snapshot.neighbors] == ["dist-sw2.example.net", "ap-floor3"]
    assert any("not scanned" in note for note in snapshot.notes)
    assert PASSWORD not in snapshot.model_dump_json()


def test_collect_auto_detects_vendor() -> None:
    snapshot = _orchestrator(detector=FixedDetector("cisco")).collect("192.0.2.1", None)
    assert "Vendor 'cisco' detected via ssh-banner." in snapshot.notes


def test_undetectable_vendor_and_missing_credentials_fail_clearly() -> None:
    with pytest.raises(HostCollectionError, match="add a vendor hint"):
        _orchestrator(detector=FixedDetector(None)).collect("192.0.2.1", None)
    no_creds = DiscoveryOrchestrator(EnvCredentialProvider({}), collector_factory=mock_factory)
    with pytest.raises(HostCollectionError, match="No credentials"):
        no_creds.collect("192.0.2.1", "cisco")
    with pytest.raises(HostCollectionError, match="No collector registered"):
        _orchestrator(collector_factory=DiscoveryOrchestrator(PROVIDER).collector_factory).collect(
            "192.0.2.1", "juniper"
        )


def test_collector_errors_are_redacted_and_unchained() -> None:
    def leaky_factory(
        address: str, creds: DeviceCredentials, vendor: str, settings: DiscoverySettings
    ) -> BaseCollector:
        raise ConnectionError(f"login failed with password {PASSWORD}")

    with pytest.raises(HostCollectionError) as info:
        _orchestrator(collector_factory=leaky_factory).collect("192.0.2.1", "cisco")
    assert PASSWORD not in str(info.value)
    assert "ConnectionError: login failed with password ***" == str(info.value)
    assert info.value.__suppress_context__ and info.value.__cause__ is None


def test_snmp_cdp_cache_table_is_parsed_and_merged() -> None:
    prefix = CDP_CACHE_ENTRY_OID
    rows: dict[str, bytes | str] = {
        f"{prefix}.6.10101.1": "dist-sw2.example.net",  # duplicate of a CDP CLI entry
        f"{prefix}.6.10102.1": b"edge-rtr1",
        f"{prefix}.4.10102.1": bytes([192, 0, 2, 252]),
        f"{prefix}.8.10102.1": "cisco ISR4451-X/K9",
        f"{prefix}.7.10102.1": "GigabitEthernet0/0/1",
    }
    parsed = parse_cdp_cache_table(rows)
    edge = next(n for n in parsed if n.device_id == "edge-rtr1")
    assert (edge.address, edge.platform) == ("192.0.2.252", "cisco ISR4451-X/K9")

    snapshot = _orchestrator(snmp=FakeSnmp(None, rows)).collect("192.0.2.1", "cisco")
    ids = [n.device_id for n in snapshot.neighbors]
    assert ids == ["dist-sw2.example.net", "ap-floor3", "edge-rtr1"]
    assert merge_neighbors(parsed, parsed) == parsed


# -- many hosts: throttling, timeouts, isolation --------------------------------


def test_concurrency_never_exceeds_cap() -> None:
    lock = threading.Lock()
    active = peak = 0

    def slow_factory(
        address: str, creds: DeviceCredentials, vendor: str, settings: DiscoverySettings
    ) -> BaseCollector:
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.05)
        with lock:
            active -= 1
        return CiscoCollector(address, creds, mock=True)

    hosts = [(f"192.0.2.{i}", "cisco") for i in range(1, 13)]
    orchestrator = _orchestrator(
        settings=DiscoverySettings(max_concurrency=3), collector_factory=slow_factory
    )
    results = orchestrator.collect_many(hosts)
    assert peak == 3
    assert all(not isinstance(r, Exception) for r in results.values())
    assert set(results) == {address for address, _ in hosts}


def test_host_timeout_and_errors_are_isolated() -> None:
    def factory(
        address: str, creds: DeviceCredentials, vendor: str, settings: DiscoverySettings
    ) -> BaseCollector:
        if address == "192.0.2.2":
            time.sleep(0.6)
        if address == "192.0.2.3":
            raise OSError("no route to host")
        return CiscoCollector(address, creds, mock=True)

    orchestrator = _orchestrator(
        settings=DiscoverySettings(host_timeout=0.2), collector_factory=factory
    )
    results = orchestrator.collect_many(
        [("192.0.2.1", "cisco"), ("192.0.2.2", "cisco"), ("192.0.2.3", "cisco")]
    )
    assert not isinstance(results["192.0.2.1"], Exception)
    assert isinstance(results["192.0.2.2"], HostCollectionError)
    assert "Timed out after 0.2s" in str(results["192.0.2.2"])
    assert "OSError: no route to host" in str(results["192.0.2.3"])


def test_settings_validation_and_env() -> None:
    with pytest.raises(ValueError):
        DiscoverySettings(max_concurrency=51)
    with pytest.raises(ValueError):
        DiscoverySettings(max_concurrency=0)
    with pytest.raises(ValueError):
        DiscoverySettings(connect_timeout=0)
    settings = DiscoverySettings.from_env(
        {"NETPQC_MAX_CONCURRENCY": "10", "NETPQC_CONNECT_TIMEOUT": "2.5"}
    )
    assert (settings.max_concurrency, settings.connect_timeout, settings.command_timeout) == (
        10,
        2.5,
        30.0,
    )


class HangingCollector(CiscoCollector):
    """Blocks in its first command until aborted, like a device that stops answering."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.released = threading.Event()
        self.aborted_from: str | None = None

    def get_platform_info(self) -> PlatformInfo:
        self.released.wait(timeout=5)
        return super().get_platform_info()

    def abort(self) -> None:
        self.aborted_from = threading.current_thread().name
        super().abort()
        self.released.set()


def test_timeout_aborts_the_collector_so_the_worker_ends() -> None:
    collectors: list[HangingCollector] = []

    def factory(
        address: str, creds: DeviceCredentials, vendor: str, settings: DiscoverySettings
    ) -> BaseCollector:
        collectors.append(HangingCollector(address, creds, mock=True))
        return collectors[-1]

    orchestrator = _orchestrator(
        settings=DiscoverySettings(host_timeout=0.2), collector_factory=factory
    )
    started = time.monotonic()
    results = orchestrator.collect_many([("192.0.2.1", "cisco")])
    # collect_many waits for its workers; without abort() this would take 5 s.
    assert time.monotonic() - started < 2
    assert "Timed out after 0.2s" in str(results["192.0.2.1"])
    assert collectors[0].aborted_from is not None
    assert collectors[0].aborted_from.startswith("netpqc-abort-")
    assert orchestrator.abort("192.0.2.1") is False  # nothing left running


def test_aborted_cisco_collector_refuses_further_commands() -> None:
    collector = CiscoCollector(
        "192.0.2.1", DeviceCredentials(username="u", password="p"), mock=True
    )
    collector.connect()
    collector.abort()
    with pytest.raises(CollectorConnectionError, match="aborted"):
        collector.get_platform_info()


def test_netmiko_timeouts_follow_orchestrator_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    class FakeConnection:
        def __init__(self) -> None:
            self.remote_conn_pre = self
            self.closed = False

        def close(self) -> None:
            self.closed = True

        def disconnect(self) -> None:
            pass

    fake = FakeConnection()

    def fake_connect_handler(**params: object) -> FakeConnection:
        captured.update(params)
        return fake

    monkeypatch.setattr(cisco_module, "ConnectHandler", fake_connect_handler)
    settings = DiscoverySettings(connect_timeout=4, command_timeout=12.5)
    collector = orchestrator_module._default_collector_factory(
        "192.0.2.1", DeviceCredentials(username="u", password=PASSWORD), "cisco", settings
    )
    collector.connect()
    assert {k: captured[k] for k in ("conn_timeout", "auth_timeout", "banner_timeout")} == {
        "conn_timeout": 4,
        "auth_timeout": 4,
        "banner_timeout": 4,
    }
    assert captured["read_timeout_override"] == captured["blocking_timeout"] == 12.5
    assert captured["session_timeout"] == 12.5 and captured["timeout"] == 13
    collector.abort()
    assert fake.closed


def test_short_host_timeout_warns(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        DiscoverySettings()
    assert not caplog.records
    with caplog.at_level(logging.WARNING):
        DiscoverySettings(host_timeout=60)
    assert "below the collector's own worst case" in caplog.text


# -- runner integration ---------------------------------------------------------


def test_source_selection() -> None:
    assert isinstance(select_snapshot_source({"NETPQC_USE_MOCK": "true"}), MockSnapshotSource)
    no_creds = {"NETPQC_CREDENTIAL_PROVIDERS": "env"}
    assert isinstance(select_snapshot_source(no_creds), MockSnapshotSource)
    live = select_snapshot_source({**CREDS_ENV, "NETPQC_CREDENTIAL_PROVIDERS": "env"})
    assert isinstance(live, DiscoveryOrchestrator)
    assert live.settings.max_concurrency == 50


def test_live_scan_through_api_redacts_and_truncates_errors(client: TestClient) -> None:
    def factory(
        address: str, creds: DeviceCredentials, vendor: str, settings: DiscoverySettings
    ) -> BaseCollector:
        if address == "192.0.2.2":
            raise ConnectionError(f"bad password {PASSWORD} " + "x" * 1000)
        return CiscoCollector(address, creds, mock=True)

    # FixedDetector guarantees no banner probe leaves the machine; hints skip it anyway.
    orchestrator = _orchestrator(collector_factory=factory, detector=FixedDetector(None))
    client.app.state.snapshot_source = orchestrator  # type: ignore[attr-defined]
    body = {"targets": ["192.0.2.1", "192.0.2.2"], "vendor_hints": {"192.0.2.0/24": "cisco"}}
    scan_id = client.post("/scan", json=body).json()["scan_id"]
    detail = client.get(f"/scans/{scan_id}").json()

    assert detail["status"] == "completed"
    assert detail["collection_mode"] == "live"
    good, bad = detail["hosts"]
    assert good["error"] is None and good["findings"]
    assert len(bad["error"]) <= 500
    assert PASSWORD not in bad["error"] and "***" in bad["error"]
    assert [f["pqc_status"] for f in bad["findings"]] == ["unknown", "unknown"]
    assert PASSWORD not in client.get(f"/scans/{scan_id}").text


def test_mock_fallback_is_labelled(client: TestClient) -> None:
    scan_id = client.post("/scan", json={"targets": ["192.0.2.1"]}).json()["scan_id"]
    assert client.get(f"/scans/{scan_id}").json()["collection_mode"] == "mock"
    with db_session.new_session() as db:
        from netpqc.db.models import ScanHost

        (scan_host,) = db.query(ScanHost).filter_by(scan_id=scan_id).all()
        assert scan_host.snapshot is not None
        assert MOCK_NOTE in scan_host.snapshot["notes"]


def test_legacy_database_without_migrations_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = f"sqlite:///{tmp_path / 'legacy.db'}"
    Base.metadata.create_all(create_engine(url))  # what the pre-Alembic version did
    monkeypatch.setenv("NETPQC_DATABASE_URL", url)
    db_session.get_engine.cache_clear()
    try:
        with pytest.raises(db_session.LegacyDatabaseError, match="rm netpqc.db"):
            db_session.init_db()
    finally:
        db_session.get_engine.cache_clear()
