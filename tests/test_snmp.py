"""Optional SNMP support. pysnmp is never required: a fake module stands in for it."""

import logging
import sys
import types
from collections.abc import AsyncIterator
from typing import Any

import pytest

from netpqc.collectors import CiscoCollector, DeviceCredentials
from netpqc.core.vault import EnvCredentialProvider
from netpqc.discovery import (
    DiscoveryOrchestrator,
    DiscoverySettings,
    PysnmpClient,
    VendorDetector,
    load_snmp_client,
    parse_cdp_cache_table,
)
from netpqc.discovery.fingerprint import SYS_DESCR_OID
from netpqc.discovery.neighbors import CDP_CACHE_ENTRY_OID
from netpqc.discovery.snmp import PYSNMP_MODULE, snmp_settings_from_env
from netpqc.runner import select_snapshot_source

AUTH_KEY = "auth-passphrase-1"
PRIV_KEY = "priv-passphrase-2"
V3_ENV = {
    "NETPQC_SNMP_USERNAME": "netpqc-ro",
    "NETPQC_SNMP_AUTH_KEY": AUTH_KEY,
    "NETPQC_SNMP_PRIV_KEY": PRIV_KEY,
}
CDP_ROWS: dict[str, bytes] = {
    f"{CDP_CACHE_ENTRY_OID}.4.1.1": bytes([192, 0, 2, 250]),
    f"{CDP_CACHE_ENTRY_OID}.6.1.1": b"dist-sw2.example.net",
    f"{CDP_CACHE_ENTRY_OID}.8.1.1": b"cisco C9500-24Y4C",
}


class _Value:
    def __init__(self, raw: bytes) -> None:
        self.raw = raw

    def asOctets(self) -> bytes:  # noqa: N802 - pysnmp's name
        return self.raw

    def prettyPrint(self) -> str:  # noqa: N802 - pysnmp's name
        return self.raw.decode()


def fake_pysnmp(*, fail: bool = False) -> types.ModuleType:
    """Just enough of pysnmp.hlapi.v3arch.asyncio for PysnmpClient."""
    module = types.ModuleType(PYSNMP_MODULE)
    calls: dict[str, Any] = {"auth": None, "closed": 0}

    class SnmpEngine:
        def close_dispatcher(self) -> None:
            calls["closed"] += 1

    class UdpTransportTarget:
        @classmethod
        async def create(cls, address: tuple[str, int], **kwargs: Any) -> tuple[str, int]:
            assert kwargs["retries"] == 0
            return address

    def usm_user_data(*args: Any, **kwargs: Any) -> str:
        calls["auth"] = (args, kwargs)
        return "usm"

    async def get_cmd(*args: Any, **kwargs: Any) -> tuple[Any, ...]:
        if fail:
            raise OSError("socket error")
        return None, 0, 0, [(SYS_DESCR_OID, _Value(b"Cisco IOS XE Software, Version 17.09.04"))]

    async def walk_cmd(*args: Any, **kwargs: Any) -> AsyncIterator[tuple[Any, ...]]:
        assert kwargs["lexicographicMode"] is False
        for oid, raw in CDP_ROWS.items():
            yield None, 0, 0, [(oid, _Value(raw))]

    module.SnmpEngine = SnmpEngine  # type: ignore[attr-defined]
    module.UdpTransportTarget = UdpTransportTarget  # type: ignore[attr-defined]
    module.UsmUserData = usm_user_data  # type: ignore[attr-defined]
    module.CommunityData = lambda *a, **k: "community"  # type: ignore[attr-defined]
    module.ContextData = lambda: None  # type: ignore[attr-defined]
    module.ObjectType = lambda x: x  # type: ignore[attr-defined]
    module.ObjectIdentity = lambda x: x  # type: ignore[attr-defined]
    module.get_cmd = get_cmd  # type: ignore[attr-defined]
    module.walk_cmd = walk_cmd  # type: ignore[attr-defined]
    module.usmHMACSHAAuthProtocol = "sha"  # type: ignore[attr-defined]
    module.usmHMAC192SHA256AuthProtocol = "sha256"  # type: ignore[attr-defined]
    module.usmAesCfb128Protocol = "aes128"  # type: ignore[attr-defined]
    module.calls = calls  # type: ignore[attr-defined]
    return module


def test_settings_from_env() -> None:
    assert snmp_settings_from_env({}) is None
    v3 = snmp_settings_from_env(V3_ENV)
    assert v3 is not None and (v3.version, v3.auth_protocol, v3.port) == ("3", "sha", 161)
    assert AUTH_KEY not in repr(v3) and PRIV_KEY not in repr(v3)
    v2 = snmp_settings_from_env({"NETPQC_SNMP_VERSION": "2c", "NETPQC_SNMP_COMMUNITY": "lab"})
    assert v2 is not None and v2.version == "2c"
    with pytest.raises(ValueError, match="authPriv") as missing:
        snmp_settings_from_env({**V3_ENV, "NETPQC_SNMP_PRIV_KEY": ""})
    assert AUTH_KEY not in str(missing.value)
    with pytest.raises(ValueError):
        snmp_settings_from_env({"NETPQC_SNMP_VERSION": "1", "NETPQC_SNMP_COMMUNITY": "x"})


def test_missing_pysnmp_disables_snmp(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setitem(sys.modules, PYSNMP_MODULE, None)  # makes the import fail
    with caplog.at_level(logging.WARNING):
        assert load_snmp_client(V3_ENV) is None
    assert "netpqc[snmp]" in caplog.text
    assert load_snmp_client({}) is None  # not configured: no warning needed


def test_pysnmp_client_get_and_walk(monkeypatch: pytest.MonkeyPatch) -> None:
    module = fake_pysnmp()
    monkeypatch.setitem(sys.modules, PYSNMP_MODULE, module)
    client = load_snmp_client(V3_ENV)
    assert isinstance(client, PysnmpClient)

    assert client.get("192.0.2.1", SYS_DESCR_OID) == "Cisco IOS XE Software, Version 17.09.04"
    (user, auth, priv), options = module.calls["auth"]
    assert (user, auth, priv) == ("netpqc-ro", AUTH_KEY, PRIV_KEY)
    assert options == {"authProtocol": "sha", "privProtocol": "aes128"}

    neighbors = parse_cdp_cache_table(client.walk("192.0.2.1", CDP_CACHE_ENTRY_OID))
    assert [(n.device_id, n.address) for n in neighbors] == [
        ("dist-sw2.example.net", "192.0.2.250")
    ]
    assert module.calls["closed"] == 2


def test_snmp_failures_read_as_no_data(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, PYSNMP_MODULE, fake_pysnmp(fail=True))
    client = load_snmp_client(V3_ENV)
    assert client is not None
    assert client.get("192.0.2.1", SYS_DESCR_OID) is None
    # The detector falls back to the SSH banner.
    detector = VendorDetector(snmp=client, banner_reader=lambda a, p, t: "SSH-2.0-Cisco-1.25")
    assert detector.detect("192.0.2.1").method == "ssh_banner"


def test_runner_wires_snmp_when_installed_and_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, PYSNMP_MODULE, fake_pysnmp())
    creds = {
        "NETPQC_CREDENTIAL_PROVIDERS": "env",
        "NETPQC_DEVICE_USERNAME": "netops",
        "NETPQC_DEVICE_PASSWORD": "pw",
    }
    with_snmp = select_snapshot_source({**creds, **V3_ENV})
    without = select_snapshot_source(creds)
    assert isinstance(with_snmp, DiscoveryOrchestrator) and isinstance(
        without, DiscoveryOrchestrator
    )
    assert isinstance(with_snmp.snmp, PysnmpClient)
    assert without.snmp is None


def test_failing_snmp_walk_does_not_fail_the_host() -> None:
    class BrokenSnmp:
        def get(self, address: str, oid: str) -> str | None:
            raise RuntimeError("agent exploded")

        def walk(self, address: str, oid: str) -> dict[str, bytes | str]:
            raise RuntimeError("agent exploded")

    def factory(
        address: str, creds: DeviceCredentials, vendor: str, settings: DiscoverySettings
    ) -> CiscoCollector:
        return CiscoCollector(address, creds, mock=True)

    provider = EnvCredentialProvider(
        {"NETPQC_DEVICE_USERNAME": "netops", "NETPQC_DEVICE_PASSWORD": "pw"}
    )
    orchestrator = DiscoveryOrchestrator(provider, snmp=BrokenSnmp(), collector_factory=factory)
    snapshot = orchestrator.collect("192.0.2.1", "cisco")
    assert snapshot.neighbors  # CDP via the CLI still worked
    assert any("SNMP cdpCacheTable walk failed (RuntimeError)" in n for n in snapshot.notes)
