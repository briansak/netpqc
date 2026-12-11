"""Per-scan SNMP logins (v2c community or v3 authPriv): validated, in memory only."""

from __future__ import annotations

import sys
from typing import Any

import pytest
from fastapi.testclient import TestClient

import netpqc.api.main as api_main
from netpqc import runner
from netpqc.api.schemas import SnmpLogin
from netpqc.db.session import new_session
from netpqc.discovery import PysnmpClient
from netpqc.discovery.snmp import PYSNMP_MODULE, SnmpSettings, client_for
from netpqc.rules import RulesLoader
from test_snmp import fake_pysnmp

COMMUNITY = "lab-community-7"
V3 = {
    "version": "3",
    "username": "netpqc-ro",
    "auth_key": "auth-passphrase-1",
    "priv_key": "priv-passphrase-2",
}


@pytest.fixture()
def launched(monkeypatch: pytest.MonkeyPatch) -> list[SnmpSettings | None]:
    """Scans the API would start; pysnmp counts as installed."""
    calls: list[SnmpSettings | None] = []

    def fake_run_scan(scan_id: int, **kwargs: Any) -> None:
        calls.append(kwargs.get("snmp"))

    monkeypatch.setattr(api_main, "run_scan", fake_run_scan)
    monkeypatch.setattr(api_main, "pysnmp_available", lambda: True)
    return calls


def _post(client: TestClient, **extra: Any) -> Any:
    return client.post(
        "/scan", json={"targets": ["192.0.2.1"], "discovery_methods": ["snmp"], **extra}
    )


def test_v2c_login_becomes_settings(
    client: TestClient, launched: list[SnmpSettings | None]
) -> None:
    response = _post(client, snmp={"version": "2c", "community": COMMUNITY})
    assert response.status_code == 202, response.text
    (settings,) = launched
    assert settings is not None and settings.version == "2c" and settings.port == 161
    assert settings.community is not None and settings.community.get_secret_value() == COMMUNITY
    scan_id = response.json()["scan_id"]
    for path in (f"/scans/{scan_id}", "/scans", f"/scans/{scan_id}/report?format=json"):
        assert COMMUNITY not in client.get(path).text, path
    assert COMMUNITY not in response.text


def test_v3_login_becomes_settings(client: TestClient, launched: list[SnmpSettings | None]) -> None:
    assert _post(client, snmp={**V3, "auth_protocol": "sha256"}).status_code == 202
    (settings,) = launched
    assert settings is not None and (settings.version, settings.auth_protocol) == ("3", "sha256")
    assert settings.username == "netpqc-ro"
    assert settings.auth_key is not None and settings.priv_key is not None


def test_no_login_leaves_the_server_settings(
    client: TestClient, launched: list[SnmpSettings | None]
) -> None:
    assert _post(client).status_code == 202
    assert launched == [None]


@pytest.mark.parametrize(
    ("login", "message"),
    [
        ({"version": "2c"}, "needs a community"),
        ({"version": "2c", "community": ""}, "needs a community"),
        ({"version": "2c", "community": COMMUNITY, "username": "u"}, "only a community"),
        ({"version": "3", "community": COMMUNITY, **V3}, "no community"),
        ({**V3, "username": " "}, "needs a username"),
        ({**V3, "auth_key": "short"}, "authentication passphrase"),
        ({**V3, "priv_key": "short"}, "privacy passphrase"),
        ({**V3, "auth_protocol": "md5"}, "sha"),
        ({"version": "1", "community": COMMUNITY}, "3"),
    ],
)
def test_invalid_snmp_logins_do_not_echo_secrets(
    client: TestClient,
    launched: list[SnmpSettings | None],
    login: dict[str, str],
    message: str,
) -> None:
    response = _post(client, snmp=login)
    assert response.status_code == 422
    assert message in response.text
    assert launched == []
    for secret in (COMMUNITY, V3["auth_key"], V3["priv_key"], "short"):
        assert secret not in response.text


def test_snmp_login_needs_pysnmp(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, launched: list[SnmpSettings | None]
) -> None:
    monkeypatch.setattr(api_main, "pysnmp_available", lambda: False)
    response = _post(client, snmp={"version": "2c", "community": COMMUNITY})
    assert response.status_code == 400 and "netpqc[snmp]" in response.json()["detail"]
    assert launched == []
    assert COMMUNITY not in response.text


def test_settings_follow_the_port_and_timeout_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NETPQC_SNMP_PORT", "1161")
    monkeypatch.setenv("NETPQC_SNMP_TIMEOUT", "2")
    monkeypatch.setenv("NETPQC_SNMP_COMMUNITY", "from-env-only")  # not used for a typed login
    settings = SnmpLogin(version="2c", community=COMMUNITY).settings()  # type: ignore[arg-type]
    assert (settings.port, settings.timeout) == (1161, 2.0)
    assert settings.community is not None and settings.community.get_secret_value() == COMMUNITY


def test_v2c_client_uses_the_community_with_mp_model_1(monkeypatch: pytest.MonkeyPatch) -> None:
    module = fake_pysnmp()
    seen: dict[str, Any] = {}

    def community_data(*args: Any, **kwargs: Any) -> str:
        seen.update(args=args, kwargs=kwargs)
        return "community"

    module.CommunityData = community_data  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, PYSNMP_MODULE, module)
    client = client_for(SnmpLogin(version="2c", community=COMMUNITY).settings())  # type: ignore[arg-type]
    assert isinstance(client, PysnmpClient)
    assert client.get("192.0.2.1", "1.3.6.1.2.1.1.1.0") is not None
    assert seen == {"args": (COMMUNITY,), "kwargs": {"mpModel": 1}}  # mpModel 1 is SNMPv2c


def test_client_for_without_settings_or_pysnmp(monkeypatch: pytest.MonkeyPatch) -> None:
    assert client_for(None) is None
    monkeypatch.setitem(sys.modules, PYSNMP_MODULE, None)
    assert client_for(SnmpLogin(version="2c", community=COMMUNITY).settings()) is None  # type: ignore[arg-type]


def test_run_scan_uses_the_typed_snmp_login(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, PYSNMP_MODULE, fake_pysnmp())
    seen: dict[str, Any] = {}

    def select(**kwargs: Any) -> runner.MockSnapshotSource:
        seen.update(kwargs)
        return runner.MockSnapshotSource()

    monkeypatch.setattr(runner, "select_snapshot_source", select)
    scan_id = client.post("/scan", json={"targets": ["192.0.2.1"]}).json()["scan_id"]
    settings = SnmpLogin(version="2c", community=COMMUNITY).settings()  # type: ignore[arg-type]
    runner.run_scan(
        scan_id, session_factory=new_session, registry=RulesLoader().load_all(), snmp=settings
    )
    assert isinstance(seen["snmp"], PysnmpClient) and seen["snmp"].settings is settings
