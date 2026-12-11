"""Logins for particular hosts or ranges: precedence, request validation, runner wiring.

A scan may give a host or a range its own account, on top of the scan-wide login or the
server's configured credentials. Nothing here contacts a host.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

import netpqc.api.main as api_main
from netpqc import runner
from netpqc.collectors import BaseCollector, CiscoCollector, DeviceCredentials
from netpqc.core.vault import (
    ChainCredentialProvider,
    CredentialProvider,
    FixedCredentialProvider,
    PerTargetCredentialProvider,
)
from netpqc.db.session import new_session
from netpqc.discovery import DiscoveryOrchestrator, DiscoverySettings
from netpqc.discovery.methods import HostTarget, normalize_methods
from netpqc.rules import RulesLoader

HOST_PASSWORD = "host-secret-pw-91"
SCAN_PASSWORD = "scan-secret-pw-17"


def _creds(name: str) -> DeviceCredentials:
    return DeviceCredentials(username=name, password=f"{name}-password-123")


def _name(creds: DeviceCredentials | None) -> str | None:
    return creds.username if creds else None


class ScopedFallback(CredentialProvider):
    """A fallback with a BMC login, to show host logins never answer for another plane."""

    name = "scoped-fallback"

    def get(self, address: str, vendor: str | None) -> DeviceCredentials | None:
        return _creds("configured")

    def get_scoped(self, address: str, scope: str) -> DeviceCredentials | None:
        return _creds(f"bmc-{scope}")

    def available(self) -> bool:
        return True


# -- provider -------------------------------------------------------------------------------


def test_the_most_specific_range_wins() -> None:
    provider = PerTargetCredentialProvider(
        [
            ("10.0.0.0/16", _creds("wide")),
            ("10.0.0.0/24", _creds("subnet")),
            ("10.0.0.5/32", _creds("host")),
        ],
        FixedCredentialProvider(_creds("fallback")),
    )
    assert _name(provider.get("10.0.0.5", None)) == "host"
    assert _name(provider.get("10.0.0.9", None)) == "subnet"
    assert _name(provider.get("10.0.9.9", None)) == "wide"
    assert _name(provider.get("192.0.2.1", None)) == "fallback"


def test_entry_order_does_not_change_the_winner() -> None:
    entries = [("10.0.0.5/32", _creds("host")), ("10.0.0.0/24", _creds("subnet"))]
    for ordered in (entries, entries[::-1]):
        provider = PerTargetCredentialProvider(ordered, None)
        assert _name(provider.get("10.0.0.5", "cisco")) == "host"


def test_with_no_fallback_an_unmatched_host_has_no_login() -> None:
    provider = PerTargetCredentialProvider([("10.0.0.0/24", _creds("subnet"))], None)
    assert provider.get("192.0.2.1", None) is None


def test_a_host_login_applies_whatever_the_vendor() -> None:
    provider = PerTargetCredentialProvider([("10.0.0.5/32", _creds("host"))], None)
    assert all(_name(provider.get("10.0.0.5", v)) == "host" for v in (None, "cisco", "linux"))


def test_dns_names_match_only_themselves() -> None:
    provider = PerTargetCredentialProvider(
        [("fw.example.internal", _creds("named")), ("10.0.0.5/32", _creds("host"))],
        FixedCredentialProvider(_creds("fallback")),
    )
    assert _name(provider.get("fw.example.internal", None)) == "named"
    assert _name(provider.get("FW.Example.Internal.", None)) == "named"
    assert _name(provider.get("other.example.internal", None)) == "fallback"


def test_ipv6_ranges() -> None:
    provider = PerTargetCredentialProvider(
        [("2001:db8::/64", _creds("six"))], FixedCredentialProvider(_creds("fallback"))
    )
    assert _name(provider.get("2001:db8::7", None)) == "six"
    assert _name(provider.get("10.0.0.1", None)) == "fallback"  # other family: no match


def test_host_logins_are_never_used_for_another_plane() -> None:
    entries = [("10.0.0.5/32", _creds("host"))]
    layered = PerTargetCredentialProvider(entries, ScopedFallback())
    assert _name(layered.get_scoped("10.0.0.5", "redfish")) == "bmc-redfish"  # the fallback's own
    alone = PerTargetCredentialProvider(entries, FixedCredentialProvider(_creds("scan")))
    assert alone.get_scoped("10.0.0.5", "redfish") is None
    assert PerTargetCredentialProvider(entries, None).get_scoped("10.0.0.5", "redfish") is None


def test_a_scan_with_only_host_logins_counts_as_having_credentials() -> None:
    # `available()` decides whether a scan drops to mock data.
    entries = [("10.0.0.5/32", _creds("host"))]
    assert PerTargetCredentialProvider(entries, None).available()
    assert not PerTargetCredentialProvider([], ChainCredentialProvider([])).available()
    assert PerTargetCredentialProvider([], FixedCredentialProvider(_creds("x"))).available()


def test_the_repr_leaks_no_secret() -> None:
    provider = PerTargetCredentialProvider([("10.0.0.5/32", _creds("host"))], None)
    assert "password" not in repr(provider) and "host-password-123" not in repr(provider)


def test_each_host_is_collected_with_its_own_login() -> None:
    """Through the real orchestrator: every host gets the right account."""
    used: dict[str, str] = {}

    def factory(
        address: str, creds: DeviceCredentials, vendor: str, settings: DiscoverySettings
    ) -> BaseCollector:
        used[address] = creds.username
        return CiscoCollector(address, creds, mock=True)

    provider = PerTargetCredentialProvider(
        [("192.0.2.10/32", _creds("special")), ("192.0.2.0/28", _creds("lab"))],
        FixedCredentialProvider(_creds("scan")),
    )
    orchestrator = DiscoveryOrchestrator(provider, collector_factory=factory)
    for address in ("192.0.2.10", "192.0.2.3", "192.0.2.200"):
        orchestrator.collect_target(HostTarget(address, "cisco", normalize_methods(["ssh"])))
    assert used == {"192.0.2.10": "special", "192.0.2.3": "lab", "192.0.2.200": "scan"}


# -- runner wiring --------------------------------------------------------------------------


def _run(client: TestClient, monkeypatch: pytest.MonkeyPatch, **kwargs: Any) -> Any:
    seen: dict[str, Any] = {}

    def select(**selected: Any) -> runner.MockSnapshotSource:
        seen.update(selected)
        return runner.MockSnapshotSource()

    monkeypatch.setattr(runner, "select_snapshot_source", select)
    scan_id = client.post("/scan", json={"targets": ["192.0.2.1"]}).json()["scan_id"]
    seen.clear()  # the POST ran a background scan of its own
    runner.run_scan(
        scan_id, session_factory=new_session, registry=RulesLoader().load_all(), **kwargs
    )
    return seen["credentials"]


def test_runner_layers_host_logins_over_the_scan_wide_login(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = _run(
        client,
        monkeypatch,
        credentials=_creds("scan"),
        host_credentials=[("192.0.2.1/32", _creds("host"))],
    )
    assert isinstance(provider, PerTargetCredentialProvider)
    assert _name(provider.get("192.0.2.1", None)) == "host"
    assert _name(provider.get("192.0.2.2", None)) == "scan"


def test_runner_falls_back_to_the_configured_credentials_without_a_scan_wide_login(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NETPQC_CREDENTIAL_PROVIDERS", "env")
    monkeypatch.setenv("NETPQC_DEVICE_USERNAME", "configured")
    monkeypatch.setenv("NETPQC_DEVICE_PASSWORD", "configured-password-123")
    provider = _run(client, monkeypatch, host_credentials=[("192.0.2.1/32", _creds("host"))])
    assert isinstance(provider, PerTargetCredentialProvider)
    assert _name(provider.get("192.0.2.1", None)) == "host"
    assert _name(provider.get("192.0.2.2", None)) == "configured"


def test_runner_without_host_logins_is_unchanged(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert isinstance(
        _run(client, monkeypatch, credentials=_creds("scan")), FixedCredentialProvider
    )
    assert _run(client, monkeypatch) is None


# -- API ------------------------------------------------------------------------------------


@pytest.fixture()
def launched(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    def fake_run_scan(scan_id: int, **kwargs: Any) -> None:
        calls.append(kwargs)

    monkeypatch.setattr(api_main, "run_scan", fake_run_scan)
    return calls


def _login(password: str = HOST_PASSWORD, user: str = "special") -> dict[str, str]:
    return {"username": user, "method": "password", "password": password}


def _post(client: TestClient, host_logins: list[dict[str, Any]], **extra: Any) -> Any:
    body = {
        "targets": ["192.0.2.0/24"],
        "discovery_methods": ["ssh"],
        "host_logins": host_logins,
        **extra,
    }
    return client.post("/scan", json=body)


def test_host_logins_reach_the_runner_with_normalized_targets(
    client: TestClient, launched: list[dict[str, Any]]
) -> None:
    response = _post(
        client,
        [
            {"target": "192.0.2.10", "login": _login()},
            {"target": "192.0.2.16/28", "login": _login(user="lab")},
        ],
        login={"username": "scan", "method": "password", "password": SCAN_PASSWORD},
    )
    assert response.status_code == 202, response.text
    (call,) = launched
    assert [(t, c.username) for t, c in call["host_credentials"]] == [
        ("192.0.2.10/32", "special"),
        ("192.0.2.16/28", "lab"),
    ]
    assert call["credentials"].username == "scan"  # the scan-wide login is still passed


def test_a_scan_without_host_logins_passes_an_empty_list(
    client: TestClient, launched: list[dict[str, Any]]
) -> None:
    assert _post(client, []).status_code == 202
    assert launched[0]["host_credentials"] == []


def test_host_logins_are_neither_stored_nor_returned(
    client: TestClient, launched: list[dict[str, Any]]
) -> None:
    response = _post(client, [{"target": "192.0.2.10", "login": _login()}])
    assert response.status_code == 202
    scan_id = response.json()["scan_id"]
    assert "host_logins" not in response.text and HOST_PASSWORD not in response.text
    for path in (f"/scans/{scan_id}", "/scans", f"/scans/{scan_id}/report?format=json"):
        assert HOST_PASSWORD not in client.get(path).text, path


@pytest.mark.parametrize(
    ("entries", "targets", "message"),
    [
        (
            [
                {"target": "192.0.2.10", "login": _login()},
                {"target": "192.0.2.10/32", "login": _login()},
            ],
            ["192.0.2.0/24"],
            "more than once",
        ),
        (
            [{"target": "198.51.100.0/24", "login": _login()}],
            ["192.0.2.0/24"],
            "would never be used",
        ),
        (
            [{"target": "192.0.2.10", "login": _login()}],
            ["fw.example.internal"],
            "would never be used",
        ),
        (
            [{"target": "not an address!", "login": _login()}],
            ["192.0.2.0/24"],
            "Invalid IP address",
        ),
        (
            [{"target": "192.0.2.10", "login": {"username": "u", "method": "password"}}],
            ["192.0.2.0/24"],
            "needs a password",
        ),
        (
            [{"target": f"192.0.2.{n}", "login": _login()} for n in range(1, 34)],
            ["192.0.2.0/24"],
            "at most 32",
        ),
    ],
)
def test_invalid_host_logins_are_rejected_without_echoing_secrets(
    client: TestClient,
    launched: list[dict[str, Any]],
    entries: list[dict[str, Any]],
    targets: list[str],
    message: str,
) -> None:
    response = client.post(
        "/scan",
        json={
            "targets": targets,
            "host_logins": entries,
            "login": {"username": "scan", "method": "password", "password": SCAN_PASSWORD},
        },
    )
    assert response.status_code == 422, response.text
    assert message in response.text
    assert launched == []
    assert HOST_PASSWORD not in response.text and SCAN_PASSWORD not in response.text
    assert '"input"' not in response.text


def test_a_host_login_for_a_name_target_must_name_it(
    client: TestClient, launched: list[dict[str, Any]]
) -> None:
    ok = client.post(
        "/scan",
        json={
            "targets": ["fw.example.internal"],
            "host_logins": [{"target": "FW.example.internal.", "login": _login()}],
        },
    )
    assert ok.status_code == 202, ok.text
    assert launched[0]["host_credentials"][0][0] == "fw.example.internal"


def test_a_range_may_cover_or_sit_inside_a_target_or_the_crawl_allowlist(
    client: TestClient, launched: list[dict[str, Any]]
) -> None:
    for target in ("192.0.2.0/28", "192.0.0.0/16", "198.51.100.7"):
        response = client.post(
            "/scan",
            json={
                "targets": ["192.0.2.0/24"],
                "crawl_allowlist": ["198.51.100.0/24"],
                "host_logins": [{"target": target, "login": _login()}],
            },
        )
        assert response.status_code == 202, (target, response.text)


def test_unknown_host_login_fields_are_rejected(client: TestClient) -> None:
    entry = {"target": "192.0.2.10", "login": _login(), "enable": "x"}
    assert _post(client, [entry]).status_code == 422


# -- dashboard ------------------------------------------------------------------------------


def test_the_dialog_can_add_a_login_for_a_host_or_range(client: TestClient) -> None:
    html = client.get("/").text
    section = html.split('id="login-section"', 1)[1].split("</fieldset>", 1)[0]
    assert 'id="host-login-add"' in section and 'id="host-login-list"' in section
    template = section.split('<template id="host-login-template">', 1)[1].split("</template>", 1)[0]
    for cls in ("hl-target", "hl-user", "hl-mode", "hl-password", "hl-key", "hl-passphrase"):
        assert cls in template, cls
    # Secrets are password fields (the key is masked text) and never autofilled.
    assert 'class="hl-password" type="password" autocomplete="new-password"' in template
    assert "secret-text" in template
    js = client.get("/ui/static/dashboard.js").text
    assert "body.host_logins = hostLogins" in js
    # The rows, and every secret typed into them, are dropped when the dialog closes.
    assert '$("host-login-list").textContent = ""' in js
