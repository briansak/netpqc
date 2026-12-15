"""Web app: page routes (/ and /scans/{id}), static assets, report panel, SSE progress."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from importlib import resources
from typing import Any

import pytest
from fastapi.testclient import TestClient

from csa_fleet import FleetSource
from netpqc.db.models import Host, Scan, ScanHost, ScanStatus
from netpqc.db.session import new_session
from netpqc.discovery.methods import DISCOVERY_METHODS
from netpqc.ui.events import (
    MAX_IN_FLIGHT,
    HostProgress,
    ScanProgress,
    format_event,
    load_progress,
    scan_events,
)
from netpqc.ui.pages import AUTHORIZED_USE_WARNING, METHOD_OPTIONS, MORE_METHOD_OPTIONS
from netpqc.ui.routes import DASHBOARD_CSP, STATIC_FILES, prefers_html
from test_html_report import parse

ClientFactory = Callable[..., TestClient]
KEY = "dashboard-key-0123456789"
TARGETS = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
BROWSER = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}


@pytest.fixture()
def secured(make_client: ClientFactory) -> TestClient:
    client = make_client(NETPQC_API_KEYS=KEY)
    client.app.state.snapshot_source = FleetSource()  # type: ignore[attr-defined]
    return client


def _scan(client: TestClient, **headers: str) -> int:
    client.app.state.snapshot_source = FleetSource()  # type: ignore[attr-defined]
    created = client.post(
        "/scan", json={"targets": TARGETS, "eval_standard": "CNSA_2_0"}, headers=headers
    )
    assert created.status_code == 202, created.text
    return int(created.json()["scan_id"])


def parse_sse(body: str) -> list[tuple[str, Any]]:
    """(event, data) pairs; comments and retry lines are returned as ("comment"/"retry", text)."""
    events: list[tuple[str, Any]] = []
    for block in body.split("\n\n"):
        if not block:
            continue
        if block.startswith(":"):
            events.append(("comment", block[1:].strip()))
            continue
        fields = dict(line.split(": ", 1) for line in block.split("\n"))
        if "retry" in fields:
            events.append(("retry", fields["retry"]))
        else:
            events.append((fields["event"], json.loads(fields["data"])))
    return events


def _inputs(page: Any, name: str) -> list[dict[str, str]]:
    return [a for t, a in page.tags if t == "input" and a.get("name") == name]


# -- page routes ------------------------------------------------------------------------------


def _assert_locked_down_shell(response: Any) -> Any:
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["content-security-policy"] == DASHBOARD_CSP
    assert "'unsafe-inline'" not in DASHBOARD_CSP and "frame-ancestors 'none'" in DASHBOARD_CSP
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"
    assert response.text.startswith("<!doctype html>")
    page = parse(response.text)
    # No inline code: scripts and styles come from /ui/static only (script-src 'self').
    assert not page.scripts and not page.styles
    scripts = [a["src"] for t, a in page.tags if t == "script"]
    assert scripts == ["/ui/static/report.js", "/ui/static/dashboard.js"]
    links = {a["rel"]: a["href"] for t, a in page.tags if t == "link"}
    assert links == {"stylesheet": "/ui/static/netpqc.css", "icon": "/ui/static/logo.png"}
    assert 'class="brand-logo" src="/ui/static/logo.png"' in response.text
    assert "astrolabe" not in response.text.lower()
    for tag, attrs in page.tags:
        assert not [k for k in attrs if k.startswith("on")], (tag, attrs)
        assert "style" not in attrs, (tag, attrs)
    ids = page.ids()
    assert len(ids) == len(set(ids))
    # Every icon resolves to the inline sprite.
    uses = {a["href"].removeprefix("#") for t, a in page.tags if t == "use"}
    assert uses and uses <= set(ids)
    return page


def test_dashboard_root_is_public_and_locked_down(secured: TestClient) -> None:
    page = _assert_locked_down_shell(secured.get("/"))
    assert page.find("body")[0]["data-scan-id"] == ""
    assert page.find("title")
    assert "<title>NetPQC</title>" in secured.get("/").text


def test_scan_page_serves_the_dashboard_to_browsers(secured: TestClient) -> None:
    scan_id = _scan(secured, **{"X-API-Key": KEY})
    # Browser navigation: the public page shell, without a key, preselecting the scan.
    response = secured.get(f"/scans/{scan_id}", headers=BROWSER)
    page = _assert_locked_down_shell(response)
    assert response.headers["vary"] == "Accept"
    assert page.find("body")[0]["data-scan-id"] == str(scan_id)
    assert not any(target in response.text for target in TARGETS)
    # Unknown scans get the same shell: the page reveals nothing about which scans exist.
    missing = secured.get("/scans/999", headers=BROWSER)
    assert missing.status_code == 200 and 'data-scan-id="999"' in missing.text
    assert secured.head(f"/scans/{scan_id}", headers=BROWSER).status_code == 200


def test_scan_route_stays_an_authenticated_json_api(secured: TestClient) -> None:
    scan_id = _scan(secured, **{"X-API-Key": KEY})
    for accept in ("*/*", "application/json", "application/json, text/html", "text/html;q=0"):
        response = secured.get(f"/scans/{scan_id}", headers={"Accept": accept})
        assert response.status_code == 401, accept
        assert response.headers["WWW-Authenticate"] == "X-API-Key"
        assert response.headers["vary"] == "Accept"
    response = secured.get(f"/scans/{scan_id}", headers={"X-API-Key": KEY})
    assert response.status_code == 200 and response.headers["vary"] == "Accept"
    assert response.json()["id"] == scan_id and len(response.json()["hosts"]) == 3
    # Only the bare scan path is negotiated; sub-resources and writes are untouched.
    report = secured.get(f"/scans/{scan_id}/report", headers=BROWSER)
    assert report.status_code == 401 and "vary" not in report.headers
    assert secured.delete(f"/scans/{scan_id}", headers=BROWSER).status_code in (401, 405)
    assert secured.get("/scans/abc", headers=BROWSER).status_code in (401, 422)


@pytest.mark.parametrize(
    ("accept", "expected"),
    [
        ("text/html", True),
        ("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", True),
        ("application/xhtml+xml", True),
        ("text/html;q=0.9, application/json;q=0.5", True),
        ("", False),
        ("*/*", False),
        ("application/json", False),
        ("application/json, text/html", False),
        ("text/html;q=0", False),
        ("text/html;q=bogus", False),
        ("TEXT/HTML ; Q=0.4", True),
    ],
)
def test_prefers_html(accept: str, expected: bool) -> None:
    assert prefers_html(accept) is expected


def test_authorized_use_warning_is_only_in_the_new_scan_dialog(client: TestClient) -> None:
    html = client.get("/").text
    page = parse(html)
    # Only New Scan launches scans (hosts pulled from an IPAM join it); Connect IPAM scans
    # nothing, and the landing page carries no permanent banner.
    assert html.count(AUTHORIZED_USE_WARNING) == 1
    assert html.count('class="banner compact" role="note"') == 1
    assert 'class="banner" role="note"' not in html
    assert "read-only credentials" in AUTHORIZED_USE_WARNING
    assert html.index(AUTHORIZED_USE_WARNING) < html.index('id="ipam-dialog"')
    attest = _inputs(page, "authorized")
    assert len(attest) == 1 and "required" in attest[0]


def test_navigation_bar(client: TestClient) -> None:
    page = parse(client.get("/").text)
    assert page.find("select", id="scan-select")
    assert page.find("span", id="live")[0]["data-state"] == "idle"
    assert page.find("button", id="new-scan") and page.find("button", id="ipam-button")
    export = page.find("button", id="export-button")[0]
    assert export["aria-haspopup"] == "menu" and export["aria-controls"] == "export-list"
    menu = page.find("ul", id="export-list")[0]
    assert menu["role"] == "menu" and "hidden" in menu
    formats = [a["data-export"] for t, a in page.tags if "data-export" in a]
    assert formats == ["cbom", "csv", "html", "json"]
    # Core actions are buttons; the rest live in the Settings menu.
    settings = page.find("button", id="settings-button")[0]
    assert settings["aria-haspopup"] == "menu" and settings["aria-controls"] == "settings-list"
    items = [a for t, a in page.tags if t == "button" and a.get("role") == "menuitem"]
    menu_ids = [a["id"] for a in items if "id" in a]
    assert menu_ids == ["ipam-button", "update-button", "api-key-button"]
    assert "hidden" in page.find("ul", id="settings-list")[0]
    # The key dialog submits "save" on Enter (first submit button).
    key_buttons = [a for t, a in page.tags if t == "button" and a.get("value")]
    assert [b["value"] for b in key_buttons] == ["save", "clear", "cancel"]


def test_new_scan_modal_methods(client: TestClient) -> None:
    page = parse(client.get("/").text)
    assert page.find("dialog", id="scan-dialog") and page.find("form", id="manual-form")
    assert page.find("textarea", id="targets", name="targets")
    manual = [a["value"] for a in _inputs(page, "method")]
    primary = [m.key for m in METHOD_OPTIONS]
    assert primary == [
        "tls_probe", "ssh_probe", "ssh", "snmp", "ikev2", "redfish", "model_driven", "lldp_crawl",
    ]  # fmt: skip
    assert "Authenticated SSH" in page.joined_text() and "Authenticated SNMP" in page.joined_text()
    assert manual == [o.value for o in [*METHOD_OPTIONS, *MORE_METHOD_OPTIONS]]
    # "model_driven" is NETCONF plus RESTCONF; together the boxes cover every method.
    assert "netconf,restconf" in manual
    covered = {m for value in manual for m in value.split(",")}
    assert covered == set(DISCOVERY_METHODS)
    checked = [a["value"] for a in _inputs(page, "method") if "checked" in a]
    assert checked == ["tls_probe", "ssh_probe"]
    for name in ("lldp_max_depth", "crawl_allowlist"):
        assert _inputs(page, name), name


def test_device_login_section(client: TestClient) -> None:
    html = client.get("/").text
    page = parse(html)
    section = html.split('id="login-section"', 1)[1].split("</fieldset>", 1)[0]
    assert '<fieldset class="login" id="login-section" hidden>' in html  # shown by script
    assert _section_options(html, 'id="login-mode"') == ["server", "password", "key"]
    for ident in ("login-user", "login-password", "login-passphrase"):
        field = page.find("input", id=ident)[0]
        assert ident == "login-user" or field["type"] == "password"
        assert field["autocomplete"] in ("off", "new-password")
    assert page.find("textarea", id="login-key") and page.find("textarea", id="login-cert")
    assert "never stored" in section
    # The secrets are sent only in the launch request, then cleared.
    js = client.get("/ui/static/dashboard.js").text
    assert "body.login = login" in js and "clearLogin" in js


def test_snmp_login_section(client: TestClient) -> None:
    html = client.get("/").text
    page = parse(html)
    section = html.split('id="snmp-section"', 1)[1].split("</fieldset>", 1)[0]
    assert '<fieldset class="login" id="snmp-section" hidden>' in html  # shown by script
    assert _section_options(html, 'id="snmp-mode"') == ["server", "2c", "3"]
    assert _section_options(html, 'id="snmp-auth-protocol"') == ["sha", "sha256"]
    for ident in ("snmp-community", "snmp-auth-key", "snmp-priv-key"):
        field = page.find("input", id=ident)[0]
        assert field["type"] == "password" and field["autocomplete"] == "new-password", ident
    assert "cleartext" in section and "never stored" in section
    js = client.get("/ui/static/dashboard.js").text
    assert "body.snmp = snmp" in js and '"snmp-community"' in js


def test_connect_ipam_dialog(client: TestClient) -> None:
    html = client.get("/").text
    page = parse(html)
    assert page.find("dialog", id="ipam-dialog") and page.find("form", id="ipam-form")
    assert "Connect IPAM" in page.joined_text()
    # The old "Sync IPAM" launcher is gone: hosts are pulled while setting up a scan.
    assert "Sync IPAM" not in html and 'id="sync-ipam"' not in html
    assert _section_options(html, 'id="ipam-kind"') == ["netbox", "nautobot"]
    url, token = _inputs(page, "url")[0], _inputs(page, "token")[0]
    assert url["id"] == "ipam-url" and "required" in url
    # The token is a password field that browsers must not autofill or save.
    assert token["type"] == "password" and token["autocomplete"] == "new-password"
    assert "checked" in _inputs(page, "verify_tls")[0]
    assert "checked" not in _inputs(page, "allow_http")[0]
    assert "read-only" in page.joined_text() and "memory only" in page.joined_text()


def test_new_scan_dialog_pulls_hosts_from_ipam(client: TestClient) -> None:
    html = client.get("/").text
    page = parse(html)
    # The pull section lives in the New Scan form, before the discovery methods.
    manual = html.split('id="manual-form"', 1)[1].split("</dialog>", 1)[0]
    assert 'id="pull-section"' in manual and manual.index("pull-section") < manual.index(
        "Discovery methods"
    )
    assert _section_options(html, 'id="ipam-filter-kind"') == [
        "site", "role", "tag", "tenant", "platform"
    ]  # fmt: skip
    for name in ("auto_methods", "prefer_oob", "include_oob_targets"):
        assert _inputs(page, name), name
    assert "checked" in _inputs(page, "auto_methods")[0]
    # Hidden until the dashboard sees a connected IPAM; offers to connect one otherwise.
    assert "hidden" in page.find("div", id="pull-on")[0]
    assert page.find("button", id="pull-connect") and page.find("button", id="pull-hosts")
    assert "No IPAM is connected" in page.joined_text()
    # One method list serves the scan, so the old IPAM-only copy is gone.
    assert not _inputs(page, "ipam-method")


def _section_options(html: str, marker: str) -> list[str]:
    block = html.split(marker, 1)[1].split("</select>", 1)[0]
    return [part.split('"', 1)[0] for part in block.split('<option value="')[1:]]


def test_live_progress_card(client: TestClient) -> None:
    page = parse(client.get("/").text)
    card = page.find("section", id="progress-card")[0]
    assert "hidden" in card
    for ident in ("progress-phase", "progress-wave", "progress-reached", "progress-methods",
                  "progress-inflight", "progress-events", "progress-activity",
                  "progress-recent"):  # fmt: skip
        assert ident in page.ids(), ident
    assert page.find("progress", id="progress-bar")


def test_dashboard_contains_no_scan_data(client: TestClient) -> None:
    scan_id = _scan(client)
    for path in ("/", f"/scans/{scan_id}"):
        html = client.get(path, headers=BROWSER).text
        assert not any(target in html for target in TARGETS), path
        assert "edge-1" not in html


# -- static assets ----------------------------------------------------------------------------


def test_static_assets_are_allowlisted(client: TestClient) -> None:
    assert set(STATIC_FILES) == {"netpqc.css", "report.js", "dashboard.js", "logo.png"}
    for name, media_type in STATIC_FILES.items():
        response = client.get(f"/ui/static/{name}")
        assert response.status_code == 200, name
        assert response.headers["content-type"] == media_type
        assert response.headers["x-content-type-options"] == "nosniff"
        packaged = resources.files("netpqc.ui").joinpath("static", name).read_bytes()
        assert response.content == packaged
    for name in ("evil.js", "..%2F..%2Fapi%2Fmain.py", "%2e%2e%2fpages.py", "NETPQC.CSS"):
        assert client.get(f"/ui/static/{name}").status_code == 404, name
    assert client.get("/ui/static/astrolabe.css").status_code == 404


def test_logo_is_a_png_used_by_the_dashboard(client: TestClient) -> None:
    logo = client.get("/ui/static/logo.png")
    assert logo.content.startswith(b"\x89PNG\r\n\x1a\n")
    page = client.get("/").text
    assert page.count('src="/ui/static/logo.png"') == 2  # header brand and empty state
    assert "brand-badge" not in page and 'data-icon="logo"' not in page


def test_templates_are_packaged() -> None:
    templates = resources.files("netpqc.ui").joinpath("templates")
    names = {p.name for p in templates.iterdir()}
    assert {"dashboard.html", "report.html", "report_body.html", "_drilldown.html"} <= names


def test_scripts_avoid_dynamic_code() -> None:
    for name in ("report.js", "dashboard.js"):
        source = resources.files("netpqc.ui").joinpath("static", name).read_text("utf-8")
        for banned in (
            "eval(",
            "new Function",
            "document.write",
            "outerHTML",
            "insertAdjacentHTML",
        ):
            assert banned not in source, (name, banned)
    dashboard = resources.files("netpqc.ui").joinpath("static", "dashboard.js").read_text("utf-8")
    # The only HTML insertion is the server-rendered (escaped) report panel.
    assert dashboard.count("innerHTML") == 1
    assert "sessionStorage" in dashboard and "localStorage" not in dashboard
    assert "/scans/" in dashboard and "history.pushState" in dashboard


# -- report panel -----------------------------------------------------------------------------


def test_panel_requires_a_key(secured: TestClient) -> None:
    scan_id = _scan(secured, **{"X-API-Key": KEY})
    for headers in ({}, {"X-API-Key": "wrong-key-wrong-key"}):
        response = secured.get(f"/ui/scans/{scan_id}/panel", headers=headers)
        assert response.status_code == 401
        assert response.headers["WWW-Authenticate"] == "X-API-Key"
    response = secured.get(f"/ui/scans/{scan_id}/panel", headers={"X-API-Key": KEY})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["cache-control"] == "no-store"
    page = parse(response.text)
    assert not page.scripts and not page.styles
    assert len(page.with_class("tbody", "host")) == 3
    assert len(page.with_class("article", "kpi")) == 5
    assert page.find("section", **{"class": "report", "data-scan-id": str(scan_id)})
    assert secured.get("/ui/scans/999/panel", headers={"X-API-Key": KEY}).status_code == 404


# -- SSE --------------------------------------------------------------------------------------


def test_events_require_a_key(secured: TestClient) -> None:
    scan_id = _scan(secured, **{"X-API-Key": KEY})
    for headers in ({}, {"X-API-Key": "wrong-key-wrong-key"}):
        response = secured.get(f"/scans/{scan_id}/events", headers=headers)
        assert response.status_code == 401
    assert secured.get("/scans/999/events", headers={"X-API-Key": KEY}).status_code == 404
    spec = secured.get("/openapi.json").json()
    assert "security" in spec["paths"]["/scans/{scan_id}/events"]["get"]
    assert "/" not in spec["paths"] and "/ui/static/{name}" not in spec["paths"]


def test_events_of_a_finished_scan(client: TestClient) -> None:
    scan_id = _scan(client)
    response = client.get(f"/scans/{scan_id}/events")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert response.headers["cache-control"] == "no-cache"
    assert response.headers["x-accel-buffering"] == "no"
    events = parse_sse(response.text)
    assert events[0] == ("retry", "3000")
    kinds = [kind for kind, _ in events[1:]]
    assert kinds == ["progress", "host", "host", "host", "done"]
    progress = events[1][1]
    assert progress["scan_id"] == scan_id and progress["status"] == "completed"
    assert progress["host_count"] == progress["hosts_evaluated"] == progress["hosts_reached"] == 3
    assert progress["phase"] == "completed" and progress["wave"] == 0
    assert progress["in_flight"] == [] and progress["methods_in_flight"] == []
    hosts = {data["address"]: data for kind, data in events if kind == "host"}
    assert set(hosts) == set(TARGETS)
    assert hosts["10.0.0.2"]["requires_isolation"] is True
    assert hosts["10.0.0.2"]["tnfl_exposure"] in ("high", "legacy_cnsa1")
    assert hosts["10.0.0.1"]["tier_class"].startswith("t-")
    assert events[-1] == ("done", {"status": "completed", "error": None})


@pytest.fixture()
def pending_scan(client: TestClient) -> Iterator[int]:
    with new_session() as db:
        scan = Scan(targets=["192.0.2.10"], status=ScanStatus.PENDING)
        scan.scan_hosts.append(ScanHost(host=Host(address="192.0.2.10")))
        db.add(scan)
        db.commit()
        yield scan.id


def test_stream_of_a_pending_scan_times_out(client: TestClient, pending_scan: int) -> None:
    client.app.state.sse_poll_seconds = 0  # type: ignore[attr-defined]
    client.app.state.sse_max_seconds = 0  # type: ignore[attr-defined]
    events = parse_sse(client.get(f"/scans/{pending_scan}/events").text)
    assert [kind for kind, _ in events] == ["retry", "progress", "timeout"]
    progress = events[1][1]
    assert progress["status"] == "pending" and progress["hosts_evaluated"] == 0
    assert progress["phase"] == "queued" and progress["in_flight"] == []


def _crawl_scan(net: int, evaluated_seeds: int, *, status: ScanStatus = ScanStatus.RUNNING) -> int:
    """Two seeds (wave 0) plus 20 LLDP neighbors (wave 1); ``net`` keeps addresses unique."""
    now = datetime.now(UTC)
    with new_session() as db:
        scan = Scan(
            targets=[f"10.{net}.0.0/31"],
            status=status,
            discovery_methods=["ssh_probe", "lldp_crawl"],
        )
        for index in range(2):
            scan.scan_hosts.append(
                ScanHost(
                    host=Host(address=f"10.{net}.0.{index}"),
                    depth=0,
                    evaluated_at=now if index < evaluated_seeds else None,
                )
            )
        for index in range(20):
            scan.scan_hosts.append(
                ScanHost(
                    host=Host(address=f"10.{net}.1.{index}"),
                    depth=1,
                    discovery_methods=["tls_probe", "netconf"],
                )
            )
        db.add(scan)
        db.commit()
        return scan.id


def test_progress_reports_the_current_wave(client: TestClient) -> None:
    collecting = load_progress(new_session, _crawl_scan(1, 0))
    assert collecting is not None
    assert (collecting.wave, collecting.phase, collecting.hosts_reached) == (0, "collecting", 0)
    assert collecting.in_flight == ["10.1.0.0", "10.1.0.1"]
    assert collecting.methods_in_flight == ["lldp_crawl", "ssh_probe"]

    evaluating = load_progress(new_session, _crawl_scan(2, 1))
    assert evaluating is not None
    assert (evaluating.wave, evaluating.phase, evaluating.hosts_reached) == (0, "evaluating", 1)
    assert evaluating.in_flight == ["10.2.0.1"]

    next_wave = load_progress(new_session, _crawl_scan(3, 2))
    assert next_wave is not None
    assert (next_wave.wave, next_wave.phase, next_wave.hosts_reached) == (1, "collecting", 2)
    assert next_wave.in_flight_count == 20 and len(next_wave.in_flight) == MAX_IN_FLIGHT
    assert next_wave.methods_in_flight == ["netconf", "tls_probe"]

    done = load_progress(new_session, _crawl_scan(4, 2, status=ScanStatus.FAILED))
    assert done is not None and done.phase == "failed"
    assert done.in_flight == [] and done.in_flight_count == 0


def _progress(status: ScanStatus, *addresses: str, failed: int = 0) -> ScanProgress:
    hosts = [
        HostProgress(address=a, hostname=None, cnsa_status=None, tier_label="Unknown",
                     tier_class="t-unknown")
        for a in addresses
    ]  # fmt: skip
    return ScanProgress(
        scan_id=7,
        status=status,
        host_count=3,
        hosts_evaluated=len(addresses),
        hosts_failed=failed,
        started_at=None,
        finished_at=None,
        hosts_reached=len(addresses),
        hosts=hosts,
    )


async def _collect(stream: Any) -> list[str]:
    return [frame async for frame in stream]


def test_generator_streams_new_hosts_once() -> None:
    states = iter(
        [
            _progress(ScanStatus.PENDING),
            _progress(ScanStatus.RUNNING, "10.0.0.1"),
            _progress(ScanStatus.RUNNING, "10.0.0.1"),  # unchanged: nothing sent
            _progress(ScanStatus.RUNNING, "10.0.0.1", "10.0.0.2"),
            _progress(ScanStatus.COMPLETED, "10.0.0.1", "10.0.0.2", "10.0.0.3", failed=1),
        ]
    )
    frames = asyncio.run(_collect(scan_events(lambda: next(states), poll_seconds=0)))
    events = parse_sse("".join(frames))
    assert [kind for kind, _ in events] == [
        "retry", "progress", "progress", "host", "progress", "host", "progress", "host", "done",
    ]  # fmt: skip
    hosts = [data["address"] for kind, data in events if kind == "host"]
    assert hosts == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert [d["status"] for k, d in events if k == "progress"] == [
        "pending", "running", "running", "completed",
    ]  # fmt: skip
    assert "id: 2\n" in frames[4]  # progress ids follow hosts_evaluated


def test_generator_sends_progress_when_the_wave_moves() -> None:
    first = _progress(ScanStatus.RUNNING)
    moved = first.model_copy(update={"wave": 1, "in_flight": ["198.51.100.1"]})
    states = iter([first, first, moved, _progress(ScanStatus.COMPLETED)])
    stream = scan_events(lambda: next(states), poll_seconds=0)
    events = parse_sse("".join(asyncio.run(_collect(stream))))
    waves = [d["wave"] for k, d in events if k == "progress"]
    assert waves == [0, 1, 0]


def test_generator_heartbeat_and_timeout() -> None:
    ticks = iter(range(0, 1000, 10))
    stream = scan_events(
        lambda: _progress(ScanStatus.RUNNING),
        poll_seconds=0,
        max_seconds=45,
        heartbeat_seconds=15,
        clock=lambda: float(next(ticks)),
    )
    events = parse_sse("".join(asyncio.run(_collect(stream))))
    kinds = [kind for kind, _ in events]
    assert kinds[:2] == ["retry", "progress"]
    assert kinds.count("comment") >= 1 and ("comment", "keep-alive") in events
    assert kinds[-1] == "timeout" and events[-1][1] == {"after_seconds": 45}


def test_generator_reports_a_missing_scan() -> None:
    events = parse_sse("".join(asyncio.run(_collect(scan_events(lambda: None)))))
    assert events[1:] == [("error", {"detail": "Scan not found"})]


def test_event_data_is_one_line() -> None:
    frame = format_event("host", {"hostname": "evil\n\nevent: done\ndata: {}"})
    assert frame.count("\n\n") == 1 and frame.endswith("\n\n")
    assert frame.splitlines()[0] == "event: host"
    assert json.loads(frame.splitlines()[1][6:]) == {"hostname": "evil\n\nevent: done\ndata: {}"}
