"""Standalone HTML report: offline file, CSP, escaping, KPI cards, matrix, drill-down."""

from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Iterator
from html import escape
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from csa_fleet import FLEET, IOS_XE, LEGACY_SWITCH, FleetSource, legacy_host
from netpqc.api.report import host_telemetry
from netpqc.api.schemas import ScanReport
from netpqc.cli import main
from netpqc.collectors.cisco import parse_software_authenticity
from netpqc.core.observations import IkeProbeResult, IkeProposal
from netpqc.db import session as db_session
from netpqc.db.models import CnsaTier, MatrixPillar
from netpqc.evaluators import HostSnapshot
from netpqc.reports import render_report_fragment, render_report_html
from netpqc.reports.html import PILLAR_COLUMNS, csp_hash, static_asset, tier_presentation
from netpqc.ui.icons import ICONS, icon, icon_sprite
from netpqc.ui.templating import static_data_uri
from test_software_signatures import CATALYST_9200CX

TARGETS = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
HOSTILE_NAME = '<script>alert("x")</script>=HYPERLINK("http://evil")'
HOSTILE_ERROR = '<img src=x onerror="alert(1)">'
COLUMN_TITLES = [
    "Device / Host",
    "CNSA Approval",
    "SSH Key Exchange",
    "HTTPS Key Exchange",
    "IPsec / IKE",
    "Host Key Size",
    "Certificate Key Size",
]


class HostileSource(FleetSource):
    """The CSA fleet plus a host with a hostile hostname and one that fails."""

    def collect(self, address: str, vendor: str | None) -> HostSnapshot:
        if address == "10.0.0.4":
            snapshot = legacy_host()
            platform = LEGACY_SWITCH.model_copy(update={"hostname": HOSTILE_NAME})
            return snapshot.model_copy(update={"platform": platform})
        if address == "10.0.0.5":
            raise RuntimeError(HOSTILE_ERROR)
        return FLEET[address]()


class Page(HTMLParser):
    """Collects the structure the tests check."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str]]] = []
        self.scripts: list[str] = []
        self.styles: list[str] = []
        self.text: list[str] = []
        self._raw: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, {k: v or "" for k, v in attrs}))
        if tag in ("script", "style"):
            self._raw = tag

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, {k: v or "" for k, v in attrs}))

    def handle_endtag(self, tag: str) -> None:
        if tag == self._raw:
            self._raw = None

    def handle_data(self, data: str) -> None:
        if self._raw == "script":
            self.scripts.append(data)
        elif self._raw == "style":
            self.styles.append(data)
        else:
            self.text.append(data)

    def find(self, tag: str, **attrs: str) -> list[dict[str, str]]:
        return [
            a
            for t, a in self.tags
            if t == tag and all(a.get(k.replace("_", "-")) == v for k, v in attrs.items())
        ]

    def with_class(self, tag: str, name: str) -> list[dict[str, str]]:
        return [a for t, a in self.tags if t == tag and name in a.get("class", "").split()]

    def ids(self) -> list[str]:
        return [a["id"] for _, a in self.tags if "id" in a]

    def joined_text(self) -> str:
        return " ".join(" ".join(self.text).split())


def parse(html: str) -> Page:
    page = Page()
    page.feed(html)
    page.close()
    return page


def _scan(client: TestClient, targets: list[str] = TARGETS, **body: Any) -> int:
    client.app.state.snapshot_source = HostileSource()  # type: ignore[attr-defined]
    created = client.post("/scan", json={"targets": targets, **body})
    assert created.status_code == 202, created.text
    return int(created.json()["scan_id"])


@pytest.fixture()
def fleet(client: TestClient) -> tuple[int, ScanReport, str]:
    scan_id = _scan(client, eval_standard="CNSA_2_0")
    report = ScanReport.model_validate(client.get(f"/scans/{scan_id}/report").json())
    response = client.get(f"/scans/{scan_id}/report", params={"format": "html"})
    assert response.status_code == 200
    return scan_id, report, response.text


def _section(html: str, start: str, end: str) -> str:
    return html.split(start, 1)[1].split(end, 1)[0]


def _host_group(html: str, address: str) -> str:
    """The matrix row and drill-down of one host (they contain nested tables)."""
    groups = html.split('<tbody class="host"')[1:]
    return next(g for g in groups if g.startswith(f' data-address="{address}" '))


def _card(html: str, name: str) -> str:
    return _section(html, f'<article class="card kpi kpi-{name}', "</article>")


def test_api_serves_a_self_contained_document(client: TestClient) -> None:
    scan_id = _scan(client, eval_standard="CNSA_2_0")
    response = client.get(f"/scans/{scan_id}/report", params={"format": "html"})
    assert response.status_code == 200
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    assert response.headers["content-disposition"] == (
        f'attachment; filename="netpqc-scan-{scan_id}.html"'
    )
    assert response.headers["x-content-type-options"] == "nosniff"
    page = parse(response.text)
    policy = response.headers["content-security-policy"]
    # The same policy travels inside the file, for when it is opened from disk.
    assert page.find("meta", http_equiv="Content-Security-Policy")[0]["content"] == policy
    assert "default-src 'none'" in policy and "unsafe-inline" not in policy
    assert "base-uri 'none'" in policy and "form-action 'none'" in policy
    # Exactly one inline style and script, allowed by hash; nothing is loaded from elsewhere.
    assert len(page.styles) == 1 and len(page.scripts) == 1
    assert f"style-src {csp_hash(page.styles[0])};" in policy
    assert f"script-src {csp_hash(page.scripts[0])};" in policy
    assert page.styles[0] == static_asset("netpqc.css")
    assert page.scripts[0] == static_asset("report.js")
    # The logo is inlined as a PNG data URI: the favicon and the header image.
    logo = static_data_uri("logo.png", "image/png")
    assert [a["href"] for t, a in page.tags if t == "link"] == [logo]
    assert [a["src"] for t, a in page.tags if t == "img"] == [logo]
    assert not [a for t, a in page.tags if t == "script" and "src" in a]
    assert not re.search(r"""(?:src|href)=["']?(?:https?:)?//""", response.text)
    assert page.find("html")[0]["lang"] == "en"
    # Every icon is a reference into the inline sprite.
    uses = {a["href"] for t, a in page.tags if t == "use"}
    assert uses and all(href.removeprefix("#") in page.ids() for href in uses)
    assert page.find("title")
    assert f"<title>NetPQC — scan #{scan_id} report</title>" in response.text
    assert "astrolabe" not in response.text.lower()


def test_embedded_styling() -> None:
    css = static_asset("netpqc.css")
    # Slate palette, monospace stack for technical values, glowing tier badges.
    assert "#020617" in css and "#0f172a" in css and "#1e293b" in css and "#334155" in css
    assert '"JetBrains Mono", "Fira Code"' in css
    for slug in ("compliant", "transition", "legacy", "exposed", "na", "none"):
        assert f".badge.t-{slug}" in css
    assert "box-shadow" in css.split(".badge.t-compliant", 1)[1].split("}", 1)[0]
    # Print stylesheet for PDF export and executive briefings.
    print_css = css.split("@media print", 1)[1]
    assert "@page" in css and "#fff" in print_css
    assert ".appbar" in print_css and ".toolbar" in print_css


def test_csp_hash_format() -> None:
    expected = base64.b64encode(hashlib.sha256(b"body{}").digest()).decode()
    assert csp_hash("body{}") == f"'sha256-{expected}'"


def test_device_data_is_escaped(client: TestClient) -> None:
    scan_id = _scan(client, targets=[*TARGETS, "10.0.0.4", "10.0.0.5"])
    html = client.get(f"/scans/{scan_id}/report", params={"format": "html"}).text
    assert HOSTILE_NAME not in html and HOSTILE_ERROR not in html
    assert "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=&#34;alert(1)&#34;&gt;" in html
    page = parse(html)
    assert len(page.scripts) == 1  # only the report's own script
    # The only image is the inlined logo; device data never reaches an img.
    assert [a["src"] for t, a in page.tags if t == "img"] == [
        static_data_uri("logo.png", "image/png")
    ]
    # CSP compatibility: no event handler or style attributes anywhere.
    for tag, attrs in page.tags:
        assert not [k for k in attrs if k.startswith("on")], (tag, attrs)
        assert "style" not in attrs, (tag, attrs)
    text = " ".join(page.text)
    assert HOSTILE_NAME in text and HOSTILE_ERROR in text  # shown verbatim as text
    # The failed host is still a matrix row, marked with its error.
    hosts = page.with_class("tbody", "host")
    assert len(hosts) == 5
    assert page.find("svg", role="img", aria_label="Host error")


def test_kpi_cards(fleet: tuple[int, ScanReport, str]) -> None:
    _, report, html = fleet
    summary = report.summary
    page = parse(html)
    cards = page.with_class("article", "kpi")
    assert len(cards) == 5
    titles = [t for t in page.text if t.strip()]
    for title in (
        "Fleet CNSA 2.0 Posture",
        "Fleet Cipher Support",
        "HNDL Risk Vector",
        "TNFL Risk Vector",
        "Immediate Isolation Candidates",
    ):
        assert any(title in t for t in titles), title
    # Gauge: one arc segment per non-empty share; the shares add up to the whole arc.
    segments = parse(_section(html, 'aria-labelledby="s1-posture"', "</article>")).with_class(
        "path", "gauge-seg"
    )
    cnsa = summary.matrix[MatrixPillar.CNSA_APPROVAL]
    assert len(segments) == len({tier_presentation(t)[1] for t, n in cnsa.items() if n})
    shares = [float(s["stroke-dasharray"].split()[0]) for s in segments]
    assert sum(shares) == pytest.approx(100.0, abs=0.1)
    assert all(s["pathlength"] == "100" for s in segments)
    gauge = page.with_class("svg", "gauge")[0]
    assert gauge["role"] == "img" and gauge["aria-labelledby"].endswith("-gauge-t")
    compliant = cnsa.get(CnsaTier.COMPLIANT, 0)
    assert f">{round(100 * compliant / summary.host_count)}%</text>" in html
    # HNDL / TNFL: endpoint counts and share of the fleet.
    hndl = _card(html, "hndl")
    tnfl = _card(html, "tnfl")
    assert f'<span class="mono">{summary.hndl_exposed_hosts_count}</span>' in hndl
    assert f'<span class="mono">{summary.tnfl_exposed_hosts_count}</span>' in tnfl
    assert f"of {summary.host_count} identified hosts" in hndl
    assert "SSH Key Exchange" in hndl and "Certificate Key Size" in tnfl
    assert summary.hndl_exposed_hosts_count >= 1 and summary.tnfl_exposed_hosts_count >= 1
    # Isolation: the high-contrast alert card lists the legacy switch (NSA CSA Action 6).
    isolation = _card(html, "isolation")
    assert summary.containment_candidates_count == 1
    assert "is-alert" in isolation.split('"', 1)[0]
    assert "Action 6" in isolation and "10.0.0.2" in isolation and "10.0.0.1" not in isolation


def test_matrix_has_every_host_and_pillar(fleet: tuple[int, ScanReport, str]) -> None:
    scan_id, report, html = fleet
    page = parse(html)
    groups = page.with_class("tbody", "host")
    assert len(groups) == len(report.hosts) == 3
    ids = page.ids()
    assert len(ids) == len(set(ids)), "element ids must be unique"
    table = page.find("table", id=f"s{scan_id}-matrix")[0]
    assert "data-sortable" in table
    headers = _section(html, f'id="s{scan_id}-matrix"', "</thead>")
    assert re.findall(r'class="sort" data-sort-index="\d">([^<]+)<', headers) == COLUMN_TITLES
    for group in groups:
        for pillar, _ in PILLAR_COLUMNS:
            assert f"data-status-{pillar.value}" in group
    by_host = {a["data-search"].split()[0]: a for a in groups}
    assert by_host["10.0.0.1"]["data-status-ike_kex"] == "compliant"
    assert by_host["10.0.0.2"]["data-status-ssh_kex"] in ("legacy", "exposed")
    assert by_host["10.0.0.2"]["data-isolation"] == "1"
    assert by_host["10.0.0.1"]["data-isolation"] == "0"
    # Search covers address, hostname, vendor and algorithms.
    assert "access-sw" in by_host["10.0.0.2"]["data-search"]
    assert "mlkem768x25519-sha256" in by_host["10.0.0.1"]["data-search"].lower()
    # Heatmap cells: one button per pillar with symbol, tier and the deciding algorithm,
    # opening a section of the host's drill-down. IKE is "Not probed" where no probe ran.
    cells = page.with_class("button", "heat")
    assert len(cells) == len(report.hosts) * len(PILLAR_COLUMNS)
    assert all(c["data-open"] in ids for c in cells)
    hybrid = parse(_host_group(html, "10.0.0.1").split('class="host-detail"', 1)[0])
    https = hybrid.with_class("button", "heat")[2]
    assert https["class"] == "heat t-transition" and https["data-open"].endswith("-https_kex")
    assert "X25519MLKEM768 — Transition" in https["title"]
    assert "◐ Transition X25519MLKEM768" in hybrid.joined_text()
    assert "Not probed" in html


def test_toolbar_filters_and_pills(fleet: tuple[int, ScanReport, str]) -> None:
    scan_id, _, html = fleet
    page = parse(html)
    toolbar = page.find("div", **{"class": "toolbar", "data-filter-for": f"s{scan_id}-matrix"})
    assert toolbar
    assert page.find("input", type="search")[0].get("data-filter-text") == ""
    pills = {a["data-filter-status"]: a for a in page.with_class("button", "pill")}
    assert list(pills) == ["", "compliant", "transition", "exposed", "isolation"]
    assert pills[""]["aria-pressed"] == "true"
    assert all(p["aria-pressed"] == "false" for k, p in pills.items() if k)
    labels = re.findall(r'data-filter-status="[^"]*" aria-pressed="\w+">([^<]+?) <', html)
    assert labels == ["All", "Compliant", "Transition", "Exposed", "Isolation Needed"]
    counts = re.findall(r"data-pill-count>(\d+)<", html)
    assert counts[0] == "3" and counts[-1] == "1"  # all hosts; one isolation candidate
    options = re.findall(
        r'<option value="(\w+)">', _section(html, "data-filter-pillar", "</select>")
    )
    assert options == [p.value for p, _ in PILLAR_COLUMNS]
    assert page.find("button", data_expand_all="")


def test_rows_expand_to_drilldown(fleet: tuple[int, ScanReport, str]) -> None:
    _, report, html = fleet
    page = parse(html)
    toggles = page.find("button", **{"class": "expand"})
    assert len(toggles) == 3
    for toggle in toggles:
        # Rendered open so the report is complete without JavaScript; report.js collapses.
        assert toggle["aria-expanded"] == "true"
        target = page.find("tr", id=toggle["aria-controls"])
        assert target and "hidden" not in target[0]
    legacy = _host_group(html, "10.0.0.2")
    hybrid = _host_group(html, "10.0.0.1")
    # Host header, threat vectors, remediation plan with the isolation directive first.
    assert "HNDL exposed" in legacy and "Isolate (CSA Action 6)" in legacy
    assert "Remediation plan" in legacy and "How each pillar was rated" in legacy
    plan = _section(legacy, 'class="steps"', "</ol>")
    first = plan.split("</li>", 1)[0]
    assert "Isolat" in first and "Action 6" in plan
    # Protocol cards: banner, offered KEX in server order, certificate key and SANs.
    assert "SSH-1.99-Cisco-1.25" in legacy and "diffie-hellman-group14-sha1" in legacy
    assert "ssh-rsa 1024-bit" in legacy and "RSA-2048" in legacy
    assert "mlkem768x25519-sha256" in hybrid and "TLS_AES_256_GCM_SHA384" in hybrid
    assert "IKE · udp/500" in hybrid and "mlkem1024" in hybrid and "aes256gcm16" in hybrid
    assert "EC secp384r1" in hybrid and "Certificates" in hybrid
    # Findings with evidence, threat vector chips, CSA actions and remediation.
    legacy_host = next(h for h in report.hosts if h.address == "10.0.0.2")
    for finding in legacy_host.findings:
        assert escape(finding.title, quote=False) in legacy
        if finding.csa_action_reference:
            assert f"<td>{escape(finding.csa_action_reference)}</td>" in legacy
    assert any(f.csa_action_reference for f in legacy_host.findings)
    assert "chip-hndl" in legacy and "chip-tnfl" in legacy
    assert "<summary>Raw evidence</summary>" in legacy


def test_fragment_has_no_document_chrome(fleet: tuple[int, ScanReport, str]) -> None:
    scan_id, report, _ = fleet
    fragment = render_report_fragment(report)
    page = parse(fragment)
    assert not page.scripts and not page.styles and not page.find("html")
    assert page.find("section", **{"class": "report", "data-scan-id": str(scan_id)})
    assert len(page.with_class("tbody", "host")) == 3
    assert "Print / PDF" not in fragment


def test_long_evidence_is_truncated(fleet: tuple[int, ScanReport, str]) -> None:
    _, report, _ = fleet
    finding = report.hosts[0].findings[0].model_copy(update={"evidence": {"blob": "A" * 20000}})
    host = report.hosts[0].model_copy(update={"findings": [finding]})
    html = render_report_html(report.model_copy(update={"hosts": [host]})).html
    assert "truncated; see the JSON report" in html
    assert "A" * 5000 not in html


def test_empty_scan_renders(fleet: tuple[int, ScanReport, str]) -> None:
    _, report, _ = fleet
    empty = report.model_copy(update={"hosts": []})
    page = parse(render_report_html(empty).html)
    assert "No hosts." in page.joined_text()


def test_tier_presentation() -> None:
    assert tier_presentation("COMPLIANT_CNSA2") == ("Compliant", "t-compliant")
    assert tier_presentation("TRANSITION_HYBRID_OR_MIXED") == ("Transition", "t-transition")
    assert tier_presentation("LEGACY_CNSA1") == ("Legacy", "t-legacy")
    assert tier_presentation("EXPOSED_NON_APPROVED") == ("Exposed", "t-exposed")
    assert tier_presentation(None) == ("Not evaluated", "t-none")


def test_icons() -> None:
    assert 'aria-hidden="true"' in icon("lock")
    assert 'role="img" aria-label="Locked &amp; safe"' in icon("lock", "Locked & safe")
    with pytest.raises(KeyError):
        icon("nope")
    assert set(ICONS) >= {"shield", "alert", "lock", "server", "search", "play"}
    sprite = icon_sprite()
    assert all(f'<symbol id="i-{name}"' in sprite for name in ICONS)


def test_json_report_carries_pillar_details_and_telemetry(
    fleet: tuple[int, ScanReport, str],
) -> None:
    _, report, _ = fleet
    hybrid = next(h for h in report.hosts if h.address == "10.0.0.1")
    assert set(hybrid.pillar_details) >= {p for p, _ in PILLAR_COLUMNS}
    ssh = hybrid.pillar_details[MatrixPillar.SSH_KEX]
    assert ssh.tier is hybrid.matrix_pillars[MatrixPillar.SSH_KEX]
    assert ssh.assessments and ssh.source
    telemetry = hybrid.telemetry
    assert telemetry is not None and telemetry.ssh is not None and telemetry.ike is not None
    assert telemetry.ssh.kex_algorithms[0] == "mlkem768x25519-sha256"
    [key] = telemetry.ssh.host_keys
    assert key.description == "ecdsa-sha2-nistp384 384-bit nistp384"
    assert telemetry.tls[0].groups == ["X25519MLKEM768", "secp384r1"]
    cert = telemetry.tls[0].certificate
    assert cert is not None and cert.public_key == "EC secp384r1"
    assert telemetry.ike.accepted_groups == ["ecp384"]
    assert telemetry.ike.additional_key_exchanges == ["mlkem1024"]
    assert telemetry.ike.additional_key_exchange_required is True
    ikev1 = next(h for h in report.hosts if h.address == "10.0.0.3")
    assert ikev1.telemetry is not None and ikev1.telemetry.ssh is None


def test_ike_telemetry_summarizes_the_selected_proposal() -> None:
    probe = IkeProbeResult(
        port=500,
        ike_version="2.0",
        selected=IkeProposal(
            encryption="aes256gcm16",
            prf="prfsha384",
            key_exchange="ecp384",
            additional_key_exchanges=["mlkem1024", "none"],
        ),
    )
    telemetry = host_telemetry(HostSnapshot(platform=IOS_XE, ike_probe=probe))
    assert telemetry is not None and telemetry.ike is not None
    assert telemetry.ike.selected == "aes256gcm16 / prfsha384 / ecp384 + mlkem1024"
    assert host_telemetry(HostSnapshot(platform=IOS_XE)) is None


@pytest.fixture()
def cli_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv("NETPQC_DATABASE_URL", f"sqlite:///{tmp_path / 'cli.db'}")
    db_session.get_engine.cache_clear()
    db_session._session_factory.cache_clear()
    yield tmp_path
    db_session.get_engine.cache_clear()
    db_session._session_factory.cache_clear()


def test_cli_scan_and_report_html(cli_db: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["scan", *TARGETS, "--format", "html"], source=FleetSource())
    out, err = capsys.readouterr()
    assert code == 0 and "authorized" in err
    assert out.startswith("<!doctype html>") and "Scan #1" in parse(out).joined_text()
    output = cli_db / "report.html"
    assert main(["report", "1", "--format", "html", "-o", str(output)]) == 0
    written = output.read_text()
    page = parse(written)
    assert len(page.with_class("tbody", "host")) == 3
    policy = page.find("meta", http_equiv="Content-Security-Policy")[0]["content"]
    assert csp_hash(page.scripts[0]) in policy


class _SilentSource(FleetSource):
    """Two hosts answer; the rest return nothing, like addresses nothing lives on."""

    def collect(self, address: str, vendor: str | None) -> HostSnapshot:
        from netpqc.discovery.orchestrator import HostCollectionError

        if address == "10.0.0.7":
            raise HostCollectionError(
                "No discovery method returned data: ssh_probe: No SSH server answered: "
                "ConnectionRefusedError (Connection refused)"
            )
        if address == "10.0.0.8":
            raise HostCollectionError(
                "No discovery method returned data: ssh: Authentication failed"
            )
        if address in FLEET:
            return FLEET[address]()
        raise HostCollectionError(
            "No discovery method returned data: ssh_probe: No SSH server answered: TimeoutError"
        )


def test_hosts_that_returned_nothing_are_collapsed_after_the_others(client: TestClient) -> None:
    client.app.state.snapshot_source = _SilentSource()  # type: ignore[attr-defined]
    targets = [*TARGETS, "10.0.0.6", "10.0.0.7", "10.0.0.8"]
    created = client.post("/scan", json={"targets": targets, "eval_standard": "CNSA_2_0"})
    scan_id = int(created.json()["scan_id"])
    html = client.get(f"/scans/{scan_id}/report", params={"format": "html"}).text
    order = re.findall(
        r'<tbody class="(host(?: silent)?|silent-summary)"(?: data-address="([^"]+)")?', html
    )
    kinds = [kind for kind, _ in order]
    # Hosts with data first, then one summary line, then the silent hosts.
    assert kinds == ["host"] * 4 + ["silent-summary"] + ["host silent"] * 2
    silent = [address for kind, address in order if kind == "host silent"]
    assert silent == ["10.0.0.6", "10.0.0.7"]
    # A host that answered but refused our login is not folded away.
    assert "10.0.0.8" in [a for k, a in order if k == "host"]
    assert "2 hosts returned no data (1 refused every connection" in html
    assert html.count('class="silent-toggle"') == 1


class SignedSource(FleetSource):
    """The hybrid host, with the software signatures of a physical Catalyst 9200CX."""

    def collect(self, address: str, vendor: str | None) -> HostSnapshot:
        boot = parse_software_authenticity(CATALYST_9200CX)
        return FLEET[address]().model_copy(update={"boot": boot})


def test_software_signatures_panel(client: TestClient) -> None:
    client.app.state.snapshot_source = SignedSource()  # type: ignore[attr-defined]
    created = client.post("/scan", json={"targets": ["10.0.0.1"], "eval_standard": "CNSA_2_0"})
    assert created.status_code == 202, created.text
    scan_id = int(created.json()["scan_id"])
    report = ScanReport.model_validate(client.get(f"/scans/{scan_id}/report").json())
    [host] = report.hosts
    assert [c.name for c in host.signed_components] == ["cat9k_lite-rpbase.26.02.01.SPA.pkg"]
    assert host.signed_components[0].signature_algorithm == "2048-bit RSA"
    assert host.software_signing is not None
    assert host.software_signing.tier is CnsaTier.EXPOSED

    html = client.get(f"/scans/{scan_id}/report", params={"format": "html"}).text
    panel = _section(html, "Software signatures", "</section>")
    assert "software-signatures" in html
    assert "cat9k_lite-rpbase.26.02.01.SPA.pkg" in panel and "2048-bit RSA" in panel
    assert "SHA512" in panel and "CiscoSystems" in panel
    assert "does not change the host" in panel
