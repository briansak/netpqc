"""Report insights: protocol readiness, headline, graded algorithms, transcripts, heatmap."""

from __future__ import annotations

import re
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from csa_fleet import FleetSource
from netpqc.api.schemas import ReportAssessment, ReportPillar, ScanReport
from netpqc.core.observations import ProbeStep
from netpqc.db.models import CnsaTier, EvalStandard, MatrixPillar
from netpqc.reports import render_report_fragment, render_report_html
from netpqc.reports.html import LEGEND, SYMBOLS, build_view
from netpqc.reports.insights import (
    Grader,
    headline,
    readiness,
    readiness_cards,
    transcripts,
)
from netpqc.standards import default_catalog
from netpqc.ui.routes import STATIC_FILES
from netpqc.ui.templating import static_asset

HOSTILE = '<script>alert("t")</script>'


@pytest.fixture()
def report(client: TestClient) -> ScanReport:
    client.app.state.snapshot_source = FleetSource()  # type: ignore[attr-defined]
    created = client.post(
        "/scan", json={"targets": ["10.0.0.1", "10.0.0.2", "10.0.0.3"], "eval_standard": "CNSA_2_0"}
    )
    assert created.status_code == 202, created.text
    scan_id = created.json()["scan_id"]
    return ScanReport.model_validate(client.get(f"/scans/{scan_id}/report").json())


def _pillar(tier: CnsaTier, *kinds: str | None) -> ReportPillar:
    return ReportPillar(
        tier=tier,
        assessments=[
            ReportAssessment(name=f"alg{i}", tier=tier, kind=k) for i, k in enumerate(kinds)
        ],
    )


@pytest.mark.parametrize(
    ("pillar", "expected"),
    [
        (None, "unchecked"),
        (_pillar(CnsaTier.UNKNOWN, "classical"), "unchecked"),
        (_pillar(CnsaTier.NOT_APPLICABLE), "unchecked"),
        (_pillar(CnsaTier.EXPOSED), "unchecked"),  # no assessments
        (_pillar(CnsaTier.EXPOSED, "classical", None), "classical"),
        (_pillar(CnsaTier.TRANSITION, "classical", "pre-standard"), "prestandard"),
        (_pillar(CnsaTier.TRANSITION, "pre-standard", "hybrid"), "mlkem"),
        (_pillar(CnsaTier.COMPLIANT, "pqc"), "mlkem"),
    ],
)
def test_readiness_buckets(pillar: ReportPillar | None, expected: str) -> None:
    assert readiness(pillar) == expected


def test_readiness_cards_and_headline(report: ScanReport) -> None:
    cards = {c.protocol: c for c in readiness_cards(report, EvalStandard.CNSA_2_0)}
    assert list(cards) == ["SSH", "HTTPS", "IPsec / IKE"]
    ssh = cards["SSH"]
    # 10.0.0.1 offers mlkem768x25519, 10.0.0.2 only DH group 14; 10.0.0.3 has no SSH.
    assert (ssh.hosts, ssh.checked, ssh.classical) == (3, 2, 1)
    assert [(a.slug, a.count) for a in ssh.arcs] == [
        ("mlkem", 1),
        ("prestandard", 0),
        ("classical", 1),
        ("unchecked", 1),
    ]
    shares = [float(a.dash.split()[0]) for a in ssh.arcs]
    assert sum(shares) == pytest.approx(100.0, abs=0.01)
    assert [(s.label, s.count, s.total) for s in ssh.stats] == [
        ("Post-quantum key exchange offered", 1, 2),
        ("of which NIST ML-KEM", 1, 2),
        ("No CNSA 2.0 key exchange offered", 2, 2),
        ("Only CNSA 2.0 key exchange offered", 0, 2),
    ]
    assert ssh.stats[0].pct == 50
    # IKE: the hybrid responder (ML-KEM-1024 required) and the IKEv1-only VPN.
    ike = cards["IPsec / IKE"]
    assert (ike.checked, ike.classical, ike.approved_only) == (2, 1, 1)

    top = headline(report, list(cards.values()), EvalStandard.CNSA_2_0)
    assert top.sentence == "3 of 3 hosts offer algorithms outside CNSA 2.0"
    assert (top.outside, top.rated, top.unrated, top.slug) == (3, 3, 0, "exposed")
    text = " ".join(top.narrative)
    assert "1 of 2 SSH servers" in text and "1 of 2 IKE responders" in text
    assert "should be isolated (CSA Action 6)" in text


def test_headline_variants(report: ScanReport) -> None:
    compliant = [
        h.model_copy(update={"cnsa_approval_status": CnsaTier.COMPLIANT}) for h in report.hosts
    ]
    good = headline(report.model_copy(update={"hosts": compliant}), [], EvalStandard.NIST_PQC)
    assert good.sentence == "0 of 3 hosts offer algorithms outside NIST PQC"
    assert good.slug == "compliant"
    pending = [h.model_copy(update={"cnsa_approval_status": None}) for h in report.hosts]
    none = headline(report.model_copy(update={"hosts": pending}), [], EvalStandard.CNSA_2_0)
    assert (none.sentence, none.slug, none.unrated) == ("No host has been rated yet", "none", 3)
    assert "3 hosts not rated" in none.narrative[-1]


def test_ike_card_only_when_some_host_was_probed(report: ScanReport) -> None:
    hosts = [
        h.model_copy(update={"pillar_details": {
            p: d for p, d in h.pillar_details.items() if p is not MatrixPillar.IKE_KEX
        }})
        for h in report.hosts
    ]  # fmt: skip
    cards = readiness_cards(report.model_copy(update={"hosts": hosts}), EvalStandard.CNSA_2_0)
    assert [c.protocol for c in cards] == ["SSH", "HTTPS"]


def test_grader_labels_follow_the_standard() -> None:
    catalog = default_catalog()
    cnsa = Grader(EvalStandard.CNSA_2_0, catalog)
    group = cnsa.group(
        "Key exchange",
        ["mlkem768x25519-sha256", "ecdh-sha2-nistp384", "ext-info-s", "diffie-hellman-group1-sha1"],
        catalog.rate_ssh_kex,
    )
    assert group is not None
    # The ext-info-s signalling pseudo-algorithm is not graded.
    assert [(g.name, g.label, g.slug) for g in group.grades] == [
        ("mlkem768x25519-sha256", "PQ transition", "transition"),
        ("ecdh-sha2-nistp384", "CNSA 1.0", "legacy"),
        ("diffie-hellman-group1-sha1", "not approved", "exposed"),
    ]
    assert cnsa.group("Empty", [], catalog.rate_ssh_kex) is None
    nist = Grader(EvalStandard.NIST_PQC, catalog)
    unknown = nist.group("Ciphers", ["rot13-cbc"], catalog.rate_symmetric)
    assert unknown is not None and unknown.grades[0].label == "unrated"


def test_protocol_cards_grade_every_offered_algorithm(report: ScanReport) -> None:
    view = build_view(report)
    rows = {r.host.address: r for r in view.rows}
    legacy = rows["10.0.0.2"]
    ssh = legacy.cards[0]
    assert ssh.title == "SSH · tcp/22" and ssh.summary == "Key exchange: classical only"
    assert ("Banner", "SSH-1.99-Cisco-1.25") in ssh.facts
    [key] = ssh.host_keys
    assert key.description == "ssh-rsa 1024-bit"
    assert key.grade is not None and key.grade.slug == "exposed"
    kex = next(g for g in ssh.groups if g.title == "Key exchange")
    assert [(g.name, g.slug) for g in kex.grades] == [("diffie-hellman-group14-sha1", "exposed")]
    hybrid = rows["10.0.0.1"]
    assert [c.title for c in hybrid.cards] == ["SSH · tcp/22", "TLS · tcp/443", "IKE · udp/500"]
    assert hybrid.cards[0].summary == "Key exchange: NIST ML-KEM offered"
    ike = hybrid.cards[2]
    assert ("ML-KEM", "required") in ike.facts
    assert [g.title for g in ike.groups][:2] == [
        "Key exchange groups",
        "Additional key exchanges (RFC 9370)",
    ]
    assert hybrid.ports == ["tcp/22", "tcp/443", "udp/500"]
    html = render_report_html(report).html
    assert "Algorithms offered, graded against CNSA 2.0" in html
    assert '<span class="grade t-exposed"' in html and ">not approved</span>" in html


def test_rows_are_worst_first(report: ScanReport) -> None:
    view = build_view(report)
    # Exposed and needing isolation, exposed (IKEv1 only), then transition.
    assert [r.host.address for r in view.rows] == ["10.0.0.2", "10.0.0.3", "10.0.0.1"]
    html = render_report_html(report).html
    assert re.findall(r'<tbody class="host" data-address="([^"]+)"', html) == [
        "10.0.0.2",
        "10.0.0.3",
        "10.0.0.1",
    ]


def test_heatmap_legend_and_symbols(report: ScanReport) -> None:
    html = render_report_html(report).html
    legend = html.split('<ul class="heat-legend"', 1)[1].split("</ul>", 1)[0]
    assert len(re.findall(r'class="heat-key t-(\w+)"', legend)) == len(LEGEND) == 7
    for slug, _ in LEGEND:
        assert (
            f'<span class="heat-key t-{slug}" aria-hidden="true">{SYMBOLS[slug]}</span>' in legend
        )
    assert "Rows are ordered worst first" in legend
    # Cells for HOST_KEY open the SSH card; CERT_KEY the certificates; no card: the basis table.
    rows = {r.host.address: r for r in build_view(report).rows}
    targets = {c.pillar: c.target for c in rows["10.0.0.1"].cells}
    ident = rows["10.0.0.1"].ident
    assert targets["host_key"] == f"{ident}-ssh_kex"
    assert targets["cert_key"] == f"{ident}-certificates"
    assert targets["cnsa_approval"] == f"{ident}-basis"
    assert {c.pillar: c.target for c in rows["10.0.0.3"].cells}["ssh_kex"].endswith("-basis")


def _with_transcript(report: ScanReport) -> ScanReport:
    at = datetime(2026, 12, 9, 14, 3, 7, 412000, tzinfo=UTC)
    steps = [
        ProbeStep(at=at, title="TCP connect", sent="connect 10.0.0.2:22",
                  received="connected to 10.0.0.2:22", outcome="accepted"),
        ProbeStep(at=at, title="SSH banner", sent="SSH-2.0-netpqc_probe",
                  received=HOSTILE, outcome="info"),
    ]  # fmt: skip
    hosts = []
    for host in report.hosts:
        if host.address == "10.0.0.2" and host.telemetry and host.telemetry.ssh:
            ssh = host.telemetry.ssh.model_copy(update={"transcript": steps})
            telemetry = host.telemetry.model_copy(update={"ssh": ssh})
            host = host.model_copy(update={"telemetry": telemetry})
        hosts.append(host)
    return report.model_copy(update={"hosts": hosts})


def test_evidence_transcript_is_rendered_escaped_and_copyable(report: ScanReport) -> None:
    patched = _with_transcript(report)
    legacy = next(h for h in patched.hosts if h.address == "10.0.0.2")
    [view] = transcripts(legacy.address, legacy.telemetry)
    assert view.title == "SSH tcp/22" and view.started == "2026-12-09 14:03:07 UTC"
    assert [s.time for s in view.steps] == ["14:03:07.412", "14:03:07.412"]
    assert view.text.splitlines()[:4] == [
        "# NetPQC SSH tcp/22 transcript for 10.0.0.2, started 2026-12-09 14:03:07 UTC",
        "[14:03:07.412] TCP connect (accepted)",
        "> connect 10.0.0.2:22",
        "< connected to 10.0.0.2:22",
    ]
    html = render_report_html(patched).html
    assert HOSTILE not in html
    assert "&lt;script&gt;alert(&#34;t&#34;)&lt;/script&gt;" in html
    group = html.split('data-address="10.0.0.2"', 1)[1].split('<tbody class="host"', 1)[0]
    assert "data-copy-transcript" in group
    # The transcript sits behind a button, collapsed by default and usable without JavaScript;
    # the service cards come first, in their own grid, and there is no side column.
    assert (
        '<details class="evidence" data-evidence' in group
        and '<details class="evidence" data-evidence open' not in group
    )
    assert "Show evidence transcript" in group and "Hide evidence transcript" in group
    assert group.index('class="service-grid"') < group.index("Show evidence transcript")
    assert "drill-side" not in group and "drill-columns" not in group
    assert '<li class="o-accepted">' in group and '<time class="mono">14:03:07.412</time>' in group
    assert '<pre class="transcript-text" hidden>' in group
    # Hosts without a recording say so instead of showing an empty timeline.
    other = html.split('data-address="10.0.0.1"', 1)[1]
    assert "No wire transcript was recorded for this host" in other


def test_json_report_carries_transcripts_and_fingerprints(report: ScanReport) -> None:
    patched = _with_transcript(report)
    data = patched.model_dump(mode="json")
    legacy = next(h for h in data["hosts"] if h["address"] == "10.0.0.2")
    ssh = legacy["telemetry"]["ssh"]
    assert ssh["transcript"][1]["received"] == HOSTILE  # JSON is data, escaped by consumers
    assert set(ssh["host_keys"][0]) == {"algorithm", "description", "fingerprint"}
    assert legacy["evaluated_at"] is not None


def test_rescan_action_only_in_the_dashboard(report: ScanReport) -> None:
    fragment = render_report_fragment(report)
    buttons = re.findall(r'<button type="button" class="btn" data-rescan="([^"]+)" '
                         r'data-methods="([^"]*)" data-standard="(\w+)">', fragment)  # fmt: skip
    assert len(buttons) == 3
    assert all(methods == "ssh" and standard == "CNSA_2_0" for _, methods, standard in buttons)
    assert "data-rescan" not in render_report_html(report).html  # offline file: no API


def test_rescan_methods_drop_the_crawl(report: ScanReport) -> None:
    scan = report.scan.model_copy(update={"discovery_methods": ["ssh_probe", "lldp_crawl"]})
    view = build_view(report.model_copy(update={"scan": scan}))
    assert {tuple(r.rescan_methods) for r in view.rows} == {("ssh_probe",)}


def test_scripts_wire_cells_links_copy_and_rescan() -> None:
    assert {"report.js", "dashboard.js"} <= set(STATIC_FILES)
    report_js = static_asset("report.js")
    assert "button.heat" in report_js and "data-open" in report_js
    assert '"#host=" + encodeURIComponent(address)' in report_js
    assert "navigator.clipboard" in report_js and "data-copy-transcript" in report_js
    assert "innerHTML" not in report_js
    dashboard_js = static_asset("dashboard.js")
    assert "[data-rescan]" in dashboard_js and "window.confirm(" in dashboard_js
    assert "authorized to assess, with read-only credentials" in dashboard_js
