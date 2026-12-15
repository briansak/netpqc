"""Vendor identification signals and the per-host coverage level (wire, rules, config)."""

from __future__ import annotations

from collections.abc import Mapping

import pytest
from fastapi.testclient import TestClient

from csa_fleet import IOS_XE
from netpqc.api.schemas import ScanReport
from netpqc.core.observations import CertificateInfo, TlsProbeResult
from netpqc.discovery.fingerprint import (
    SYS_OBJECT_ID_OID,
    Detection,
    VendorDetector,
    certificate_detection,
    snmp_detection,
    ssh_banner_detection,
    vendor_from_sys_descr,
    vendor_from_sys_object_id,
)
from netpqc.evaluators import HostSnapshot
from netpqc.evaluators.coverage import HostCoverage, host_coverage
from netpqc.reports import render_report_fragment
from netpqc.reports.html import build_view
from test_discovery_methods import FakeSshProbe, FakeTlsProbe, _orchestrator, _target

# -- identification signals -----------------------------------------------------------


@pytest.mark.parametrize(
    ("object_id", "vendor"),
    [
        ("1.3.6.1.4.1.9.1.2504", "cisco"),
        (".1.3.6.1.4.1.2636.1.1.1.2.144", "juniper"),
        ("iso.3.6.1.4.1.30065.1.3011.7050.3", "arista"),
        ("SNMPv2-SMI::enterprises.25461.2.3.34", "paloalto"),
        ("enterprises.12356.101.1.84", "fortinet"),
        ("1.3.6.1.4.1.14823.1.1.51", "aruba"),  # ArubaOS controller (A7280)
        ("1.3.6.1.4.1.47196.4.1.1.1.1", "aruba"),  # AOS-CX (HPE's number)
        ("1.3.6.1.4.1.8072.3.2.10", None),  # Net-SNMP runs on far more than Linux
        ("1.3.6.1.4.1.99999.1", None),
        ("1.3.6.1.4.1.9999.1", None),  # not "9" with a prefix match
        ("1.3.6.1.2.1.1.2.0", None),
        ("Cisco IOS Software", None),
        (None, None),
    ],
)
def test_sys_object_id_names_the_maker(object_id: str | None, vendor: str | None) -> None:
    assert vendor_from_sys_object_id(object_id) == vendor


def test_sys_descr_names_the_new_makers() -> None:
    assert vendor_from_sys_descr("Palo Alto Networks PA-440 series firewall") == "paloalto"
    assert vendor_from_sys_descr("FortiGate-60F v7.4.3,build2573,240301 (GA.M)") == "fortinet"
    assert vendor_from_sys_descr("ArubaOS (MODEL: Aruba7005), Version 8.5.0.0") == "aruba"
    assert vendor_from_sys_descr("Linux edge1 6.1.0-18-amd64 #1 SMP Debian") == "linux"
    assert vendor_from_sys_descr("Some Linux appliance") is None  # only a leading "Linux"


def test_ssh_banners() -> None:
    cisco = ssh_banner_detection("SSH-2.0-Cisco-1.25")
    assert cisco == Detection("cisco", "ssh_banner", "SSH-2.0-Cisco-1.25", "high")
    debian = ssh_banner_detection("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3")
    assert debian is not None and (debian.vendor, debian.confidence) == ("linux", "medium")
    assert ssh_banner_detection("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5") is not None
    forti = ssh_banner_detection("SSH-2.0-FortiSSH_1.0")
    assert forti is not None and forti.vendor == "fortinet"
    # Junos is FreeBSD-based and shows a stock banner: no signal.
    assert ssh_banner_detection("SSH-2.0-OpenSSH_7.5 FreeBSD-20170903") is None
    assert ssh_banner_detection("SSH-2.0-OpenSSH_9.6") is None
    assert ssh_banner_detection(None) is None


def test_certificate_names_are_a_weak_signal() -> None:
    found = certificate_detection("CN=FortiGate, O=Fortinet", "CN=FortiGate CA, O=Fortinet")
    assert found is not None and (found.vendor, found.confidence) == ("fortinet", "medium")
    palo = certificate_detection("CN=192.0.2.1", "O=Palo Alto Networks, CN=PA-440")
    assert palo is not None and palo.vendor == "paloalto"
    assert certificate_detection("CN=www.example.com", "O=Let's Encrypt, CN=R3") is None
    assert certificate_detection(None, None) is None


class _OidSnmp:
    def __init__(self, replies: Mapping[str, str | Exception | None]) -> None:
        self.replies = replies
        self.asked: list[str] = []

    def get(self, address: str, oid: str) -> str | None:
        self.asked.append(oid)
        reply = self.replies.get(oid)
        if isinstance(reply, Exception):
            raise reply
        return reply

    def walk(self, address: str, oid: str) -> Mapping[str, bytes | str]:
        return {}


def test_snmp_detection_prefers_sys_object_id_then_sys_descr() -> None:
    both = _OidSnmp({SYS_OBJECT_ID_OID: "1.3.6.1.4.1.2636.1.1", "1.3.6.1.2.1.1.1.0": "Cisco"})
    found = snmp_detection(both, "x")
    assert found == Detection("juniper", "snmp_sysobjectid", "1.3.6.1.4.1.2636.1.1")
    assert both.asked == [SYS_OBJECT_ID_OID]  # no second request when the first is enough

    descr_only = _OidSnmp(
        {SYS_OBJECT_ID_OID: "1.3.6.1.4.1.99999", "1.3.6.1.2.1.1.1.0": "Arista EOS"}
    )
    assert snmp_detection(descr_only, "x") == Detection("arista", "snmp_sysdescr", "Arista EOS")
    assert snmp_detection(_OidSnmp({}), "x") is None
    assert snmp_detection(_OidSnmp({SYS_OBJECT_ID_OID: TimeoutError()}), "x") is None


def test_detector_uses_sys_object_id_before_the_banner() -> None:
    snmp = _OidSnmp({SYS_OBJECT_ID_OID: "1.3.6.1.4.1.25461.2.3.34"})
    detector = VendorDetector(snmp=snmp, banner_reader=lambda a, p, t: "SSH-2.0-Cisco-1.25")
    assert detector.detect("x").vendor == "paloalto"


# -- identification during a scan -----------------------------------------------------


def test_debian_banner_is_recorded_as_an_inferred_vendor() -> None:
    ssh = FakeSshProbe("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3")
    snapshot = _orchestrator(ssh_prober=ssh).collect_target(_target("192.0.2.1", "ssh_probe"))
    assert snapshot.platform.vendor == "linux"
    assert snapshot.sources["vendor"] == "ssh_banner"
    assert "Vendor 'linux' detected via ssh_banner (medium confidence)." in snapshot.notes


def test_a_hint_is_kept_over_detection() -> None:
    ssh = FakeSshProbe("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3")
    snapshot = _orchestrator(ssh_prober=ssh).collect_target(
        _target("192.0.2.1", "ssh_probe", vendor="cisco")
    )
    assert snapshot.platform.vendor == "cisco"
    assert snapshot.sources["vendor"] == "hint"


class _Snmp(_OidSnmp):
    pass


def test_snmp_replaces_a_vendor_inferred_from_a_banner() -> None:
    ssh = FakeSshProbe("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3")
    snmp = _Snmp({SYS_OBJECT_ID_OID: "1.3.6.1.4.1.30065.1.3011"})
    snapshot = _orchestrator(ssh_prober=ssh, snmp=snmp).collect_target(
        _target("192.0.2.1", "ssh_probe", "snmp")
    )
    assert snapshot.platform.vendor == "arista"
    assert snapshot.sources["vendor"] == "snmp_sysobjectid"


def test_certificate_names_identify_a_host_with_no_other_signal() -> None:
    cert = CertificateInfo(
        public_key_algorithm="ec", subject="CN=FGT60F, O=Fortinet", issuer="O=Fortinet, CN=CA"
    )
    tls = FakeTlsProbe(["x25519"])
    tls.probe_ports = lambda *a, **k: [  # type: ignore[method-assign]
        TlsProbeResult(port=443, versions=["TLSv1.3"], groups=["x25519"], certificate=cert)
    ]
    snapshot = _orchestrator(ssh_prober=FakeSshProbe(None), tls_prober=tls).collect_target(
        _target("192.0.2.1", "ssh_probe", "tls_probe")
    )
    assert snapshot.platform.vendor == "fortinet"
    assert snapshot.sources["vendor"] == "tls_cert"


def test_an_unidentified_host_records_no_vendor_source() -> None:
    snapshot = _orchestrator(ssh_prober=FakeSshProbe("SSH-2.0-OpenSSH_9.6")).collect_target(
        _target("192.0.2.1", "ssh_probe")
    )
    assert snapshot.platform.vendor == "unknown"
    assert "vendor" not in snapshot.sources


# -- coverage levels ------------------------------------------------------------------


def _coverage(
    vendor: str | None = "cisco",
    sources: Mapping[str, str] | None = None,
    *,
    rules_matched: bool = True,
    error: str | None = None,
) -> HostCoverage:
    return host_coverage(
        vendor=vendor,
        sources=sources or {},
        rules_matched=rules_matched,
        error=error,
        rules_vendors=["cisco"],
        collector_vendors=["cisco"],
    )


def test_a_login_with_matching_rules_is_config_graded_with_no_gaps() -> None:
    coverage = _coverage(sources={"platform": "ssh_cli", "ssh": "ssh_cli", "vendor": "ssh_cli"})
    assert (coverage.level, coverage.login_data, coverage.rules_matched) == ("config", True, True)
    assert coverage.gaps == [] and coverage.vendor_source == "ssh_cli"
    assert coverage.label == "Config-graded"


def test_probes_alone_are_wire_graded_and_say_what_is_missing() -> None:
    coverage = _coverage(
        "juniper",
        {"ssh_probe": "ssh_probe", "tls": "tls_probe", "vendor": "snmp_sysobjectid"},
        rules_matched=False,
    )
    assert coverage.level == "wire" and coverage.probes == ["ssh_probe", "tls_probe"]
    assert coverage.vendor_source == "snmp_sysobjectid"
    assert "No rules for vendor 'juniper' (rules exist for: cisco)" in coverage.gaps[0]
    assert "No login collector for vendor 'juniper' (collectors: cisco)" in coverage.gaps[1]


def test_known_rules_without_an_os_name_are_a_different_gap() -> None:
    coverage = _coverage(sources={"ssh_probe": "ssh_probe"}, rules_matched=False)
    assert coverage.level == "wire"
    assert "Rules exist for cisco but the OS name or version was not read" in coverage.gaps[0]
    assert "No device login was used" in coverage.gaps[1]


def test_rules_without_a_login_is_rule_graded() -> None:
    coverage = _coverage(sources={"tls": "tls_probe"}, rules_matched=True)
    assert coverage.level == "rules" and not coverage.login_data
    assert len(coverage.gaps) == 1 and "No device login was used" in coverage.gaps[0]


def test_a_login_without_rules_is_still_config_graded_but_names_the_rules_gap() -> None:
    coverage = _coverage("arista", {"ssh": "netconf"}, rules_matched=False)
    assert coverage.level == "config"
    assert len(coverage.gaps) == 1 and "No rules for vendor 'arista'" in coverage.gaps[0]


def test_unidentified_hosts_and_failures() -> None:
    unknown = _coverage("unknown", {"ssh_probe": "ssh_probe"}, rules_matched=False)
    assert unknown.level == "wire" and "vendor was not identified" in unknown.gaps[0]
    assert _coverage(error="timed out").level == "none"
    nothing = _coverage(sources={"neighbors": "snmp"})
    assert nothing.level == "none" and "No observation" in nothing.gaps[0]


# -- in reports -----------------------------------------------------------------------


class _WireOnlySource:
    mode = "test"

    def collect(self, address: str, vendor: str | None) -> HostSnapshot:
        probe = TlsProbeResult(port=443, versions=["TLSv1.3"], groups=["x25519"])
        platform = IOS_XE.model_copy(update={"vendor": "hpe", "os_name": None})
        return HostSnapshot(
            platform=platform,
            tls_probes=[probe],
            sources={"platform": "ssh_probe", "tls": "tls_probe", "vendor": "snmp_sysobjectid"},
        )


@pytest.fixture()
def wire_report(client: TestClient) -> tuple[TestClient, int, ScanReport]:
    client.app.state.snapshot_source = _WireOnlySource()  # type: ignore[attr-defined]
    created = client.post("/scan", json={"targets": ["10.0.0.9"], "eval_standard": "CNSA_2_0"})
    scan_id = created.json()["scan_id"]
    report = ScanReport.model_validate(client.get(f"/scans/{scan_id}/report").json())
    return client, scan_id, report


def test_report_carries_coverage_per_host_and_per_vendor(
    wire_report: tuple[TestClient, int, ScanReport],
) -> None:
    _, _, report = wire_report
    (host,) = report.hosts
    assert host.coverage is not None and host.coverage.level == "wire"
    assert host.coverage.vendor_source == "snmp_sysobjectid"
    assert report.summary.coverage == {"none": 0, "wire": 1, "rules": 0, "config": 0}
    assert report.summary.coverage_by_vendor == {
        "hpe": {"none": 0, "wire": 1, "rules": 0, "config": 0}
    }


def test_report_page_flags_wire_graded_hosts(
    wire_report: tuple[TestClient, int, ScanReport],
) -> None:
    _, _, report = wire_report
    (row,) = build_view(report).rows
    assert row.coverage_chip is not None and row.coverage_chip[0] == "Wire-graded"
    html = render_report_fragment(report)
    assert "Assessment coverage" in html and "Wire-graded" in html
    assert "No rules for vendor &#39;hpe&#39;" in html
    assert "Wire-graded hosts were assessed only from what they answer" in html


def test_csv_and_cbom_name_the_coverage(wire_report: tuple[TestClient, int, ScanReport]) -> None:
    client, scan_id, _ = wire_report
    csv_text = client.get(f"/scans/{scan_id}/report?format=csv").text
    header, first = csv_text.splitlines()[0], csv_text.splitlines()[1]
    assert "coverage" in header.split(",") and ",wire," in first
    cbom = client.get(f"/scans/{scan_id}/report?format=cbom").text
    assert '"coverage"' in cbom and '"wire"' in cbom and "snmp_sysobjectid" in cbom


def test_fully_covered_fleets_get_no_caveat_or_chip(client: TestClient) -> None:
    from csa_fleet import FleetSource

    client.app.state.snapshot_source = FleetSource()  # type: ignore[attr-defined]
    created = client.post("/scan", json={"targets": ["10.0.0.1"], "eval_standard": "CNSA_2_0"})
    scan_id = created.json()["scan_id"]
    report = ScanReport.model_validate(client.get(f"/scans/{scan_id}/report").json())
    (row,) = build_view(report).rows
    assert row.coverage_chip is None  # the mock source counts as a login
    assert "Wire-graded hosts were assessed" not in render_report_fragment(report)


# -- the documented vendor table matches what ships ----------------------------------


def test_documented_vendor_table_matches_the_rules_and_collectors() -> None:
    import re
    from pathlib import Path

    from netpqc.collectors import registered_vendors
    from netpqc.evaluators import default_registry

    section = (Path(__file__).parent.parent / "docs" / "vendors.md").read_text()
    rows = {
        m.group(1): (m.group(2).strip(), m.group(3).strip())
        for m in re.finditer(r"^\| `(\w+)` \|[^|]*\| (\w+) \| (\w+) \|$", section, re.MULTILINE)
    }
    rules, collectors = default_registry().vendors, registered_vendors()
    assert set(rules) | set(collectors) <= set(rows)
    for vendor, (has_rules, has_collector) in rows.items():
        assert (has_rules == "yes") == (vendor in rules), vendor
        assert (has_collector == "yes") == (vendor in collectors), vendor
