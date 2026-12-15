"""Rules for the other makers, and how a wire host reaches them."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import date

import pytest

from netpqc.collectors.base import PlatformInfo
from netpqc.db.models import CnsaTier, MatrixPillar
from netpqc.discovery.fingerprint import SYS_DESCR_OID, SYS_OBJECT_ID_OID
from netpqc.discovery.identity import (
    FORTI_SYS_VERSION_OID,
    PAN_SW_VERSION_OID,
    DeviceIdentity,
    identity_from_ssh_banner,
    identity_from_sys_descr,
    snmp_identity,
)
from netpqc.evaluators import HostSnapshot, default_registry, evaluate_host
from netpqc.evaluators.cnsa2 import evaluate_matrix
from netpqc.evaluators.coverage import host_coverage
from netpqc.evaluators.vendor_path import vendor_path_note, vendor_path_notes
from netpqc.rules import PqcFeature, RulesLoader
from netpqc.rules.versions import parse_version, version_at_least
from test_discovery_methods import FakeSshProbe, _orchestrator, _target

REGISTRY = RulesLoader().load_all()
NEW_VENDORS = ["juniper", "arista", "paloalto", "fortinet", "aruba", "linux"]
ALL_FEATURES = [
    (vendor, platform.os_family, feature)
    for vendor in NEW_VENDORS
    for platform in REGISTRY.rulesets[vendor].platforms
    for feature in platform.pqc_features
]

# -- the rules files ------------------------------------------------------------------


def test_the_new_vendors_have_rules() -> None:
    assert set(NEW_VENDORS) <= set(REGISTRY.vendors)


@pytest.mark.parametrize(("vendor", "family", "feature"), ALL_FEATURES)
def test_every_documented_feature_names_its_source(
    vendor: str, family: str, feature: PqcFeature
) -> None:
    assert feature.source.startswith("https://")
    assert date(2026, 1, 1) <= feature.checked_on <= date.today()


@pytest.mark.parametrize("vendor", NEW_VENDORS)
def test_the_ssh_floor_is_the_first_documented_ssh_release(vendor: str) -> None:
    for platform in REGISTRY.rulesets[vendor].platforms:
        releases = [f.since for f in platform.pqc_features if f.protocol == "ssh" and f.since]
        floor = platform.transport.ssh.min_version_for_pqc
        if not releases:
            assert floor is None, f"{platform.name}: a floor needs a documented SSH release"
        else:
            assert floor is not None
            earliest = min(releases, key=lambda r: parse_version(r) or ())
            assert version_at_least(floor, earliest) and version_at_least(earliest, floor)


@pytest.mark.parametrize(
    ("info", "family"),
    [
        (PlatformInfo(vendor="juniper", os_name="Junos OS", os_version="21.4R3-S5.4"), "junos"),
        (PlatformInfo(vendor="juniper", os_name="Junos OS Evolved"), "junos_evo"),
        (PlatformInfo(vendor="arista", os_name="Arista EOS", os_version="4.28.3M"), "eos"),
        (PlatformInfo(vendor="paloalto", os_name="PAN-OS", os_version="10.1.6-h6"), "panos"),
        (PlatformInfo(vendor="fortinet", os_name="FortiOS", os_version="7.4.3"), "fortios"),
        (PlatformInfo(vendor="fortinet", os_name="FortiWeb", os_version="8.0.3"), "fortiweb"),
        (PlatformInfo(vendor="aruba", os_name="AOS-CX", os_version="PL.10.11.1010"), "aoscx"),
        (PlatformInfo(vendor="aruba", os_name="ArubaOS", os_version="8.5.0.0"), "arubaos"),
        (PlatformInfo(vendor="linux", os_name="OpenSSH", os_version="9.2p1"), "openssh"),
        (PlatformInfo(vendor="cisco", os_name="IOS-XE", os_version="17.9.4a"), "iosxe"),
    ],
)
def test_identities_select_their_platform(info: PlatformInfo, family: str) -> None:
    rules = REGISTRY.select_platform(info)
    assert rules is not None and rules.os_family == family


# -- identity from what a host publishes ----------------------------------------------

JUNOS = (
    "Juniper Networks, Inc. ex4300-48t Ethernet Switch, kernel JUNOS 21.4R3-S5.4, "
    "Build date: 2023-06-02 07:22:29 UTC Copyright (c) 1996-2023 Juniper Networks, Inc."
)
EOS = "Arista Networks EOS version 4.28.3M running on an Arista Networks DCS-7050SX3-48YC8"
IOSXE = (
    "Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), "
    "Version 17.9.4a, RELEASE SOFTWARE (fc3)"
)


@pytest.mark.parametrize(
    ("vendor", "text", "expected"),
    [
        ("juniper", JUNOS, DeviceIdentity("juniper", "Junos OS", "21.4R3-S5.4", "ex4300-48t")),
        (
            "juniper",
            "Juniper Networks, Inc. ptx10001-36mr , kernel JUNOS EVO 25.4R1-EVO, Build date",
            DeviceIdentity("juniper", "Junos OS Evolved", "25.4R1-EVO", "ptx10001-36mr"),
        ),
        ("arista", EOS, DeviceIdentity("arista", "Arista EOS", "4.28.3M", "DCS-7050SX3-48YC8")),
        ("cisco", IOSXE, DeviceIdentity("cisco", "IOS-XE", "17.9.4a")),
        (
            "cisco",
            "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11",
            DeviceIdentity("cisco", "IOS", "15.0"),
        ),
        (
            "paloalto",
            "Palo Alto Networks PA-3220 series firewall",
            DeviceIdentity("paloalto", "PAN-OS", None, "PA-3220"),
        ),
        ("fortinet", "FortiGate-60F", DeviceIdentity("fortinet", "FortiOS", None, "FortiGate-60F")),
        ("fortinet", "FortiWiFi-60F", DeviceIdentity("fortinet", "FortiOS", None, "FortiWiFi-60F")),
        (
            "fortinet",
            "FortiWeb-1000E",
            DeviceIdentity("fortinet", "FortiWeb", None, "FortiWeb-1000E"),
        ),
        (
            "aruba",
            "ArubaOS (MODEL: Aruba7005), Version 8.5.0.0-2.1.0.3 (77821)",
            DeviceIdentity("aruba", "ArubaOS", "8.5.0.0", "Aruba7005"),
        ),
        (
            "aruba",
            "ArubaOS (MODEL: 304), Version 8.9.0.2-8.9.0.2",
            DeviceIdentity("aruba", "ArubaOS", "8.9.0.2", "304"),
        ),
        # An AOS-CX switch may publish only its release.
        ("aruba", "PL.10.11.1010", DeviceIdentity("aruba", "AOS-CX", "PL.10.11.1010")),
        ("aruba", "ArubaOS-CX 6300M", DeviceIdentity("aruba", "AOS-CX", None)),
    ],
)
def test_sys_descr_gives_the_os_and_release(
    vendor: str, text: str, expected: DeviceIdentity
) -> None:
    assert identity_from_sys_descr(vendor, text) == expected


def test_a_description_for_another_maker_gives_nothing() -> None:
    assert identity_from_sys_descr("juniper", EOS) is None
    assert identity_from_sys_descr("hpe", JUNOS) is None
    assert identity_from_sys_descr("fortinet", "") is None
    # Other Fortinet products run other software and must not get the FortiOS rules.
    for other in ("FortiSwitch-124F", "FortiManager-VM64", "FortiAP-231F", "FortiAnalyzer-300G"):
        assert identity_from_sys_descr("fortinet", other) is None, other
    assert identity_from_sys_descr("aruba", EOS) is None
    assert identity_from_sys_descr("aruba", "Version 8.5.0.0") is None  # not the AOS-CX shape


class _Snmp:
    def __init__(self, replies: Mapping[str, str | Exception]) -> None:
        self.replies = replies

    def get(self, address: str, oid: str) -> str | None:
        reply = self.replies.get(oid)
        if isinstance(reply, Exception):
            raise reply
        return reply

    def walk(self, address: str, oid: str) -> Mapping[str, bytes | str]:
        return {}


def test_palo_alto_and_fortinet_releases_come_from_the_vendor_object() -> None:
    pan = snmp_identity(
        _Snmp({SYS_DESCR_OID: "Palo Alto Networks PA-440", PAN_SW_VERSION_OID: "11.1.4-h7"}),
        "x",
        "paloalto",
    )
    assert pan is not None and pan.os_version == "11.1.4-h7" and pan.method == "snmp_vendor_oid"
    forti = snmp_identity(
        _Snmp({SYS_DESCR_OID: "FortiGate-60F", FORTI_SYS_VERSION_OID: "v7.4.3,build2573,240425"}),
        "x",
        "fortinet",
    )
    assert forti is not None and forti.os_version == "7.4.3"


def test_a_fortiweb_is_not_given_the_fortigate_version_object() -> None:
    web = snmp_identity(
        _Snmp({SYS_DESCR_OID: "FortiWeb-VM", FORTI_SYS_VERSION_OID: "v7.4.3,build2573,240425"}),
        "x",
        "fortinet",
    )
    assert web is not None and web.os_name == "FortiWeb" and web.os_version is None


def test_snmp_failure_leaves_the_host_without_an_identity() -> None:
    assert snmp_identity(_Snmp({SYS_DESCR_OID: TimeoutError()}), "x", "arista") is None
    # No version object answered: the name is kept, the release stays unknown.
    pan = snmp_identity(_Snmp({SYS_DESCR_OID: "Palo Alto Networks PA-440"}), "x", "paloalto")
    assert pan is not None and pan.os_version is None


def test_openssh_banner_gives_the_server_version() -> None:
    found = identity_from_ssh_banner("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3")
    assert found == DeviceIdentity("linux", "OpenSSH", "9.2p1", None, "ssh_banner")
    assert identity_from_ssh_banner("SSH-2.0-Cisco-1.25") is None


# -- a wire host reaches the rules ----------------------------------------------------


def _wire_snmp(descr: str, object_id: str) -> _Snmp:
    return _Snmp({SYS_OBJECT_ID_OID: object_id, SYS_DESCR_OID: descr})


def test_snmp_identity_takes_a_probe_only_host_to_the_rules() -> None:
    snmp = _wire_snmp(EOS, "1.3.6.1.4.1.30065.1.3011")
    snapshot = _orchestrator(ssh_prober=FakeSshProbe(None), snmp=snmp).collect_target(
        _target("192.0.2.1", "ssh_probe", "tls_probe", "snmp")
    )
    assert snapshot.platform.os_name == "Arista EOS" and snapshot.platform.os_version == "4.28.3M"
    assert snapshot.sources["platform"] == "snmp_sysdescr"
    findings = evaluate_host(snapshot, default_registry())
    assert not [f for f in findings if f.protocol == "rules"]
    coverage = host_coverage(
        vendor="arista",
        sources=snapshot.sources,
        rules_matched=True,
        error=None,
        rules_vendors=default_registry().vendors,
        collector_vendors=[],
    )
    assert coverage.level == "rules"


def test_a_linux_host_is_identified_from_its_openssh_banner() -> None:
    ssh = FakeSshProbe("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3")
    snapshot = _orchestrator(ssh_prober=ssh).collect_target(_target("192.0.2.1", "ssh_probe"))
    assert snapshot.platform.vendor == "linux"
    assert (snapshot.platform.os_name, snapshot.platform.os_version) == ("OpenSSH", "9.2p1")
    assert REGISTRY.select_platform(snapshot.platform) is not None


def test_openssh_identity_is_dropped_when_snmp_names_another_vendor() -> None:
    ssh = FakeSshProbe("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3")
    snmp = _wire_snmp(JUNOS, "1.3.6.1.4.1.2636.1.1.1.2.144")
    snapshot = _orchestrator(ssh_prober=ssh, snmp=snmp).collect_target(
        _target("192.0.2.1", "ssh_probe", "snmp")
    )
    assert snapshot.platform.vendor == "juniper"
    assert snapshot.platform.os_name == "Junos OS"  # not "OpenSSH"


def test_an_old_openssh_is_below_the_floor() -> None:
    old = PlatformInfo(vendor="linux", os_name="OpenSSH", os_version="8.9p1")
    findings = evaluate_host(HostSnapshot(platform=old), default_registry())
    assert any("below" in f.description for f in findings if f.protocol == "ssh")


# -- vendor path notes ----------------------------------------------------------------

FEATURE = PqcFeature(
    protocol="ssh",
    feature="Hybrid ML-KEM SSH key exchange",
    since="8.0.0",
    enable="set ssh-kex-algo",
    source="https://example.com/doc",
    checked_on=date(2026, 12, 9),
)


def test_note_says_which_release_has_the_feature() -> None:
    old = vendor_path_note(FEATURE, "7.4.3")
    assert "first in release 8.0.0; installed 7.4.3" in old
    assert "Enable: set ssh-kex-algo." in old and "https://example.com/doc (read 2026-12-09)" in old
    assert "present in the installed release 8.1.0" in vendor_path_note(FEATURE, "8.1.0")
    assert "installed release not known" in vendor_path_note(FEATURE, None)


def test_note_records_a_documented_absence() -> None:
    gap = FEATURE.model_copy(update={"since": None, "applies_to": "none in 12.1", "enable": None})
    text = vendor_path_note(gap, "12.1.0")
    assert "no release is documented" in text and "none in 12.1" in text


def test_notes_skip_compliant_and_absent_pillars() -> None:
    rules = REGISTRY.select_platform(PlatformInfo(vendor="fortinet", os_name="FortiOS"))
    tiers = {
        MatrixPillar.SSH_KEX: CnsaTier.COMPLIANT,
        MatrixPillar.HTTPS_KEX: CnsaTier.EXPOSED,
    }
    notes = vendor_path_notes(rules, "7.4.3", tiers)
    assert set(notes) == {MatrixPillar.HTTPS_KEX}  # no IKE pillar, SSH already post-quantum
    assert vendor_path_notes(None, "1", tiers) == {}


def test_the_matrix_carries_the_vendor_path_without_changing_a_tier() -> None:
    info = PlatformInfo(vendor="fortinet", os_name="FortiOS", os_version="7.4.3")
    snapshot = HostSnapshot(platform=info)
    plain = evaluate_matrix(snapshot)
    with_rules = evaluate_matrix(snapshot, rules=REGISTRY.select_platform(info))
    assert with_rules.matrix.cnsa_approval == plain.matrix.cnsa_approval
    ssh_notes = with_rules.matrix.pillars[MatrixPillar.SSH_KEX].notes
    assert any("Vendor path" in n and "8.0.0" in n for n in ssh_notes)
    assert not any("Vendor path" in n for n in plain.matrix.pillars[MatrixPillar.SSH_KEX].notes)
