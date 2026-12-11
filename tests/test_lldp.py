"""LLDP neighbors (LLDP-MIB, CLI) and the crawl policy guards."""

from __future__ import annotations

import pytest

from netpqc.collectors.base import Neighbor
from netpqc.discovery.lldp import (
    LLDP_REM_MAN_ADDR_OID,
    LLDP_REM_TABLE_OID,
    CrawlPolicy,
    parse_lldp_mib,
    parse_lldp_neighbors_detail,
)

# lldpRemTable index: timeMark.localPortNum.remIndex
REM_ROWS: dict[str, bytes | str] = {
    f"{LLDP_REM_TABLE_OID}.4.0.12.1": b"\x04",
    f"{LLDP_REM_TABLE_OID}.5.0.12.1": bytes.fromhex("001122334455"),
    f"{LLDP_REM_TABLE_OID}.7.0.12.1": b"Gi1/0/48",
    f"{LLDP_REM_TABLE_OID}.9.0.12.1": b"dist-sw2.example.internal",
    f"{LLDP_REM_TABLE_OID}.10.0.12.1": "Cisco IOS Software, C9300 Software",
    f"{LLDP_REM_TABLE_OID}.5.0.13.2": bytes.fromhex("aabbccddeeff"),  # no system name
    f"{LLDP_REM_TABLE_OID}.10.0.13.2": "Juniper Networks, Inc. ex4300",
}
# lldpRemManAddrTable index: timeMark.localPortNum.remIndex.addrSubtype.[len.]addr
MAN_ADDR_ROWS: dict[str, bytes | str] = {
    f"{LLDP_REM_MAN_ADDR_OID}.3.0.12.1.1.4.10.0.0.2": b"\x02",  # length-prefixed IPv4
    f"{LLDP_REM_MAN_ADDR_OID}.3.0.13.2.1.10.0.0.3": b"\x02",  # IMPLIED (no length)
    f"{LLDP_REM_MAN_ADDR_OID}.3.0.14.3.6.4.1.2.3.4": b"\x02",  # unsupported subtype
}

CLI_OUTPUT = """\
Capability codes:
    (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device

------------------------------------------------
Local Intf: Gi1/0/1
Chassis id: 0011.2233.4455
Port id: Gi1/0/48
Port Description: uplink to core
System Name: dist-sw2

System Description:
Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4

Time remaining: 101 seconds
System Capabilities: B,R
Enabled Capabilities: B,R
Management Addresses:
    IP: 10.0.0.2
Auto Negotiation - not supported

------------------------------------------------
Local Intf: Gi1/0/2
Chassis id: 00aa.bbcc.ddee
Port id: 3
System Name - not advertised
System Description - not advertised
Management Addresses - not advertised

Total entries displayed: 2
"""


def test_parse_lldp_mib() -> None:
    first, second = parse_lldp_mib(REM_ROWS, MAN_ADDR_ROWS)
    assert first.device_id == "dist-sw2.example.internal"
    assert first.chassis_id == "00:11:22:33:44:55"
    assert (first.address, first.remote_interface, first.source) == ("10.0.0.2", "Gi1/0/48", "snmp")
    assert second.device_id == "aa:bb:cc:dd:ee:ff"  # chassis ID when no name
    assert second.address == "10.0.0.3"
    assert parse_lldp_mib({}, None) == []


def test_parse_lldp_cli() -> None:
    first, second = parse_lldp_neighbors_detail(CLI_OUTPUT)
    assert (first.device_id, first.address, first.local_interface) == (
        "dist-sw2",
        "10.0.0.2",
        "Gi1/0/1",
    )
    assert first.software is not None and first.software.startswith("Cisco IOS Software")
    assert first.chassis_id == "0011.2233.4455"
    assert (second.device_id, second.address) == ("00aa.bbcc.ddee", None)
    assert parse_lldp_neighbors_detail("% LLDP is not enabled") == []


# -- crawl policy --------------------------------------------------------------------------


def _neighbor(address: str | None, name: str = "n", platform: str | None = None) -> Neighbor:
    return Neighbor(protocol="lldp", device_id=name, address=address, platform=platform)


def test_crawl_policy_allowlist_comes_from_cidr_targets_only() -> None:
    policy = CrawlPolicy.from_targets(
        2, ["10.0.0.0/24", "10.9.9.9/32", "fw.example.internal"], [], max_hosts=100
    )
    assert [str(n) for n in policy.allowlist] == ["10.0.0.0/24"]
    explicit = CrawlPolicy.from_targets(1, ["10.0.0.0/24"], ["172.16.0.0/16"], max_hosts=100)
    assert [str(n) for n in explicit.allowlist] == ["172.16.0.0/16"]


def test_crawl_candidates() -> None:
    policy = CrawlPolicy.from_targets(1, ["10.0.0.0/24"], [], max_hosts=100)
    seen = {"10.0.0.1"}
    neighbors = [
        _neighbor("10.0.0.2", "sw2", platform="cisco WS-C3850"),
        _neighbor("10.0.0.1", "seed"),  # already scanned
        _neighbor("10.0.1.5", "outside"),  # not in the allowlist
        _neighbor("127.0.0.1", "loopback"),
        _neighbor("fe80::1", "link-local"),
        _neighbor(None, "no-address"),
        _neighbor("not-an-ip", "garbage"),
        _neighbor("10.0.0.2", "sw2-other-port"),  # duplicate address
    ]
    (candidate,) = policy.candidates("10.0.0.1", neighbors, 0, seen, host_count=1)
    assert (candidate.address, candidate.parent, candidate.depth) == ("10.0.0.2", "10.0.0.1", 1)
    assert candidate.vendor == "cisco"
    assert "10.0.0.2" in seen
    # Depth limit: neighbors of a depth-1 host are not crawled when max_depth is 1.
    assert policy.candidates("10.0.0.2", [_neighbor("10.0.0.3")], 1, seen, 2) == []


def test_crawl_respects_the_host_cap() -> None:
    policy = CrawlPolicy.from_targets(3, ["10.0.0.0/24"], [], max_hosts=3)
    neighbors = [_neighbor(f"10.0.0.{i}", f"n{i}") for i in range(2, 10)]
    found = policy.candidates("10.0.0.1", neighbors, 0, {"10.0.0.1"}, host_count=1)
    assert [c.address for c in found] == ["10.0.0.2", "10.0.0.3"]


def test_crawl_depth_is_bounded() -> None:
    with pytest.raises(ValueError):
        CrawlPolicy(max_depth=4, allowlist=(), max_hosts=10)
