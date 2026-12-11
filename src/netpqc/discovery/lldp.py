"""LLDP / CDP neighbors and the topology crawl policy.

Sources:
- SNMP LLDP-MIB: lldpRemTable (1.0.8802.1.1.2.1.4.1) and lldpRemManAddrTable
  (1.0.8802.1.1.2.1.4.2); CISCO-CDP-MIB cdpCacheTable is in ``neighbors.py``.
- YANG: openconfig-lldp / ieee802-dot1ab-lldp, parsed in ``model_driven.py``.
- CLI: Cisco ``show lldp neighbors detail``.

The crawler never decides on its own what is in scope: a neighbor is queued
only if its management IP is inside ``CrawlPolicy.allowlist`` (the scan's CIDR
targets or an explicit crawl allowlist), within ``max_depth`` hops of a seed,
and the scan's host cap is not reached.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from netpqc.collectors.base import Neighbor
from netpqc.core.observations import SOURCE_SNMP, SOURCE_SSH_CLI
from netpqc.discovery.fingerprint import vendor_from_sys_descr

LLDP_REM_TABLE_OID = "1.0.8802.1.1.2.1.4.1.1"  # lldpRemEntry
LLDP_REM_MAN_ADDR_OID = "1.0.8802.1.1.2.1.4.2.1"  # lldpRemManAddrEntry
_REM_COLUMNS = {
    "4": "chassis_subtype",
    "5": "chassis_id",
    "7": "port_id",
    "8": "port_description",
    "9": "system_name",
    "10": "system_description",
}
MAX_CRAWL_DEPTH = 3

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _text(value: bytes | str) -> str:
    if isinstance(value, str):
        return value.strip()
    if value and all(32 <= b < 127 for b in value):
        return value.decode("ascii").strip()
    return ":".join(f"{b:02x}" for b in value)  # MAC-style chassis / port IDs


def _address_from_index(parts: list[str]) -> str | None:
    """lldpRemManAddrSubtype.lldpRemManAddr from an OID index (length-prefixed or not)."""
    if not parts:
        return None
    subtype, rest = parts[0], [int(p) for p in parts[1:] if p.isdigit()]
    expected = {"1": 4, "2": 16}.get(subtype)
    if expected is None:
        return None
    if len(rest) == expected + 1 and rest[0] == expected:
        rest = rest[1:]
    if len(rest) != expected:
        return None
    return str(ipaddress.ip_address(bytes(rest)))


def parse_lldp_mib(
    rem_rows: Mapping[str, bytes | str], man_addr_rows: Mapping[str, bytes | str] | None = None
) -> list[Neighbor]:
    """Neighbors from walks of lldpRemTable and (optionally) lldpRemManAddrTable."""
    entries: dict[str, dict[str, str]] = {}
    prefix = LLDP_REM_TABLE_OID + "."
    for oid, value in rem_rows.items():
        column, _, index = oid.lstrip(".").removeprefix(prefix).partition(".")
        name = _REM_COLUMNS.get(column)
        if name and index:
            entries.setdefault(index, {})[name] = _text(value)

    addresses: dict[str, str] = {}
    prefix = LLDP_REM_MAN_ADDR_OID + "."
    for oid in man_addr_rows or {}:
        parts = oid.lstrip(".").removeprefix(prefix).split(".")
        # column, timeMark, localPortNum, remIndex, addrSubtype, [len], addr...
        if len(parts) < 6:
            continue
        index = ".".join(parts[1:4])
        address = _address_from_index(parts[4:])
        if address:
            addresses.setdefault(index, address)

    neighbors = []
    for index, fields in entries.items():
        device_id = fields.get("system_name") or fields.get("chassis_id")
        if not device_id:
            continue
        neighbors.append(
            Neighbor(
                protocol="lldp",
                device_id=device_id,
                chassis_id=fields.get("chassis_id"),
                address=addresses.get(index),
                remote_interface=fields.get("port_id"),
                software=fields.get("system_description"),
                source=SOURCE_SNMP,
            )
        )
    return neighbors


_CLI_FIELDS = {
    "chassis id": "chassis_id",
    "port id": "port_id",
    "system name": "system_name",
    "local intf": "local_interface",
}


def parse_lldp_neighbors_detail(output: str) -> list[Neighbor]:
    """Cisco IOS / IOS-XE ``show lldp neighbors detail``."""
    neighbors = []
    for block in re.split(r"^-{10,}\s*$", output, flags=re.MULTILINE):
        fields: dict[str, str] = {}
        lines = block.splitlines()
        for i, line in enumerate(lines):
            key, sep, value = line.partition(":")
            key = key.strip().lower()
            if sep and key in _CLI_FIELDS and value.strip():
                fields.setdefault(_CLI_FIELDS[key], value.strip())
            elif key == "system description" and i + 1 < len(lines):
                fields.setdefault("software", (value.strip() or lines[i + 1].strip()))
            elif key == "ip" and value.strip():
                fields.setdefault("address", value.strip())  # under "Management Addresses:"
        device_id = fields.get("system_name") or fields.get("chassis_id")
        if not device_id:
            continue
        neighbors.append(
            Neighbor(
                protocol="lldp",
                device_id=device_id,
                chassis_id=fields.get("chassis_id"),
                address=fields.get("address"),
                local_interface=fields.get("local_interface"),
                remote_interface=fields.get("port_id"),
                software=fields.get("software"),
                source=SOURCE_SSH_CLI,
            )
        )
    return neighbors


# -- crawl policy ---------------------------------------------------------------------


@dataclass(frozen=True)
class CrawlCandidate:
    address: str
    parent: str
    depth: int
    vendor: str | None
    device_id: str


@dataclass(frozen=True)
class CrawlPolicy:
    max_depth: int
    allowlist: tuple[Network, ...]
    max_hosts: int

    def __post_init__(self) -> None:
        if not 0 <= self.max_depth <= MAX_CRAWL_DEPTH:
            raise ValueError(f"max_depth must be between 0 and {MAX_CRAWL_DEPTH}")

    @classmethod
    def from_targets(
        cls, max_depth: int, targets: Iterable[str], explicit: Sequence[str], max_hosts: int
    ) -> CrawlPolicy:
        """Allowlist = explicit networks, else the CIDR targets (not single hosts)."""
        networks: list[Network] = [ipaddress.ip_network(n, strict=False) for n in explicit]
        if not networks:
            for target in targets:
                try:
                    network = ipaddress.ip_network(target, strict=False)
                except ValueError:
                    continue  # hostnames never widen the scope
                if network.num_addresses > 1:
                    networks.append(network)
        return cls(max_depth=max_depth, allowlist=tuple(networks), max_hosts=max_hosts)

    def allows(self, address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
            return False
        return any(ip in network for network in self.allowlist)

    def candidates(
        self,
        parent: str,
        neighbors: Iterable[Neighbor],
        parent_depth: int,
        seen: set[str],
        host_count: int,
    ) -> list[CrawlCandidate]:
        """Neighbors to add to the scan; ``seen`` is updated with the ones returned."""
        depth = parent_depth + 1
        if depth > self.max_depth:
            return []
        found: list[CrawlCandidate] = []
        for neighbor in neighbors:
            address = neighbor.address
            if not address or address in seen or not self.allows(address):
                continue
            if host_count + len(found) >= self.max_hosts:
                break
            seen.add(address)
            vendor = vendor_from_sys_descr(neighbor.platform) or vendor_from_sys_descr(
                neighbor.software
            )
            found.append(CrawlCandidate(address, parent, depth, vendor, neighbor.device_id))
        return found
