"""Neighbor (CDP/LLDP) helpers for the future crawler.

This phase only records neighbors on the host snapshot. It never adds them to
the scan: discovery does not go beyond the seed targets.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping

from netpqc.collectors.base import Neighbor

# CISCO-CDP-MIB::cdpCacheEntry
CDP_CACHE_ENTRY_OID = "1.3.6.1.4.1.9.9.23.1.2.1.1"
_CDP_COLUMNS = {
    "4": "address",  # cdpCacheAddress
    "5": "software",  # cdpCacheVersion
    "6": "device_id",  # cdpCacheDeviceId
    "7": "remote_interface",  # cdpCacheDevicePort
    "8": "platform",  # cdpCachePlatform
}


def _as_bytes(value: bytes | str) -> bytes:
    if isinstance(value, bytes):
        return value
    text = value.strip()
    if text.lower().startswith("0x"):
        try:
            return bytes.fromhex(text[2:])
        except ValueError:
            pass
    return text.encode()


def _as_text(value: bytes | str) -> str:
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value


def _decode_address(value: bytes | str) -> str | None:
    raw = _as_bytes(value)
    if len(raw) in (4, 16):
        return str(ipaddress.ip_address(raw))
    return None


def parse_cdp_cache_table(rows: Mapping[str, bytes | str]) -> list[Neighbor]:
    """Turn an SNMP walk of cdpCacheEntry ({oid: value}) into neighbors."""
    prefix = CDP_CACHE_ENTRY_OID + "."
    entries: dict[str, dict[str, str | None]] = {}
    for oid, value in rows.items():
        suffix = oid.lstrip(".").removeprefix(prefix)
        column, _, index = suffix.partition(".")
        field = _CDP_COLUMNS.get(column)
        if field is None or not index:
            continue
        decoded = _decode_address(value) if field == "address" else _as_text(value).strip()
        entries.setdefault(index, {})[field] = decoded

    neighbors = []
    for fields in entries.values():
        device_id = fields.pop("device_id", None)
        if device_id:
            neighbors.append(Neighbor(protocol="cdp", device_id=device_id, **fields))
    return neighbors


def merge_neighbors(*groups: Iterable[Neighbor]) -> list[Neighbor]:
    """Combine neighbor lists, keeping the first entry per (protocol, device_id)."""
    merged: dict[tuple[str, str], Neighbor] = {}
    for group in groups:
        for neighbor in group:
            merged.setdefault((neighbor.protocol, neighbor.device_id), neighbor)
    return list(merged.values())
