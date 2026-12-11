"""Discovery method names and the per-host collection plan."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Literal, get_args

DiscoveryMethod = Literal[
    "ssh",  # authenticated CLI (Netmiko), the original collection path
    "ssh_probe",  # unauthenticated SSH KEXINIT + host keys
    "tls_probe",  # unauthenticated TLS ClientHello probing
    "netconf",  # authenticated NETCONF <get> over SSH
    "restconf",  # authenticated RESTCONF GET /restconf/data/
    "snmp",  # sysDescr + LLDP-MIB / CISCO-CDP-MIB neighbor tables
    "lldp_crawl",  # scan allowlisted neighbors (requires a neighbor source)
    "ct_logs",  # crt.sh lookup for hostname targets (opt-in, third party)
    "ikev2",  # unauthenticated IKE_SA_INIT probing (UDP 500 / 4500)
    "redfish",  # BMC Redfish API (read-only GETs) plus a TLS probe of its port
]
DISCOVERY_METHODS: tuple[str, ...] = get_args(DiscoveryMethod)
# Seeds plus crawled neighbors; bounds the work (and the AAA load) of one scan.
MAX_HOSTS_PER_SCAN = 1024
# Entries in one scan request's target list (also the IPAM sync device limit).
MAX_TARGETS_PER_REQUEST = 256
DEFAULT_METHODS: tuple[DiscoveryMethod, ...] = ("ssh",)
# Methods that log in to the device and need the credential provider.
CREDENTIAL_METHODS = frozenset({"ssh", "netconf", "restconf"})
# Methods that find neighbors (needed by lldp_crawl).
NEIGHBOR_METHODS = frozenset({"ssh", "snmp", "netconf", "restconf"})


def normalize_methods(methods: Iterable[str] | None) -> frozenset[str]:
    selected = frozenset(methods or DEFAULT_METHODS)
    unknown = selected - set(DISCOVERY_METHODS)
    if unknown:
        raise ValueError(f"Unknown discovery method(s): {', '.join(sorted(unknown))}")
    return selected


@dataclass(frozen=True)
class HostTarget:
    """One host to collect and how."""

    address: str  # IP address or DNS name
    vendor: str | None = None
    methods: frozenset[str] = field(default_factory=lambda: frozenset(DEFAULT_METHODS))
