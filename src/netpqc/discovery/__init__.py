"""Discovery: identify hosts, collect from them, and record neighbors.

Entry point: ``DiscoveryOrchestrator`` (see ``orchestrator.py``).
"""

from netpqc.discovery.fingerprint import (
    Detection,
    SnmpClient,
    VendorDetector,
    read_ssh_banner,
    vendor_from_ssh_banner,
    vendor_from_sys_descr,
)
from netpqc.discovery.neighbors import merge_neighbors, parse_cdp_cache_table
from netpqc.discovery.orchestrator import (
    MAX_CONCURRENCY,
    DiscoveryOrchestrator,
    DiscoverySettings,
    HostCollectionError,
)
from netpqc.discovery.snmp import PysnmpClient, SnmpSettings, load_snmp_client

__all__ = [
    "MAX_CONCURRENCY",
    "Detection",
    "DiscoveryOrchestrator",
    "DiscoverySettings",
    "HostCollectionError",
    "PysnmpClient",
    "SnmpClient",
    "SnmpSettings",
    "VendorDetector",
    "load_snmp_client",
    "merge_neighbors",
    "parse_cdp_cache_table",
    "read_ssh_banner",
    "vendor_from_ssh_banner",
    "vendor_from_sys_descr",
]
