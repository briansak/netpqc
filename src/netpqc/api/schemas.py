"""Request and response schemas for the HTTP API."""

from __future__ import annotations

import ipaddress
import os
import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

from netpqc.collectors import DeviceCredentials, registered_vendors
from netpqc.collectors.base import CollectorError
from netpqc.collectors.sshkeys import MAX_KEY_CHARS, load_private_key
from netpqc.core.observations import ProbeStep
from netpqc.db.models import (
    CnsaTier,
    EvalStandard,
    FindingCategory,
    MatrixPillar,
    PQCStatus,
    ScanStatus,
    Severity,
    ThreatVector,
)
from netpqc.discovery.ipam import DeviceInventory, IpamFilters, IpamKind, SkippedDevice
from netpqc.discovery.lldp import MAX_CRAWL_DEPTH
from netpqc.discovery.methods import (
    MAX_HOSTS_PER_SCAN,
    MAX_TARGETS_PER_REQUEST,
    NEIGHBOR_METHODS,
    DiscoveryMethod,
    normalize_methods,
)
from netpqc.discovery.snmp import SnmpSettings, snmp_settings_from_env
from netpqc.evaluators.coverage import HostCoverage
from netpqc.evaluators.support import Support, SupportGroup

__all__ = ["MAX_HOSTS_PER_SCAN"]  # re-exported; upper bound on hosts per scan

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
_SNMP_SHARED_ENV = ("NETPQC_SNMP_PORT", "NETPQC_SNMP_TIMEOUT")
_TOKEN = re.compile(r"^[\x21-\x7e]+$")
# Fully qualified DNS name (at least two labels, non-numeric TLD), e.g. "example.internal".
_DNS_NAME = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
# An LLDP crawl allowlist entry may not be larger than this many addresses.
MAX_CRAWL_NETWORK_SIZE = 65536
# Hosts or ranges one scan may give their own login.
MAX_HOST_LOGINS = 32


def _parse_network(value: str) -> Network:
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address or CIDR range: {value!r}") from exc


def _normalize_target(value: str) -> str:
    """IP / CIDR in canonical form, or a lower-case DNS name."""
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError:
        name = value.strip().lower().rstrip(".")
        if _DNS_NAME.match(name):
            return name
    raise ValueError(f"Invalid IP address, CIDR range or DNS name: {value!r}")


def _is_name(target: str) -> bool:
    return bool(_DNS_NAME.match(target))


def _host_addresses(network: Network) -> list[str]:
    # hosts() skips network/broadcast addresses; /32, /128 and /31 still yield hosts.
    return [str(a) for a in network.hosts()] or [str(network.network_address)]


def _vendor_key(vendor: str) -> str:
    vendors = registered_vendors()
    key = vendor.strip().lower()
    if key not in vendors:
        raise ValueError(f"Unknown vendor {vendor!r} (known: {', '.join(vendors)})")
    return key


class TargetSpec(BaseModel):
    """A target with its own vendor and discovery methods."""

    model_config = ConfigDict(extra="forbid")

    target: str  # IP, CIDR range or DNS name
    vendor: str | None = None
    discovery_methods: list[DiscoveryMethod] | None = Field(default=None, min_length=1)
    # DCIM metadata (e.g. from NetBox); single-host targets only.
    inventory: DeviceInventory | None = None

    @field_validator("target")
    @classmethod
    def _validate_target(cls, value: str) -> str:
        return _normalize_target(value)

    @field_validator("vendor")
    @classmethod
    def _validate_vendor(cls, value: str | None) -> str | None:
        return None if value is None else _vendor_key(value)

    @model_validator(mode="after")
    def _single_host_inventory(self) -> TargetSpec:
        if self.inventory is not None and not (
            _is_name(self.target) or _parse_network(self.target).num_addresses == 1
        ):
            raise ValueError("inventory is only allowed for a single-host target")
        return self


class DeviceLogin(BaseModel):
    """A device login for one scan: a password, or a private key (PKI) for SSH.

    Held in memory while the scan runs; never stored, logged or returned. A key
    login applies to SSH and NETCONF; RESTCONF needs a password.
    """

    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=128)
    method: Literal["password", "key"]
    password: SecretStr | None = None
    private_key: SecretStr | None = Field(default=None, repr=False)
    passphrase: SecretStr | None = None  # for an encrypted private key
    certificate: SecretStr | None = None  # OpenSSH user certificate (key login only)

    @field_validator("username")
    @classmethod
    def _username(cls, value: str) -> str:
        value = value.strip()
        if not value or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
            raise ValueError("username must be printable text")
        return value

    @model_validator(mode="after")
    def _consistent(self) -> DeviceLogin:
        def given(secret: SecretStr | None) -> bool:
            return secret is not None and bool(secret.get_secret_value().strip())

        if self.method == "password":
            if not self.password or not self.password.get_secret_value():
                raise ValueError("a password login needs a password")
            if any(given(s) for s in (self.private_key, self.passphrase, self.certificate)):
                raise ValueError("a password login takes no key, passphrase or certificate")
            return self
        if not given(self.private_key):
            raise ValueError("a key login needs a private key")
        if given(self.password):
            raise ValueError("a key login takes no password")
        assert self.private_key is not None
        if len(self.private_key.get_secret_value()) > MAX_KEY_CHARS:
            raise ValueError("private key is too large")
        try:  # the key must parse, and decrypt with the passphrase, before the scan starts
            load_private_key(self.credentials())
        except CollectorError as exc:
            raise ValueError(str(exc)) from None
        return self

    def credentials(self) -> DeviceCredentials:
        if self.method == "password":
            return DeviceCredentials(username=self.username, password=self.password)
        return DeviceCredentials(
            username=self.username,
            private_key=self.private_key,
            key_passphrase=self.passphrase if self.passphrase else None,
            certificate=self.certificate if self.certificate else None,
        )


class HostLogin(BaseModel):
    """A login for one host or address range, used instead of the scan's login for them.

    Same rules and handling as ``DeviceLogin``: held in memory while the scan runs, never
    stored, logged or returned. ``target`` is an IP, a CIDR range or a DNS name.
    """

    model_config = ConfigDict(extra="forbid")

    target: str
    login: DeviceLogin

    @field_validator("target")
    @classmethod
    def _validate_target(cls, value: str) -> str:
        return _normalize_target(value)


def _covers(entry: str, target: str) -> bool:
    """Whether a host login entry can apply to a scan target (a name only matches itself)."""
    if _is_name(entry) or _is_name(target):
        return entry == target
    return _parse_network(entry).overlaps(_parse_network(target))


class SnmpLogin(BaseModel):
    """SNMP credentials for one scan: v2c (community) or v3 (authPriv).

    Held in memory while the scan runs; never stored, logged or returned. v2c sends
    the community in cleartext, so use it on lab networks only.
    """

    model_config = ConfigDict(extra="forbid")

    version: Literal["3", "2c"]
    community: SecretStr | None = None  # v2c
    username: str | None = Field(default=None, max_length=128)  # v3
    auth_protocol: Literal["sha", "sha256"] = "sha"
    auth_key: SecretStr | None = None
    priv_key: SecretStr | None = None

    @model_validator(mode="after")
    def _consistent(self) -> SnmpLogin:
        def text(secret: SecretStr | None) -> str:
            return secret.get_secret_value() if secret else ""

        if self.version == "2c":
            community = text(self.community)
            if not community:
                raise ValueError("an SNMPv2c login needs a community string")
            if len(community) > 255 or not community.isprintable() or not community.isascii():
                raise ValueError("the community string must be printable ASCII (at most 255)")
            if self.username or self.auth_key or self.priv_key:
                raise ValueError("an SNMPv2c login takes only a community string")
            return self
        if self.community:
            raise ValueError("an SNMPv3 login takes no community string")
        if not (self.username or "").strip():
            raise ValueError("an SNMPv3 login needs a username")
        for name, secret in (("authentication", self.auth_key), ("privacy", self.priv_key)):
            if len(text(secret)) < 8:  # RFC 3414 minimum; authPriv only
                raise ValueError(f"the SNMPv3 {name} passphrase must be at least 8 characters")
        return self

    def settings(self) -> SnmpSettings:
        """Validated settings; port and timeout follow NETPQC_SNMP_PORT / _TIMEOUT."""
        env = {k: v for k, v in os.environ.items() if k in _SNMP_SHARED_ENV}
        env["NETPQC_SNMP_VERSION"] = self.version
        if self.version == "2c":
            env["NETPQC_SNMP_COMMUNITY"] = (
                self.community.get_secret_value() if self.community else ""
            )
        else:
            assert self.username and self.auth_key and self.priv_key
            env.update(
                NETPQC_SNMP_USERNAME=self.username.strip(),
                NETPQC_SNMP_AUTH_KEY=self.auth_key.get_secret_value(),
                NETPQC_SNMP_PRIV_KEY=self.priv_key.get_secret_value(),
                NETPQC_SNMP_AUTH_PROTOCOL=self.auth_protocol,
            )
        settings = snmp_settings_from_env(env)
        assert settings is not None
        return settings


class ScanRequest(BaseModel):
    """What to scan, and optionally logins to use for this scan only."""

    model_config = ConfigDict(extra="forbid")

    # IPs, CIDR ranges or DNS names ("10.0.0.1", "10.0.0.0/24", "fw.example.internal"),
    # or TargetSpec objects for per-target vendor and methods.
    targets: list[str | TargetSpec] = Field(min_length=1, max_length=MAX_TARGETS_PER_REQUEST)
    # Optional {ip or cidr: vendor}; the most specific matching entry wins.
    vendor_hints: dict[str, str] = Field(default_factory=dict, max_length=256)
    # Methods for targets without their own; default ["ssh"].
    discovery_methods: list[DiscoveryMethod] | None = Field(default=None, min_length=1)
    # Hops an LLDP crawl may go from a seed (default 1 with lldp_crawl, else 0).
    lldp_max_depth: int | None = Field(default=None, ge=0, le=MAX_CRAWL_DEPTH)
    # Networks the crawl may enter; default: the CIDR targets of this request.
    crawl_allowlist: list[str] = Field(default_factory=list, max_length=64)
    # Adds one finding per risk matrix pillar, scored against this standard.
    eval_standard: EvalStandard | None = None
    # Used instead of the server's configured credentials; not stored.
    login: DeviceLogin | None = None
    # A login for specific hosts or ranges, used instead of `login` (or the server's
    # credentials) for the hosts it matches. The most specific entry wins. Not stored.
    host_logins: list[HostLogin] = Field(default_factory=list, max_length=MAX_HOST_LOGINS)
    snmp: SnmpLogin | None = None
    # Put the scan in this environment (see /environments). Default: none.
    environment_id: int | None = Field(default=None, ge=1)
    # A note to tell this scan from others, and to group it into an environment later.
    description: str = Field(default="", max_length=500)

    @field_validator("description")
    @classmethod
    def _clean_description(cls, value: str) -> str:
        return clean_text(value)

    @model_validator(mode="after")
    def _check_host_logins(self) -> ScanRequest:
        seen: set[str] = set()
        scope = [t if isinstance(t, str) else t.target for t in self.targets]
        scope += self.crawl_allowlist
        for entry in self.host_logins:
            if entry.target in seen:
                raise ValueError(f"host_logins lists {entry.target} more than once")
            seen.add(entry.target)
            if not any(_covers(entry.target, item) for item in scope):
                raise ValueError(
                    f"host_logins entry {entry.target} matches none of the targets or the crawl "
                    "allowlist, so it would never be used"
                )
        return self

    def host_credentials(self) -> list[tuple[str, DeviceCredentials]]:
        """(target, credentials) for each host login, to hand to the runner."""
        return [(entry.target, entry.login.credentials()) for entry in self.host_logins]

    @field_validator("targets")
    @classmethod
    def _validate_targets(cls, value: list[str | TargetSpec]) -> list[str | TargetSpec]:
        return [item if isinstance(item, TargetSpec) else _normalize_target(item) for item in value]

    @field_validator("crawl_allowlist")
    @classmethod
    def _validate_allowlist(cls, value: list[str]) -> list[str]:
        networks = [_parse_network(item) for item in value]
        for network in networks:
            if network.num_addresses > MAX_CRAWL_NETWORK_SIZE:
                raise ValueError(
                    f"crawl_allowlist network {network} is larger than "
                    f"{MAX_CRAWL_NETWORK_SIZE} addresses"
                )
        return [str(n) for n in networks]

    @field_validator("vendor_hints")
    @classmethod
    def _validate_hints(cls, value: dict[str, str]) -> dict[str, str]:
        return {str(_parse_network(target)): _vendor_key(v) for target, v in value.items()}

    @model_validator(mode="after")
    def _limit_hosts(self) -> ScanRequest:
        # Reject huge ranges before expanding them; hosts() drops at most two
        # addresses (network and broadcast) per target.
        networks = [_parse_network(t) for t in self.target_strings() if not _is_name(t)]
        total = sum(n.num_addresses for n in networks) + len(self.targets) - len(networks)
        if total - 2 * len(self.targets) > MAX_HOSTS_PER_SCAN:
            raise ValueError(f"Targets expand to more than {MAX_HOSTS_PER_SCAN} hosts")
        if len(self.addresses()) > MAX_HOSTS_PER_SCAN:
            raise ValueError(f"Targets expand to more than {MAX_HOSTS_PER_SCAN} hosts")
        return self

    @model_validator(mode="after")
    def _check_crawl(self) -> ScanRequest:
        plans = [self._methods_for(t) for t in self.targets]
        crawling = [m for m in plans if "lldp_crawl" in m]
        if not crawling:
            if self.lldp_max_depth:
                raise ValueError("lldp_max_depth needs the lldp_crawl discovery method")
            return self
        if self.lldp_max_depth == 0:
            raise ValueError("lldp_crawl needs lldp_max_depth of at least 1")
        if any(not m & NEIGHBOR_METHODS for m in crawling):
            raise ValueError(
                "lldp_crawl needs a neighbor source: one of " + ", ".join(sorted(NEIGHBOR_METHODS))
            )
        has_range = any(
            not _is_name(t) and _parse_network(t).num_addresses > 1 for t in self.target_strings()
        )
        if not (self.crawl_allowlist or has_range):
            raise ValueError(
                "lldp_crawl needs a crawl_allowlist or a CIDR target to bound the crawl"
            )
        return self

    def _methods_for(self, target: str | TargetSpec) -> frozenset[str]:
        own = target.discovery_methods if isinstance(target, TargetSpec) else None
        return normalize_methods(own or self.discovery_methods)

    @property
    def max_depth(self) -> int:
        if self.lldp_max_depth is not None:
            return self.lldp_max_depth
        return 1 if any("lldp_crawl" in self._methods_for(t) for t in self.targets) else 0

    def target_strings(self) -> list[str]:
        return [t.target if isinstance(t, TargetSpec) else t for t in self.targets]

    def plan(self) -> list[tuple[str, str | None, list[str] | None]]:
        """(address, vendor hint, methods or None for the scan default) per unique host."""
        seen: dict[str, tuple[str | None, list[str] | None]] = {}
        for target in self.targets:
            spec = target if isinstance(target, TargetSpec) else None
            text = spec.target if spec else str(target)
            own: list[str] | None = (
                list(spec.discovery_methods) if spec and spec.discovery_methods else None
            )
            addresses = [text] if _is_name(text) else _host_addresses(_parse_network(text))
            for address in addresses:
                vendor = (spec.vendor if spec else None) or self.vendor_hint_for(address)
                seen.setdefault(address, (vendor, own))
        return [(address, vendor, own) for address, (vendor, own) in seen.items()]

    def addresses(self) -> list[str]:
        """Unique host addresses (and DNS names) from all targets, in request order."""
        return [address for address, _, _ in self.plan()]

    def inventory_for(self, address: str) -> DeviceInventory | None:
        """DCIM metadata of the first single-host target for this address, if any."""
        for target in self.targets:
            if isinstance(target, TargetSpec) and target.inventory is not None:
                text = target.target
                host = text if _is_name(text) else _host_addresses(_parse_network(text))[0]
                if host == address:
                    return target.inventory
        return None

    def vendor_hint_for(self, address: str) -> str | None:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return None  # DNS names take their vendor from a TargetSpec
        matches = [
            (net.prefixlen, vendor)
            for target, vendor in self.vendor_hints.items()
            if ip in (net := _parse_network(target))
        ]
        return max(matches)[1] if matches else None


class ScanResponse(BaseModel):
    scan_id: int
    status: ScanStatus
    targets: list[str]
    host_count: int
    message: str


class IpamSyncRequest(IpamFilters):
    """Stage the devices matching these DCIM filters as scan targets."""

    model_config = ConfigDict(extra="forbid")

    # Default: whichever IPAM is configured (NetBox first).
    source: IpamKind | None = None
    # Scan each device's OOB IP instead of its primary IP, or in addition to it.
    prefer_oob: bool = False
    include_oob_targets: bool = False
    # Add ikev2 for firewall / VPN roles and use redfish for BMC / OOB targets.
    auto_methods: bool = True
    # Methods for in-band targets; default ["ssh"].
    discovery_methods: list[DiscoveryMethod] | None = Field(default=None, min_length=1)
    eval_standard: EvalStandard | None = None
    # Only list the targets that would be scanned.
    dry_run: bool = False

    @field_validator("discovery_methods")
    @classmethod
    def _no_crawl(cls, value: list[DiscoveryMethod] | None) -> list[DiscoveryMethod] | None:
        if value and "lldp_crawl" in value:
            raise ValueError("lldp_crawl is not supported for IPAM-seeded scans")
        return value

    @model_validator(mode="after")
    def _needs_filter(self) -> IpamSyncRequest:
        if not self.any():
            raise ValueError("At least one filter (site, tenant, role, platform, tag) is required")
        return self

    def filters(self) -> IpamFilters:
        return IpamFilters.model_validate(self.model_dump(include=set(IpamFilters.model_fields)))


class StagedTarget(BaseModel):
    address: str
    vendor: str | None
    discovery_methods: list[str]
    inventory: DeviceInventory


class IpamSyncResponse(BaseModel):
    source: IpamKind
    device_count: int  # devices the IPAM returned for the filters
    truncated: bool  # more devices matched than one scan may hold
    targets: list[StagedTarget]
    skipped: list[SkippedDevice]
    scan: ScanResponse | None = None  # None for dry_run


class IpamConnectRequest(BaseModel):
    """Connect the running server to a NetBox or Nautobot (``PUT /ipam/{kind}``)."""

    model_config = ConfigDict(extra="forbid")

    # "netbox.example.net", "10.0.0.5:8443" or a full base URL; https:// is assumed.
    url: str = Field(min_length=1, max_length=500)
    # A read-only API token. Held in server memory only and never returned.
    token: SecretStr = Field(min_length=1, max_length=512)
    verify_tls: bool = True
    # Plain http would send the token in clear text.
    allow_http: bool = False

    @field_validator("token")
    @classmethod
    def _clean_token(cls, value: SecretStr) -> SecretStr:
        # Pasted tokens often carry a trailing newline or space. Anything but visible
        # ASCII cannot be in an Authorization header (and could split it).
        token = value.get_secret_value().strip()
        if not token or not _TOKEN.match(token):
            raise ValueError("The API token must be non-empty, visible ASCII without spaces")
        return SecretStr(token)


class IpamConnectionOut(BaseModel):
    """A connected IPAM. The token is never included."""

    kind: IpamKind
    url: str
    # "session": connected in the dashboard (memory only); "environment": NETPQC_*_URL.
    origin: Literal["session", "environment"]
    verify_tls: bool
    allow_http: bool
    # Devices the IPAM reported when the connection was tested (None when only listed).
    device_count: int | None = None


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    category: FindingCategory
    protocol: str
    severity: Severity
    pqc_status: PQCStatus
    title: str
    description: str
    algorithm: str | None
    recommendation: str | None
    evidence: dict[str, Any] | None
    source: str | None = None
    matrix_pillar: MatrixPillar | None = None
    # NSA CSA PP-26-4956 tags (None on findings stored by older versions).
    threat_vector: ThreatVector | None = None
    csa_action_reference: str | None = None
    finding_code: str | None = None


class ScanHostOut(BaseModel):
    address: str
    hostname: str | None
    vendor: str | None
    model: str | None
    os_name: str | None
    os_version: str | None
    vendor_hint: str | None
    transport_status: PQCStatus | None
    platform_status: PQCStatus | None
    cnsa_status: CnsaTier | None = None
    discovery_methods: list[str] | None = None
    discovered_via: str | None = None
    depth: int = 0
    inventory: dict[str, Any] | None = None
    matrix: dict[str, Any] | None = None
    requires_isolation: bool = False
    isolation_reasons: list[str] = Field(default_factory=list)
    error: str | None
    evaluated_at: datetime | None
    findings: list[FindingOut]


class ScanSummary(BaseModel):
    id: int
    status: ScanStatus
    targets: list[str]
    vendor_hints: dict[str, str] | None
    collection_mode: str | None
    discovery_methods: list[str] | None = None
    lldp_max_depth: int = 0
    crawl_allowlist: list[str] | None = None
    eval_standard: EvalStandard | None = None
    ipam: dict[str, Any] | None = None
    host_count: int
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None
    environment_id: int | None = None
    description: str = ""


class ScanUpdate(BaseModel):
    """What can be changed on a scan after it was made: its description."""

    model_config = ConfigDict(extra="forbid")

    description: str = Field(max_length=500)

    @field_validator("description")
    @classmethod
    def _clean_description(cls, value: str) -> str:
        return clean_text(value)


class ScanDetail(ScanSummary):
    hosts: list[ScanHostOut]


# -- report --------------------------------------------------------------------

# Hosts whose pillar status is still None (pending, interrupted, or never reached).
NOT_EVALUATED = "not_evaluated"


class PillarSummary(BaseModel):
    """Counts for one pillar. Every status and severity is present, zero or not."""

    # Worst status per host, plus NOT_EVALUATED.
    hosts_by_status: dict[str, int]
    findings_by_status: dict[str, int]
    findings_by_severity: dict[str, int]


class FleetSummary(BaseModel):
    host_count: int
    hosts_evaluated: int
    hosts_failed: int  # collection or evaluation error recorded
    pillars: dict[FindingCategory, PillarSummary]
    # Hosts per tier for each risk matrix pillar (overall rating = cnsa_approval).
    matrix: dict[MatrixPillar, dict[str, int]] = Field(default_factory=dict)
    # NSA CSA PP-26-4956. "Exposed" = quantum-vulnerable for that threat vector:
    # LEGACY_CNSA1 or EXPOSED_NON_APPROVED (classical-only cryptography).
    hndl_exposed_hosts_count: int = 0
    tnfl_exposed_hosts_count: int = 0
    # Hosts with requires_isolation (no software path to PQC, Action 6).
    containment_candidates_count: int = 0
    # Hosts per tier for each threat vector.
    threat_vectors: dict[ThreatVector, dict[str, int]] = Field(default_factory=dict)
    # Hosts per coverage level (none, wire, rules, config), and the same per vendor
    # ("unidentified" for hosts whose vendor is unknown).
    coverage: dict[str, int] = Field(default_factory=dict)
    coverage_by_vendor: dict[str, dict[str, int]] = Field(default_factory=dict)


class ReportFinding(BaseModel):
    category: FindingCategory
    protocol: str
    pqc_status: PQCStatus
    severity: Severity
    title: str
    description: str
    algorithm: str | None
    # FindingDraft.recommendation, as stored on the finding.
    remediation: str | None
    evidence: dict[str, Any] | None
    source: str | None = None
    matrix_pillar: MatrixPillar | None = None
    threat_vector: ThreatVector | None = None
    csa_action_reference: str | None = None
    finding_code: str | None = None


class ReportAssessment(BaseModel):
    """One rated algorithm, key, certificate or protocol version within a pillar."""

    name: str
    tier: CnsaTier
    kind: str | None = None  # "hybrid", "pqc", "classical", ...
    note: str | None = None


class ReportSignedComponent(BaseModel):
    """One signed part of the running software (a package, the system image, a boot loader)."""

    name: str
    image_type: str | None = None
    signature_algorithm: str | None = None
    variant: str | None = None
    hash_algorithm: str | None = None
    signer: str | None = None
    tier: CnsaTier | None = None
    note: str | None = None


class ReportPillar(BaseModel):
    tier: CnsaTier
    source: str | None = None
    assessments: list[ReportAssessment] = Field(default_factory=list)
    remediation: str | None = None
    notes: list[str] = Field(default_factory=list)
    # Does the endpoint accept a compliant option at all? enforced: only compliant ones;
    # configurable: a compliant one next to others (fix by configuration); unsupported: none
    # (upgrade or replace). None when the pillar offers no choice to classify.
    support: Support | None = None
    support_groups: list[SupportGroup] = Field(default_factory=list)


class CertificateTelemetry(BaseModel):
    """Public facts of one certificate (no private data)."""

    where: str  # "tls tcp/443", "config", "bmc https"
    subject: str | None = None
    issuer: str | None = None
    public_key: str  # e.g. "EC secp384r1", "RSA-2048", "ML-DSA-87"
    signature_algorithm: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    dns_names: list[str] = Field(default_factory=list)
    sct_count: int = 0
    self_signed: bool = False


class ChainCertificateTelemetry(BaseModel):
    """One certificate of the chain a server sent."""

    role: str  # "leaf", "intermediate" or "root"
    subject: str | None = None
    issuer: str | None = None
    public_key: str  # e.g. "EC secp256r1"
    signature_algorithm: str | None = None
    not_after: datetime | None = None
    # What the rating needs, so a report can grade the CA without the certificate itself.
    key_algorithm: str
    curve: str | None = None
    key_bits: int | None = None
    signature_hash: str | None = None


class TlsTelemetry(BaseModel):
    port: int
    server_name: str | None = None
    versions: list[str] = Field(default_factory=list)
    groups: list[str] = Field(default_factory=list)  # accepted
    groups_tested: int = 0
    negotiated_cipher: str | None = None
    # Every suite the server accepted, per version, in the order it picked them.
    cipher_suites: dict[str, list[str]] = Field(default_factory=dict)
    certificate: CertificateTelemetry | None = None
    chain_length: int = 0
    # How complete the chain the server sent is (the scanner holds no trust store, so this
    # is never a trust verdict) and the certificates themselves, leaf first.
    chain_status: str | None = None
    chain: list[ChainCertificateTelemetry] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    # What the probe sent and what came back, in order (empty for older scans).
    transcript: list[ProbeStep] = Field(default_factory=list)


class SshHostKeyTelemetry(BaseModel):
    algorithm: str  # host key algorithm it was read with, e.g. "rsa-sha2-512"
    description: str  # e.g. "ssh-rsa 1024-bit", "ecdsa-sha2-nistp384 384-bit nistp384"
    fingerprint: str | None = None  # "SHA256:..."


class SshTelemetry(BaseModel):
    port: int
    banner: str | None = None
    kex_algorithms: list[str] = Field(default_factory=list)  # server preference order
    host_key_algorithms: list[str] = Field(default_factory=list)
    encryption_algorithms: list[str] = Field(default_factory=list)
    mac_algorithms: list[str] = Field(default_factory=list)
    host_keys: list[SshHostKeyTelemetry] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    transcript: list[ProbeStep] = Field(default_factory=list)


class IkeTelemetry(BaseModel):
    port: int
    ike_version: str | None = None
    # Transforms the responder selected, e.g. "aes256gcm16 / prfsha384 / ecp384 + mlkem1024".
    selected: str | None = None
    accepted_groups: list[str] = Field(default_factory=list)
    rejected_groups: list[str] = Field(default_factory=list)
    additional_key_exchanges: list[str] = Field(default_factory=list)
    additional_key_exchange_required: bool | None = None
    accepted_encryption: list[str] = Field(default_factory=list)
    accepted_prf: list[str] = Field(default_factory=list)
    accepted_integrity: list[str] = Field(default_factory=list)
    notifications: list[str] = Field(default_factory=list)
    vendor: str | None = None
    notes: list[str] = Field(default_factory=list)
    transcript: list[ProbeStep] = Field(default_factory=list)


class LinuxTelemetry(BaseModel):
    """What an authenticated Linux login read (non-root). Empty fields were not collected."""

    distribution: str | None = None  # e.g. "Ubuntu 22.04.5 LTS"
    # Package versions as the package manager reports them, plus "openssl (runtime)".
    packages: dict[str, str] = Field(default_factory=dict)
    listening_tcp_ports: list[int] = Field(default_factory=list)
    listening_tcp_collected: bool = False
    secure_boot_enabled: bool | None = None


class HostTelemetry(BaseModel):
    """Handshake and certificate observations behind the matrix ratings.

    Curated from the stored snapshot: only what any client on the network can
    observe (probe answers, certificates). Device configuration is not included.
    """

    tls: list[TlsTelemetry] = Field(default_factory=list)
    ssh: SshTelemetry | None = None
    ike: IkeTelemetry | None = None
    # Certificates read from the device (keystore, BMC) rather than a TLS handshake.
    certificates: list[CertificateTelemetry] = Field(default_factory=list)
    # Authenticated Linux login only (see netpqc.collectors.linux).
    linux: LinuxTelemetry | None = None


class ReportHost(BaseModel):
    address: str
    hostname: str | None
    vendor: str | None
    model: str | None
    os_name: str | None
    os_version: str | None
    transport_status: PQCStatus | None
    platform_status: PQCStatus | None
    cnsa_approval_status: CnsaTier | None = None
    # Worst support across the host's pillars and ciphers (see ReportPillar.support).
    support: Support | None = None
    # Tier per matrix pillar (ssh_kex, https_kex, host_key, cert_key).
    matrix_pillars: dict[MatrixPillar, CnsaTier] = Field(default_factory=dict)
    ssh_kex_algorithms: list[str] = Field(default_factory=list)
    tls_probed_groups: list[str] = Field(default_factory=list)
    host_key_details: list[str] = Field(default_factory=list)
    cert_key_details: list[str] = Field(default_factory=list)
    ike_details: list[str] = Field(default_factory=list)
    management_details: list[str] = Field(default_factory=list)
    # Protocols read from the device configuration, as "BGP neighbor 192.0.2.1 [tier]".
    protocol_details: list[str] = Field(default_factory=list)
    # e.g. ["tls tcp/443: TLSv1.3, TLSv1.2", "ssh tcp/22: 2.0"]
    protocol_versions: list[str] = Field(default_factory=list)
    # Exposure per threat vector: none, low, legacy_cnsa1, high, unknown, not_applicable.
    hndl_exposure: str | None = None
    tnfl_exposure: str | None = None
    requires_isolation: bool = False
    isolation_reasons: list[str] = Field(default_factory=list)
    # Provenance per snapshot component, e.g. {"ssh": "ssh_cli", "tls": "tls_probe"}.
    sources: dict[str, str] = Field(default_factory=dict)
    discovered_via: str | None = None
    inventory: dict[str, Any] | None = None
    # Every matrix pillar (cnsa_approval included) with its rated items and remediation.
    pillar_details: dict[MatrixPillar, ReportPillar] = Field(default_factory=dict)
    telemetry: HostTelemetry | None = None
    # Configured protocols (BGP, SNMP, MACsec, ...), each assessment's kind being its class:
    # asymmetric, symmetric_psk or weak. None when no configuration was collected.
    config_protocols: ReportPillar | None = None
    # Ciphers and MACs the host accepts (every suite, not only the negotiated one).
    symmetric: ReportPillar | None = None
    # Signatures on the running software, rated per component; informational for the tiers.
    software_signing: ReportPillar | None = None
    signed_components: list[ReportSignedComponent] = Field(default_factory=list)
    # What backed the verdict: wire probes, vendor rules, device configuration.
    coverage: HostCoverage | None = None
    evaluated_at: datetime | None = None
    error: str | None
    findings: list[ReportFinding]


class ScanReport(BaseModel):
    scan: ScanSummary
    generated_at: datetime
    summary: FleetSummary
    hosts: list[ReportHost]


class HealthResponse(BaseModel):
    status: str
    version: str


class UpdateStatus(BaseModel):
    """Where this server stands against the newest release (see ``netpqc.updates``)."""

    mode: Literal["manual", "auto", "off"]
    current_version: str
    latest_version: str | None = None
    update_available: bool
    checked_at: datetime | None = None
    error: str | None = None
    can_apply: bool
    apply_blocked_reason: str | None = None
    # Set once the checkout has moved to a newer release; the server still runs the old code.
    applied_version: str | None = None
    dependencies_changed: bool = False
    release_notes_url: str | None = None
    download_url: str | None = None


# -- environments --------------------------------------------------------------


def clean_text(value: str) -> str:
    """A user's note: surrounding blanks removed, control characters refused."""
    value = value.strip()
    if any(ord(ch) < 32 for ch in value):
        raise ValueError("control characters are not allowed")
    return value


class EnvironmentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64)
    description: str = Field(default="", max_length=500)

    @field_validator("name", "description")
    @classmethod
    def _stripped(cls, value: str) -> str:
        return clean_text(value)

    @field_validator("name")
    @classmethod
    def _named(cls, value: str) -> str:
        if not value:
            raise ValueError("a name is required")
        return value


class EnvironmentUpdate(BaseModel):
    """Rename an environment or change its description; fields left out are kept."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=64)
    description: str | None = Field(default=None, max_length=500)

    @field_validator("name", "description")
    @classmethod
    def _stripped(cls, value: str | None) -> str | None:
        return None if value is None else clean_text(value)

    @model_validator(mode="after")
    def _something_to_change(self) -> EnvironmentUpdate:
        if self.name is None and self.description is None:
            raise ValueError("give a name or a description")
        if self.name is not None and not self.name:
            raise ValueError("a name is required")
        return self


class EnvironmentOut(BaseModel):
    id: int
    name: str
    description: str
    created_at: datetime
    # Member scans, newest first.
    scan_ids: list[int] = Field(default_factory=list)
    # Distinct devices across the member scans.
    host_count: int = 0


class EnvironmentPart(BaseModel):
    """Where one part of a host came from: the scan, and when it was rated."""

    component: str
    scan_id: int
    observed_at: datetime
    age_days: int


class EnvironmentHost(ReportHost):
    # Newest first, one entry per part of the snapshot that the host's data came from.
    provenance: list[EnvironmentPart] = Field(default_factory=list)
    # Every scan of this environment that rated the host.
    scan_ids: list[int] = Field(default_factory=list)
    # Set when the newest scan of the host failed and older data is used instead.
    latest_error: str | None = None


class EnvironmentReport(ScanReport):
    """The combined report of an environment (see netpqc.environment)."""

    environment: EnvironmentOut
    # The member scans the report was built from, newest first.
    scans: list[ScanSummary] = Field(default_factory=list)
    hosts: list[EnvironmentHost]  # type: ignore[assignment]
