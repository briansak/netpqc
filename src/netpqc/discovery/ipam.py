"""NetBox / Nautobot ingestion: scan targets from DCIM devices instead of subnets.

Configuration (one of the two; the dashboard's "Connect IPAM" is the same thing for the
running server, see ``api.ipam_connections``):

- NETPQC_NETBOX_URL and NETPQC_NETBOX_TOKEN (NetBox 3.x / 4.x)
- NETPQC_NAUTOBOT_URL and NETPQC_NAUTOBOT_TOKEN (Nautobot 2.x)

Optional: NETPQC_IPAM_VERIFY_TLS (default true), NETPQC_IPAM_CA_FILE,
NETPQC_IPAM_ALLOW_HTTP (default false; plain HTTP would expose the token).

``GET /api/dcim/devices/`` is filtered by site (Nautobot: location), tenant,
role, platform, tag and status (default active); several values of one filter
are ORed by the server. Each device's management address is its primary IP
(or its OOB IP with ``prefer_oob``). Devices without one are looked up in
``GET /api/ipam/ip-addresses/?device_id=...``, preferring active, non-VIP IPv4
addresses. Values are NetBox slugs, or Nautobot names.

DCIM metadata (manufacturer, platform, role, site, rack, tenant, tags) is kept
with each target and drives ``auto_methods``: firewall / VPN / SD-WAN roles or
tags add the ikev2 probe; BMC / OOB roles or tags (and OOB addresses) add
redfish.

Only GET requests are made, and only to the configured origin: pagination
links are re-anchored to the configured base URL, so the token cannot be sent
to another host. Redirects are not followed.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import ssl
import urllib.error
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from netpqc.collectors import registered_vendors
from netpqc.discovery.methods import MAX_TARGETS_PER_REQUEST
from netpqc.discovery.model_driven import HttpGet, https_get

IpamKind = Literal["netbox", "nautobot"]
IPAM_KINDS: tuple[IpamKind, ...] = ("netbox", "nautobot")
DEVICES_PATH = "/api/dcim/devices/"
IP_ADDRESSES_PATH = "/api/ipam/ip-addresses/"
_FILTER_VALUE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.:/+-]{0,99}$")
# Shared addresses would reach whichever device holds them at the time.
_SHARED_IP_ROLES = {"vip", "vrrp", "hsrp", "glbp", "carp", "anycast"}
_TRUE = {"1", "true", "yes", "on"}

IKE_KEYWORDS = frozenset(
    {"firewall", "fw", "vpn", "ipsec", "sdwan", "sd-wan", "wan-edge", "edge-router",
     "vpn-gateway", "vpn-concentrator", "security-gateway", "utm"}
)  # fmt: skip
BMC_KEYWORDS = frozenset(
    {"bmc", "oob", "out-of-band", "idrac", "ilo", "cimc", "ipmi", "xclarity", "openbmc"}
)
# Platform slugs / Nautobot network drivers that name the OS rather than the vendor.
_PLATFORM_VENDORS = {
    "ios": "cisco", "iosxe": "cisco", "ios-xe": "cisco", "ios_xe": "cisco", "nxos": "cisco",
    "nx-os": "cisco", "iosxr": "cisco", "ios-xr": "cisco", "asa": "cisco", "ftd": "cisco",
}  # fmt: skip


class IpamError(Exception):
    """The IPAM could not be queried. The message never contains the token."""


class IpamFilters(BaseModel):
    """DCIM device filters. Values are NetBox slugs or Nautobot names."""

    model_config = ConfigDict(extra="forbid")

    site: list[str] = Field(default_factory=list, max_length=32)
    tenant: list[str] = Field(default_factory=list, max_length=32)
    role: list[str] = Field(default_factory=list, max_length=32)
    platform: list[str] = Field(default_factory=list, max_length=32)
    tag: list[str] = Field(default_factory=list, max_length=32)
    status: str = "active"

    @field_validator("site", "tenant", "role", "platform", "tag")
    @classmethod
    def _values(cls, value: list[str]) -> list[str]:
        cleaned = [v.strip() for v in value if v.strip()]
        for item in cleaned:
            if not _FILTER_VALUE.match(item):
                raise ValueError(f"Invalid filter value {item!r}")
        return list(dict.fromkeys(cleaned))

    @field_validator("status")
    @classmethod
    def _status(cls, value: str) -> str:
        if not _FILTER_VALUE.match(value.strip()):
            raise ValueError(f"Invalid status {value!r}")
        return value.strip()

    def any(self) -> bool:
        return any((self.site, self.tenant, self.role, self.platform, self.tag))


class DeviceInventory(BaseModel):
    """DCIM metadata stored with a scan target (labels only, no secrets)."""

    model_config = ConfigDict(extra="forbid")

    source: str = Field(max_length=32)  # "netbox", "nautobot", or a free label
    device_id: str | None = Field(default=None, max_length=64)
    name: str | None = Field(default=None, max_length=255)
    manufacturer: str | None = Field(default=None, max_length=100)
    platform: str | None = Field(default=None, max_length=100)
    role: str | None = Field(default=None, max_length=100)
    site: str | None = Field(default=None, max_length=100)
    rack: str | None = Field(default=None, max_length=100)
    position: str | None = Field(default=None, max_length=32)
    tenant: str | None = Field(default=None, max_length=100)
    tags: list[str] = Field(default_factory=list, max_length=32)
    url: str | None = Field(default=None, max_length=500)
    # True when this target is the device's out-of-band (BMC) address.
    oob: bool = False


class InventoryRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    address: str
    vendor: str | None = None  # a registered netpqc vendor key, else None
    inventory: DeviceInventory


class SkippedDevice(BaseModel):
    device: str
    reason: str


class IpamInventory(BaseModel):
    source: IpamKind
    device_count: int = 0  # devices returned by the IPAM
    records: list[InventoryRecord] = Field(default_factory=list)
    skipped: list[SkippedDevice] = Field(default_factory=list)
    truncated: bool = False


@dataclass(frozen=True)
class IpamSettings:
    kind: IpamKind
    url: str
    token: SecretStr
    verify_tls: bool = True
    ca_file: str | None = None
    timeout: float = 15.0
    page_size: int = 100
    allow_http: bool = False

    def __post_init__(self) -> None:
        parts = urllib.parse.urlsplit(self.url)
        if parts.scheme not in (("https", "http") if self.allow_http else ("https",)):
            raise ValueError(
                "IPAM URL must use https: plain http would expose the token (allow it with "
                "NETPQC_IPAM_ALLOW_HTTP=true or the connection's 'Allow plain HTTP' option)"
            )
        if not parts.hostname or parts.username or parts.password or parts.query:
            raise ValueError("IPAM URL must be a plain base URL, without credentials or query")
        if not self.token.get_secret_value():
            raise ValueError("IPAM token is empty")
        if not 1 <= self.page_size <= 1000 or self.timeout <= 0:
            raise ValueError("page_size must be 1-1000 and timeout positive")

    @property
    def base_url(self) -> str:
        return self.url.rstrip("/")

    @classmethod
    def from_env(
        cls, environ: Mapping[str, str] | None = None, kind: IpamKind | None = None
    ) -> IpamSettings | None:
        """Settings for ``kind`` (default: NetBox if configured, else Nautobot); None if unset."""
        env = os.environ if environ is None else environ
        for candidate in (kind,) if kind else IPAM_KINDS:
            prefix = f"NETPQC_{candidate.upper()}"
            url, token = env.get(f"{prefix}_URL", "").strip(), env.get(f"{prefix}_TOKEN", "")
            if url and not token.strip():
                raise ValueError(f"{prefix}_URL is set but {prefix}_TOKEN is not")
            if url and token:
                return cls(
                    kind=candidate,
                    url=url,
                    token=SecretStr(token.strip()),
                    verify_tls=env.get("NETPQC_IPAM_VERIFY_TLS", "true").strip().lower()
                    not in {"0", "false", "no", "off"},
                    ca_file=env.get("NETPQC_IPAM_CA_FILE") or None,
                    allow_http=env.get("NETPQC_IPAM_ALLOW_HTTP", "").strip().lower() in _TRUE,
                )
        return None


def normalize_ipam_url(raw: str, scheme: str = "https") -> str:
    """A base URL from what a user typed: ``netbox.example.net`` becomes ``https://netbox.example.net``.

    A bare host, IP address or ``host:port`` gets ``scheme://``; a trailing slash is dropped.
    The result still goes through ``IpamSettings`` validation.

    Raises:
        ValueError: if ``raw`` is empty.
    """
    text = raw.strip()
    if not text:
        raise ValueError("IPAM address is empty")
    if "://" not in text:
        text = f"{scheme}://{text}"
    return text.rstrip("/")


# -- helpers ---------------------------------------------------------------------------


def _label(value: object, *keys: str) -> str | None:
    """First present string among ``value[key]`` (nested object) or ``value`` itself."""
    if isinstance(value, str):
        return value or None
    if not isinstance(value, dict):
        return None
    for key in keys:
        item = value.get(key)
        if isinstance(item, str) and item:
            return item
    return None


def _address(value: object) -> str | None:
    """'10.0.0.1/24' (or a nested IP object) -> '10.0.0.1'; None if absent or unusable."""
    text = _label(value, "address")
    if text is None:
        return None
    try:
        ip = ipaddress.ip_interface(text).ip
    except ValueError:
        return None
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_loopback:
        return None
    return str(ip)


def netpqc_vendor(*candidates: str | None) -> str | None:
    """Registered collector vendor for a manufacturer or platform name, if any."""
    vendors = registered_vendors()
    for candidate in candidates:
        if not candidate:
            continue
        key = candidate.strip().lower()
        mapped = _PLATFORM_VENDORS.get(key) or next(
            (v for v in vendors if re.search(rf"(^|[^a-z]){re.escape(v)}", key)), None
        )
        if mapped in vendors:
            return mapped
    return None


def _tokens(label: str) -> set[str]:
    label = label.strip().lower()
    return {label, *(t for t in re.split(r"[\s_/.-]+", label) if t)}


def auto_methods(inventory: DeviceInventory) -> list[str]:
    """Discovery methods suggested by the device's role, tags and address kind."""
    tokens: set[str] = set()
    for label in [inventory.role or "", *inventory.tags]:
        tokens |= _tokens(label)
    methods = []
    if tokens & IKE_KEYWORDS and not inventory.oob:
        methods.append("ikev2")
    if inventory.oob or tokens & BMC_KEYWORDS:
        methods.append("redfish")
    return methods


# -- client ------------------------------------------------------------------------------


class IpamSource(Protocol):
    kind: IpamKind

    def devices(
        self, filters: IpamFilters, *, prefer_oob: bool = False, include_oob: bool = False
    ) -> IpamInventory: ...


class IpamClient:
    def __init__(
        self,
        settings: IpamSettings,
        *,
        http_get: HttpGet | None = None,
        max_devices: int = MAX_TARGETS_PER_REQUEST,
        max_ip_lookups: int = 100,
    ) -> None:
        self.settings = settings
        self.kind: IpamKind = settings.kind
        self.http_get = http_get or https_get(verify=settings.verify_tls, ca_file=settings.ca_file)
        self.max_devices = max_devices
        self.max_ip_lookups = max_ip_lookups
        token = settings.token.get_secret_value()
        # NetBox 4.5+ v2 tokens ("nbt_...") are Bearer tokens; v1 and Nautobot use "Token".
        scheme = "Bearer" if settings.kind == "netbox" and token.startswith("nbt_") else "Token"
        self._headers = {"Accept": "application/json", "Authorization": f"{scheme} {token}"}

    # -- HTTP --------------------------------------------------------------------------

    def _anchor(self, url: str) -> str:
        """Keep a pagination link on the configured origin and base path."""
        base = urllib.parse.urlsplit(self.settings.base_url)
        parts = urllib.parse.urlsplit(url)
        if not parts.path.startswith(f"{base.path}/api/"):
            raise IpamError("IPAM returned a pagination link outside its API")
        return urllib.parse.urlunsplit((base.scheme, base.netloc, parts.path, parts.query, ""))

    def _get(self, url: str) -> dict[str, Any]:
        try:
            status, body = self.http_get(url, self._headers, self.settings.timeout)
        except (OSError, ValueError) as exc:
            raise IpamError(f"{self.kind} request failed: {_failure(exc)}") from None
        if status in (401, 403):
            raise IpamError(f"{self.kind} rejected the API token (HTTP {status})")
        if status != 200:
            raise IpamError(f"{self.kind} request failed: HTTP {status}")
        try:
            document = json.loads(body)
        except ValueError:
            raise IpamError(f"{self.kind} returned invalid JSON") from None
        if not isinstance(document, dict) or not isinstance(document.get("results"), list):
            raise IpamError(f"{self.kind} returned an unexpected document")
        return document

    def check(self) -> int:
        """Verify the address and token with a one-device query; the number of devices.

        Raises:
            IpamError: unreachable, token rejected, or not a NetBox / Nautobot API.
        """
        document = self._get(f"{self.settings.base_url}{DEVICES_PATH}?limit=1")
        count = document.get("count")
        return count if isinstance(count, int) and count >= 0 else len(document["results"])

    def _pages(self, path: str, params: Sequence[tuple[str, str]], limit: int) -> list[Any]:
        """Results of a paginated list endpoint, up to ``limit`` items."""
        query = urllib.parse.urlencode([*params, ("limit", str(self.settings.page_size))])
        url: str | None = f"{self.settings.base_url}{path}?{query}"
        results: list[Any] = []
        while url and len(results) < limit:
            document = self._get(url)
            results += document["results"]
            following = document.get("next")
            url = self._anchor(following) if isinstance(following, str) and following else None
        return results

    def _device_params(self, filters: IpamFilters) -> list[tuple[str, str]]:
        nautobot = self.kind == "nautobot"
        names = {
            "site": "location" if nautobot else "site",
            "tenant": "tenant",
            "role": "role",
            "platform": "platform",
            "tag": "tags" if nautobot else "tag",
        }
        params = [
            (names[field], value)
            for field in ("site", "tenant", "role", "platform", "tag")
            for value in getattr(filters, field)
        ]
        status = filters.status
        if nautobot:
            # Nautobot filters statuses by name ("Active"); depth 2 inlines related names.
            status = status.capitalize() if status.islower() else status
            params.append(("depth", "2"))
        if status:
            params.append(("status", status))
        return params

    # -- devices -----------------------------------------------------------------------

    def devices(
        self, filters: IpamFilters, *, prefer_oob: bool = False, include_oob: bool = False
    ) -> IpamInventory:
        """Targets for every matching device, with DCIM metadata."""
        if not filters.any():
            raise IpamError(
                "At least one IPAM filter (site, tenant, role, platform, tag) is required"
            )
        devices = self._pages(DEVICES_PATH, self._device_params(filters), self.max_devices + 1)
        inventory = IpamInventory(source=self.kind, device_count=len(devices))
        if len(devices) > self.max_devices:
            devices = devices[: self.max_devices]
            inventory.truncated = True
        seen: set[str] = set()
        lookups = 0
        capped = False
        for device in devices:
            if not isinstance(device, dict):
                continue
            meta = self._inventory(device)
            label = meta.name or f"device {meta.device_id}"
            primary = self._primary(device)
            oob = _address(device.get("oob_ip"))
            address = oob if prefer_oob and oob else primary
            if address is None and oob is None:
                if lookups < self.max_ip_lookups:
                    lookups += 1
                    address = self._assigned_address(meta.device_id)
                else:
                    capped = True
            if address is None and oob is not None:
                address, meta = oob, meta.model_copy(update={"oob": True})
            if address is None:
                inventory.skipped.append(
                    SkippedDevice(device=label, reason="no usable primary, OOB or assigned IP")
                )
                continue
            vendor = netpqc_vendor(meta.manufacturer, meta.platform, _platform_driver(device))
            for target, record_meta in self._targets(address, oob, meta, prefer_oob, include_oob):
                if target in seen:
                    inventory.skipped.append(
                        SkippedDevice(device=label, reason=f"duplicate address {target}")
                    )
                    continue
                seen.add(target)
                inventory.records.append(
                    InventoryRecord(address=target, vendor=vendor, inventory=record_meta)
                )
        if capped:
            inventory.skipped.append(
                SkippedDevice(
                    device="*", reason=f"IP address lookups capped at {self.max_ip_lookups}"
                )
            )
        return inventory

    @staticmethod
    def _targets(
        address: str,
        oob: str | None,
        meta: DeviceInventory,
        prefer_oob: bool,
        include_oob: bool,
    ) -> list[tuple[str, DeviceInventory]]:
        is_oob = meta.oob or (prefer_oob and address == oob)
        targets = [(address, meta.model_copy(update={"oob": is_oob}))]
        if include_oob and oob is not None and oob != address:
            targets.append((oob, meta.model_copy(update={"oob": True})))
        return targets

    def _primary(self, device: dict[str, Any]) -> str | None:
        for key in ("primary_ip", "primary_ip4", "primary_ip6"):
            address = _address(device.get(key))
            if address is not None:
                return address
        return None

    def _assigned_address(self, device_id: str | None) -> str | None:
        if device_id is None:
            return None
        results = self._pages(IP_ADDRESSES_PATH, [("device_id", device_id)], 50)
        candidates = []
        for item in results:
            if not isinstance(item, dict):
                continue
            status = (_label(item.get("status"), "value", "name") or "active").lower()
            role = (_label(item.get("role"), "value", "name") or "").lower()
            address = _address(item)
            if address is None or status != "active" or role in _SHARED_IP_ROLES:
                continue
            candidates.append(ipaddress.ip_address(address))
        if not candidates:
            return None
        return str(min(candidates, key=lambda ip: (ip.version, ip)))

    def _inventory(self, device: dict[str, Any]) -> DeviceInventory:
        device_type = device.get("device_type")
        manufacturer = (
            _label(device_type.get("manufacturer"), "name", "slug")
            if isinstance(device_type, dict)
            else None
        )
        site = device.get("location") if self.kind == "nautobot" else device.get("site")
        position = device.get("position")
        tags = device.get("tags")
        identifier = device.get("id")
        return DeviceInventory(
            source=self.kind,
            device_id=str(identifier)[:64] if identifier is not None else None,
            name=(_label(device.get("name")) or _label(device.get("display")) or "")[:255] or None,
            manufacturer=_clip(manufacturer, 100),
            platform=_clip(_label(device.get("platform"), "slug", "name"), 100),
            role=_clip(
                _label(device.get("role") or device.get("device_role"), "slug", "name"), 100
            ),
            site=_clip(_label(site, "slug", "name"), 100),
            rack=_clip(_label(device.get("rack"), "name", "display"), 100),
            position=str(position)[:32] if isinstance(position, int | float | str) else None,
            tenant=_clip(_label(device.get("tenant"), "slug", "name"), 100),
            tags=[t[:100] for tag in tags if (t := _label(tag, "slug", "name"))][:32]
            if isinstance(tags, list)
            else [],
            url=_clip(_label(device.get("display_url")) or _label(device.get("url")), 500),
        )


def _failure(exc: Exception) -> str:
    """A short, token-free reason for a failed request."""
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(reason, ssl.SSLCertVerificationError):
        return (
            "the TLS certificate could not be verified (a lab server with a self-signed "
            "certificate needs 'Verify the TLS certificate' turned off)"
        )
    if isinstance(reason, ssl.SSLError):
        return "TLS handshake failed (is the server plain http?)"
    if isinstance(reason, socket.gaierror):
        return "host name not found"
    if isinstance(reason, ConnectionRefusedError):
        return "connection refused"
    if isinstance(reason, TimeoutError):
        return "timed out"
    return type(exc).__name__


def _platform_driver(device: dict[str, Any]) -> str | None:
    return _label(device.get("platform"), "network_driver")


def _clip(value: str | None, length: int) -> str | None:
    return value[:length] if value else None


def ipam_client_from_env(
    kind: IpamKind | None = None, environ: Mapping[str, str] | None = None
) -> IpamClient | None:
    settings = IpamSettings.from_env(environ, kind)
    return IpamClient(settings) if settings else None
