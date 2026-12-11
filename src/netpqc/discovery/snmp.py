"""Optional SNMP client, enabled with ``pip install "netpqc[snmp]"`` (pysnmp).

Used for vendor detection (sysDescr) and the CDP cache table. It only issues
GET and GETNEXT (walk) requests; it never sets anything. It is active only
when pysnmp is installed *and* SNMP credentials are configured:

    NETPQC_SNMP_VERSION        3 (default) or 2c
    NETPQC_SNMP_USERNAME       v3 user (authPriv only)
    NETPQC_SNMP_AUTH_KEY       v3 authentication passphrase
    NETPQC_SNMP_PRIV_KEY       v3 privacy passphrase
    NETPQC_SNMP_AUTH_PROTOCOL  sha (default) or sha256
    NETPQC_SNMP_COMMUNITY      v2c community (sent in cleartext; lab use only)
    NETPQC_SNMP_PORT           default 161
    NETPQC_SNMP_TIMEOUT        seconds per request, default 5

Every failure (timeout, auth error, missing library) reads as "no data", so
SNMP can only add information, never fail a host.
"""

from __future__ import annotations

import asyncio
import importlib
import logging
import os
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import SecretStr

from netpqc.discovery.fingerprint import SnmpClient

logger = logging.getLogger(__name__)

PYSNMP_MODULE = "pysnmp.hlapi.v3arch.asyncio"
AUTH_PROTOCOLS = {"sha": "usmHMACSHAAuthProtocol", "sha256": "usmHMAC192SHA256AuthProtocol"}
# A walk is cut off here so a misbehaving agent cannot return an endless table.
MAX_WALK_ROWS = 5000


@dataclass(frozen=True)
class SnmpSettings:
    version: str  # "3" or "2c"
    username: str | None = None
    auth_key: SecretStr | None = None
    priv_key: SecretStr | None = None
    auth_protocol: str = "sha"
    community: SecretStr | None = None
    port: int = 161
    timeout: float = 5.0


def _secret(env: Mapping[str, str], name: str) -> SecretStr | None:
    value = env.get(name, "")
    return SecretStr(value) if value else None


def snmp_settings_from_env(environ: Mapping[str, str] | None = None) -> SnmpSettings | None:
    """SNMP settings, or None when SNMP is not configured.

    Raises:
        ValueError: for an incomplete or unsupported configuration (no secrets in the message).
    """
    env = os.environ if environ is None else environ
    version = env.get("NETPQC_SNMP_VERSION", "3").strip().lower()
    port = int(env.get("NETPQC_SNMP_PORT", "161"))
    timeout = float(env.get("NETPQC_SNMP_TIMEOUT", "5"))
    if version == "2c":
        community = _secret(env, "NETPQC_SNMP_COMMUNITY")
        if community is None:
            return None
        return SnmpSettings(version="2c", community=community, port=port, timeout=timeout)
    if version != "3":
        raise ValueError("NETPQC_SNMP_VERSION must be 3 or 2c")

    username = env.get("NETPQC_SNMP_USERNAME", "").strip()
    if not username:
        return None
    auth_key = _secret(env, "NETPQC_SNMP_AUTH_KEY")
    priv_key = _secret(env, "NETPQC_SNMP_PRIV_KEY")
    if auth_key is None or priv_key is None:
        raise ValueError("SNMPv3 needs NETPQC_SNMP_AUTH_KEY and NETPQC_SNMP_PRIV_KEY (authPriv)")
    auth_protocol = env.get("NETPQC_SNMP_AUTH_PROTOCOL", "sha").strip().lower()
    if auth_protocol not in AUTH_PROTOCOLS:
        raise ValueError(f"NETPQC_SNMP_AUTH_PROTOCOL must be one of {sorted(AUTH_PROTOCOLS)}")
    return SnmpSettings(
        version="3",
        username=username,
        auth_key=auth_key,
        priv_key=priv_key,
        auth_protocol=auth_protocol,
        port=port,
        timeout=timeout,
    )


def pysnmp_available() -> bool:
    try:
        importlib.import_module(PYSNMP_MODULE)
    except ImportError:
        return False
    return True


class PysnmpClient:
    """``SnmpClient`` on pysnmp's asyncio API. Call from a thread without an event loop."""

    def __init__(self, settings: SnmpSettings) -> None:
        self.settings = settings
        self._hl: Any = importlib.import_module(PYSNMP_MODULE)

    def _auth(self) -> Any:
        hl, cfg = self._hl, self.settings
        if cfg.version == "2c":
            assert cfg.community is not None
            return hl.CommunityData(cfg.community.get_secret_value(), mpModel=1)
        assert cfg.auth_key is not None and cfg.priv_key is not None
        return hl.UsmUserData(
            cfg.username,
            cfg.auth_key.get_secret_value(),
            cfg.priv_key.get_secret_value(),
            authProtocol=getattr(hl, AUTH_PROTOCOLS[cfg.auth_protocol]),
            privProtocol=hl.usmAesCfb128Protocol,
        )

    async def _target(self, address: str) -> Any:
        return await self._hl.UdpTransportTarget.create(
            (address, self.settings.port), timeout=self.settings.timeout, retries=0
        )

    async def _get(self, address: str, oid: str) -> str | None:
        hl = self._hl
        engine = hl.SnmpEngine()
        try:
            error, status, _, var_binds = await hl.get_cmd(
                engine,
                self._auth(),
                await self._target(address),
                hl.ContextData(),
                hl.ObjectType(hl.ObjectIdentity(oid)),
                lookupMib=False,
            )
        finally:
            engine.close_dispatcher()
        if error or status or not var_binds:
            return None
        return str(var_binds[0][1].prettyPrint())

    async def _walk(self, address: str, oid: str) -> dict[str, bytes | str]:
        hl = self._hl
        engine = hl.SnmpEngine()
        rows: dict[str, bytes | str] = {}
        try:
            responses: AsyncIterator[Any] = hl.walk_cmd(
                engine,
                self._auth(),
                await self._target(address),
                hl.ContextData(),
                hl.ObjectType(hl.ObjectIdentity(oid)),
                lexicographicMode=False,  # stay inside the requested subtree
                lookupMib=False,
            )
            async for error, status, _, var_binds in responses:
                if error or status:
                    break
                for name, value in var_binds:
                    as_octets = getattr(value, "asOctets", None)
                    rows[str(name)] = bytes(as_octets()) if as_octets else str(value)
                if len(rows) >= MAX_WALK_ROWS:
                    break
        finally:
            engine.close_dispatcher()
        return rows

    def get(self, address: str, oid: str) -> str | None:
        try:
            return asyncio.run(self._get(address, oid))
        except Exception as exc:
            logger.debug("SNMP get %s from %s failed: %s", oid, address, type(exc).__name__)
            return None

    def walk(self, address: str, oid: str) -> Mapping[str, bytes | str]:
        try:
            return asyncio.run(self._walk(address, oid))
        except Exception as exc:
            logger.debug("SNMP walk %s on %s failed: %s", oid, address, type(exc).__name__)
            return {}


def load_snmp_client(environ: Mapping[str, str] | None = None) -> SnmpClient | None:
    """A pysnmp client if SNMP is configured and pysnmp is installed, else None."""
    return client_for(snmp_settings_from_env(environ))


def client_for(settings: SnmpSettings | None) -> SnmpClient | None:
    """A pysnmp client for ``settings``, or None without settings or without pysnmp."""
    if settings is None:
        return None
    if not pysnmp_available():
        logger.warning(
            'SNMP credentials are set but pysnmp is not installed (pip install "netpqc[snmp]"); '
            "SNMP detection and CDP table walks are disabled"
        )
        return None
    return PysnmpClient(settings)
