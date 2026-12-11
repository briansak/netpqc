"""Credential providers and the read-only command policy.

Providers return ``DeviceCredentials`` (secrets held in ``SecretStr``) for a
host. Credentials are only ever passed to collectors: they are never stored in
the database, written to snapshots, logged, or returned by the API. Use
``redact`` on any text that might echo a secret (for example exception
messages) before storing or displaying it.

Built-in providers:

- ``env``: NETPQC_DEVICE_USERNAME / NETPQC_DEVICE_PASSWORD /
  NETPQC_DEVICE_ENABLE_SECRET, with optional per-vendor overrides such as
  NETPQC_DEVICE_CISCO_USERNAME. For development and CI.
  Key logins: NETPQC_DEVICE_USERNAME with NETPQC_DEVICE_PRIVATE_KEY_FILE (and
  optionally _KEY_PASSPHRASE and _CERTIFICATE_FILE for a CA-signed user
  certificate) instead of, or next to, a password.
- ``fixed``: one login for every host, used for a single scan (what the dashboard's
  New Scan dialog sends). It lives in memory only.
- ``keyring``: the OS keychain via python-keyring, service "netpqc", entries
  "<scope>:username", "<scope>:password", "<scope>:enable_secret". Scopes are
  tried in order: the host address, the vendor, then "default".

HashiCorp Vault is planned: implement ``CredentialProvider`` and register it
in ``_PROVIDERS``.
"""

from __future__ import annotations

import abc
import ipaddress
import logging
import os
from collections.abc import Callable, Mapping, Sequence
from typing import ClassVar

import keyring
from keyring.errors import KeyringError

from netpqc.collectors.base import DeviceCredentials
from netpqc.core.allowlist import (
    READ_ONLY_COMMANDS,
    CommandNotAllowedError,
    ensure_read_only,
)

__all__ = [
    "READ_ONLY_COMMANDS",
    "ChainCredentialProvider",
    "CommandNotAllowedError",
    "CredentialProvider",
    "EnvCredentialProvider",
    "FixedCredentialProvider",
    "KeyringCredentialProvider",
    "PerTargetCredentialProvider",
    "build_credential_provider",
    "ensure_read_only",
    "redact",
]

logger = logging.getLogger(__name__)

DEFAULT_PROVIDERS = "env,keyring"
KEYRING_SERVICE = "netpqc"


class CredentialProvider(abc.ABC):
    """Looks up device credentials. Must never log secret values."""

    name: ClassVar[str]

    @abc.abstractmethod
    def get(self, address: str, vendor: str | None) -> DeviceCredentials | None:
        """Credentials for one host, or None if this provider has none."""

    @abc.abstractmethod
    def available(self) -> bool:
        """True if the provider has at least default credentials configured."""

    def get_scoped(self, address: str, scope: str) -> DeviceCredentials | None:
        """Credentials for a separate management plane, e.g. "redfish" for BMCs.

        Never falls back to the default device credentials, so a BMC is not sent
        the network devices' password.
        """
        return None


def _make(
    username: str | None,
    password: str | None,
    enable: str | None,
    private_key: str | None = None,
    key_passphrase: str | None = None,
    certificate: str | None = None,
) -> DeviceCredentials | None:
    if not username or not (password or private_key):
        return None
    return DeviceCredentials(
        username=username,
        password=password or "",
        enable_secret=enable or None,
        private_key=private_key or None,
        key_passphrase=key_passphrase or None,
        certificate=certificate if private_key and certificate else None,
    )


def _read_file(path: str | None) -> str | None:
    """Text of a key or certificate file named by an environment variable."""
    if not path:
        return None
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as handle:
            return handle.read()
    except (OSError, UnicodeError) as exc:
        logger.warning("Cannot read credential file %s: %s", path, type(exc).__name__)
        return None


class FixedCredentialProvider(CredentialProvider):
    """The same login for every host (a scan started with explicit credentials).

    Never answers ``get_scoped``: BMCs and other planes do not receive it.
    """

    name = "fixed"

    def __init__(self, credentials: DeviceCredentials) -> None:
        self._credentials = credentials

    def get(self, address: str, vendor: str | None) -> DeviceCredentials | None:
        return self._credentials

    def available(self) -> bool:
        return True


class PerTargetCredentialProvider(CredentialProvider):
    """Logins for particular hosts or address ranges, layered over a fallback.

    Each entry is an IP, a CIDR range or a DNS name. For an address, the most specific
    matching range wins (a host beats a /24 beats a /16); a DNS name matches only itself.
    An address no entry matches gets the fallback's login: the scan-wide login typed in
    for the scan, or the configured providers.

    Never answers ``get_scoped`` itself: a login for a network device is not sent to a BMC
    or any other plane. Those lookups go to the fallback, as before. Held in memory only.
    """

    name = "per-target"

    def __init__(
        self,
        logins: Sequence[tuple[str, DeviceCredentials]],
        fallback: CredentialProvider | None = None,
    ) -> None:
        networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, DeviceCredentials]] = []
        self._names: dict[str, DeviceCredentials] = {}
        for target, credentials in logins:
            try:
                networks.append((ipaddress.ip_network(target, strict=False), credentials))
            except ValueError:
                self._names[target.strip().lower().rstrip(".")] = credentials
        # Longest prefix first, so the first range that contains an address is the most specific.
        self._networks = sorted(networks, key=lambda item: item[0].prefixlen, reverse=True)
        self._fallback = fallback

    def get(self, address: str, vendor: str | None) -> DeviceCredentials | None:
        credentials: DeviceCredentials | None
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            credentials = self._names.get(address.strip().lower().rstrip("."))
        else:
            credentials = next((c for network, c in self._networks if ip in network), None)
        if credentials is not None:
            return credentials
        return self._fallback.get(address, vendor) if self._fallback else None

    def get_scoped(self, address: str, scope: str) -> DeviceCredentials | None:
        return self._fallback.get_scoped(address, scope) if self._fallback else None

    def available(self) -> bool:
        return bool(self._networks or self._names) or (
            self._fallback is not None and self._fallback.available()
        )


class EnvCredentialProvider(CredentialProvider):
    name = "env"

    def __init__(self, environ: Mapping[str, str] | None = None) -> None:
        self._environ = os.environ if environ is None else environ

    def _lookup(self, prefix: str) -> DeviceCredentials | None:
        env = self._environ
        return _make(
            env.get(f"{prefix}_USERNAME"),
            env.get(f"{prefix}_PASSWORD"),
            env.get(f"{prefix}_ENABLE_SECRET"),
            _read_file(env.get(f"{prefix}_PRIVATE_KEY_FILE")),
            env.get(f"{prefix}_KEY_PASSPHRASE"),
            _read_file(env.get(f"{prefix}_CERTIFICATE_FILE")),
        )

    def get(self, address: str, vendor: str | None) -> DeviceCredentials | None:
        if vendor:
            specific = self._lookup(f"NETPQC_DEVICE_{vendor.upper()}")
            if specific:
                return specific
        return self._lookup("NETPQC_DEVICE")

    def get_scoped(self, address: str, scope: str) -> DeviceCredentials | None:
        return self._lookup(f"NETPQC_DEVICE_{scope.upper()}")

    def available(self) -> bool:
        suffixes = ("_PASSWORD", "_PRIVATE_KEY_FILE")
        prefixes = {"NETPQC_DEVICE"} | {
            key.removesuffix(suffix)
            for key in self._environ
            for suffix in suffixes
            if key.startswith("NETPQC_DEVICE_") and key.endswith(suffix)
        }
        return any(self._lookup(prefix) is not None for prefix in prefixes)


class KeyringCredentialProvider(CredentialProvider):
    name = "keyring"

    def __init__(
        self,
        service: str = KEYRING_SERVICE,
        get_password: Callable[[str, str], str | None] | None = None,
    ) -> None:
        self._service = service
        self._get_password = get_password or keyring.get_password

    def _read(self, key: str) -> str | None:
        try:
            return self._get_password(self._service, key)
        except KeyringError as exc:
            # The message comes from the backend, not from a secret value.
            logger.warning("Keyring lookup failed for %s/%s: %s", self._service, key, exc)
            return None

    def _scope(self, scope: str) -> DeviceCredentials | None:
        return _make(
            self._read(f"{scope}:username"),
            self._read(f"{scope}:password"),
            self._read(f"{scope}:enable_secret"),
        )

    def get(self, address: str, vendor: str | None) -> DeviceCredentials | None:
        for scope in (address, vendor, "default"):
            if scope:
                creds = self._scope(scope)
                if creds:
                    return creds
        return None

    def get_scoped(self, address: str, scope: str) -> DeviceCredentials | None:
        # Keyring keys "<scope>@<address>:username", then "<scope>:username".
        return self._scope(f"{scope}@{address}") or self._scope(scope)

    def available(self) -> bool:
        return self._scope("default") is not None


class ChainCredentialProvider(CredentialProvider):
    """Tries each provider in order; the first that has credentials wins."""

    name = "chain"

    def __init__(self, providers: Sequence[CredentialProvider]) -> None:
        self.providers = list(providers)

    def get(self, address: str, vendor: str | None) -> DeviceCredentials | None:
        for provider in self.providers:
            creds = provider.get(address, vendor)
            if creds:
                return creds
        return None

    def get_scoped(self, address: str, scope: str) -> DeviceCredentials | None:
        for provider in self.providers:
            creds = provider.get_scoped(address, scope)
            if creds:
                return creds
        return None

    def available(self) -> bool:
        return any(provider.available() for provider in self.providers)


_PROVIDERS: dict[str, Callable[[Mapping[str, str]], CredentialProvider]] = {
    "env": EnvCredentialProvider,
    "keyring": lambda _environ: KeyringCredentialProvider(),
}


def build_credential_provider(
    names: str | None = None, environ: Mapping[str, str] | None = None
) -> ChainCredentialProvider:
    """Build the provider chain from a comma separated list.

    ``names`` defaults to NETPQC_CREDENTIAL_PROVIDERS, then "env,keyring".
    """
    env = os.environ if environ is None else environ
    spec = names if names is not None else env.get("NETPQC_CREDENTIAL_PROVIDERS")
    providers: list[CredentialProvider] = []
    for raw in (spec or DEFAULT_PROVIDERS).split(","):
        name = raw.strip().lower()
        if not name:
            continue
        if name == "vault":
            raise ValueError("The HashiCorp Vault credential provider is not implemented yet")
        if name not in _PROVIDERS:
            raise ValueError(f"Unknown credential provider {name!r} (known: {sorted(_PROVIDERS)})")
        providers.append(_PROVIDERS[name](env))
    return ChainCredentialProvider(providers)


def redact(text: str, credentials: DeviceCredentials | None) -> str:
    """Replace any secret value from ``credentials`` that appears in ``text``."""
    if credentials is None:
        return text
    secrets = [credentials.password.get_secret_value()]
    for extra in (credentials.enable_secret, credentials.key_passphrase):
        if extra:
            secrets.append(extra.get_secret_value())
    for secret in sorted(filter(None, secrets), key=len, reverse=True):
        text = text.replace(secret, "***")
    return text
