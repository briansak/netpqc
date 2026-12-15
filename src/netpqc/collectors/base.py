"""Collector interface shared by every vendor implementation.

A collector connects to one device and returns *normalized* data. All
vendor-specific parsing lives in the vendor module. Evaluators and the API only
ever see the Pydantic models defined here.

Tri-state convention: for boolean facts, ``None`` means "could not be
determined", which is different from ``False``. Evaluators must not treat
unknown as a pass.

To add a vendor (for example Juniper or Arista):

1. Create ``collectors/<vendor>.py`` with a subclass of ``BaseCollector``.
2. Set the class attribute ``vendor`` (this registers the class automatically).
3. Implement the five abstract methods.
4. Import the module in ``collectors/__init__.py`` so registration runs.
"""

from __future__ import annotations

import abc
from types import TracebackType
from typing import ClassVar, Self

from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator

from netpqc.core.observations import ProtocolConfig

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class CollectorError(Exception):
    """Base class for all collector failures."""


class CollectorConnectionError(CollectorError):
    """The device could not be reached or authentication failed."""


class CollectorAuthenticationError(CollectorConnectionError):
    """The device was reached and refused the login (account, password, key or enable secret).

    Never retried: each refusal counts toward an account lockout, here and on any central
    AAA server. ``core.loginguard`` records it and stops further attempts.
    """


class CollectorCommandError(CollectorError):
    """The device rejected a command or returned unusable output."""


# ---------------------------------------------------------------------------
# Input models
# ---------------------------------------------------------------------------


class DeviceCredentials(BaseModel):
    """Login details. Secrets use SecretStr so they do not leak into logs or repr.

    SSH logins use a password or a private key (PKI). If both are supplied, only the key is
    offered, because trying the password after a rejected key is a second failed login and
    counts toward a lockout; see ``password_for_ssh``. ``certificate`` is an OpenSSH user
    certificate signed by the device's trusted CA, for the key above. NETCONF over SSH
    accepts either; RESTCONF needs a password.
    """

    username: str
    password: SecretStr = SecretStr("")
    enable_secret: SecretStr | None = None
    private_key: SecretStr | None = None  # PEM or OpenSSH private key text
    key_passphrase: SecretStr | None = None
    certificate: SecretStr | None = None  # OpenSSH user certificate text (ssh-keygen -s)

    @model_validator(mode="after")
    def _needs_a_secret(self) -> DeviceCredentials:
        if not (self.has_password or self.private_key):
            raise ValueError("A password or a private key is required")
        if self.certificate and not self.private_key:
            raise ValueError("A certificate needs the private key it was issued for")
        return self

    @property
    def has_password(self) -> bool:
        return bool(self.password.get_secret_value())

    def password_for_ssh(self) -> str | None:
        """The password to offer over SSH, or None when a key is supplied.

        One login attempt is one authentication method: offering a key and then a password
        is two failures when both are wrong.
        """
        if self.private_key is not None or not self.has_password:
            return None
        return self.password.get_secret_value()


# ---------------------------------------------------------------------------
# Output models (normalized, vendor neutral)
# ---------------------------------------------------------------------------


class _Model(BaseModel):
    # Reject unknown fields so typos in collectors fail loudly.
    model_config = ConfigDict(extra="forbid")


class PlatformInfo(_Model):
    """Identity of the device, used for fingerprinting."""

    vendor: str
    hostname: str | None = None
    model: str | None = None
    os_name: str | None = None  # e.g. "IOS-XE", "Junos", "EOS"
    os_version: str | None = None
    serial_number: str | None = None
    uptime: str | None = None
    system_image: str | None = None
    # Linux only: the distribution as it names itself, e.g. "Ubuntu 22.04.5 LTS".
    distribution: str | None = None
    # Linux only: installed package versions as the package manager reports them
    # (e.g. {"openssh-server": "1:8.9p1-3ubuntu0.11", "openssl": "3.0.2"}).
    packages: dict[str, str] = Field(default_factory=dict)
    # Caveats about fields that could not be read, and why (carried into the snapshot notes).
    notes: list[str] = Field(default_factory=list)


class SSHConfig(_Model):
    """SSH server settings relevant to PQC readiness."""

    enabled: bool
    protocol_version: str | None = None
    kex_algorithms: list[str] = Field(default_factory=list)
    host_key_algorithms: list[str] = Field(default_factory=list)
    encryption_algorithms: list[str] = Field(default_factory=list)
    mac_algorithms: list[str] = Field(default_factory=list)
    min_dh_key_size: int | None = None
    # Size of the RSA host key in bits, when the collector can read it.
    host_key_bits: int | None = None


class TLSEndpoint(_Model):
    """A TLS listener on the device (management HTTPS, RESTCONF, gNMI, etc.)."""

    name: str
    port: int | None = None
    protocol_versions: list[str] = Field(default_factory=list)
    cipher_suites: list[str] = Field(default_factory=list)
    key_exchange_groups: list[str] = Field(default_factory=list)
    # Signature algorithm of the server certificate, e.g. "ecdsa-with-SHA256".
    cert_signature_algorithm: str | None = None


class IPsecPolicy(_Model):
    """One IKE/IPsec policy or proposal.

    Groups are names matching the rules files, e.g. "group19" or "mlkem768".
    A bare number such as "19" is treated as "group19".
    """

    name: str
    ike_version: int | None = None
    encryption: str | None = None
    integrity: str | None = None
    dh_group: str | None = None
    # RFC 9370 additional key exchanges (where ML-KEM appears in hybrid IKEv2).
    additional_key_exchanges: list[str] = Field(default_factory=list)
    pfs_group: str | None = None


class CryptoConfig(_Model):
    """All transport crypto configuration the collector could gather."""

    ssh: SSHConfig | None = None
    tls: list[TLSEndpoint] = Field(default_factory=list)
    ipsec: list[IPsecPolicy] = Field(default_factory=list)
    # True when the collector actually queried the protocol, so an empty list
    # means "none configured". False means "not collected" (readiness unknown).
    tls_collected: bool = False
    ipsec_collected: bool = False
    # Human readable caveats, such as "device did not report KEX algorithms".
    notes: list[str] = Field(default_factory=list)
    # TCP ports with a listening socket, when the collector could see them (Linux `ss`).
    # Empty means "none seen" only if listening_tcp_collected is True.
    listening_tcp_ports: list[int] = Field(default_factory=list)
    listening_tcp_collected: bool = False


class SignedComponent(_Model):
    """One signed part of the software: a package, the system image, ROMMON or the Microloader."""

    name: str  # "SYSTEM IMAGE", "ROMMON", "PACKAGE cisco9k-rpbase....pkg", or "image"
    image_type: str | None = None  # "Production", "Special" (not a release build), "Release"
    # Normalized: "MLDSA87" (ML-DSA with its variant), "LMS", "2048-bit RSA", "HMAC", ...
    signature_algorithm: str | None = None
    variant: str | None = None  # ML-DSA variant ("87") or LMS mode ("LMS_SHA256_M24_H20")
    hash_algorithm: str | None = None  # e.g. "SHA512"
    signer: str | None = None
    verifier: str | None = None


class BootIntegrity(_Model):
    """Secure platform / boot state."""

    secure_boot_enabled: bool | None = None
    # Hardware root of trust (e.g. Cisco Trust Anchor module) is present and active.
    trust_anchor_present: bool | None = None
    # The image carries a signature (informational; see image_signature_valid).
    image_signed: bool | None = None
    # The running image's signature was verified as valid.
    image_signature_valid: bool | None = None
    signature_algorithm: str | None = None  # e.g. "2048-bit RSA"
    hash_algorithm: str | None = None  # e.g. "SHA512"
    signer: str | None = None
    # Every signed component, for the software signature rating. The fields above describe
    # the system image (or the first component when there is no system image).
    components: list[SignedComponent] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class Neighbor(_Model):
    """A directly connected device learned from CDP or LLDP. Recorded, not scanned."""

    protocol: str = "cdp"  # "cdp" or "lldp"
    device_id: str  # CDP device ID or LLDP system name (chassis ID if no name)
    address: str | None = None  # management IP
    platform: str | None = None
    local_interface: str | None = None
    remote_interface: str | None = None
    software: str | None = None  # CDP version / LLDP system description
    chassis_id: str | None = None
    source: str | None = None  # "ssh_cli", "snmp", "netconf", ...


class ProtocolCollection(_Model):
    """Config-only protocols read from a device (SNMP, BGP, MACsec, RADIUS, TACACS+).

    ``notes`` says what could not be read, so an empty ``configs`` is not mistaken
    for "none configured" when a command failed.
    """

    configs: list[ProtocolConfig] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

_REGISTRY: dict[str, type[BaseCollector]] = {}


def get_collector_class(vendor: str) -> type[BaseCollector]:
    """Look up a registered collector class by vendor key (case-insensitive)."""
    try:
        return _REGISTRY[vendor.lower()]
    except KeyError:
        known = ", ".join(sorted(_REGISTRY)) or "none"
        raise CollectorError(
            f"No collector registered for vendor {vendor!r} (known: {known})"
        ) from None


def registered_vendors() -> list[str]:
    """Return the vendor keys of all registered collectors."""
    return sorted(_REGISTRY)


# ---------------------------------------------------------------------------
# Abstract base class
# ---------------------------------------------------------------------------


class BaseCollector(abc.ABC):
    """Contract every vendor collector must satisfy.

    Collectors are synchronous because Netmiko and NAPALM are. Async callers
    (such as FastAPI handlers) should run them in a worker thread.

    Usage::

        with CiscoCollector("10.0.0.1", creds) as collector:
            info = collector.get_platform_info()
    """

    #: Registry key, lowercase, unique per vendor (for example "cisco").
    #: Every concrete subclass must set this.
    vendor: ClassVar[str]

    def __init_subclass__(cls, **kwargs: object) -> None:
        super().__init_subclass__(**kwargs)
        # Only classes that declare ``vendor`` themselves register. Abstract
        # intermediate classes can skip it.
        if "vendor" in cls.__dict__:
            key = cls.vendor
            if not key or key != key.lower():
                raise TypeError(f"{cls.__name__}.vendor must be a non-empty lowercase string")
            if key in _REGISTRY:
                raise TypeError(
                    f"Vendor {key!r} is already registered by {_REGISTRY[key].__name__}"
                )
            _REGISTRY[key] = cls

    def __init__(
        self,
        host: str,
        credentials: DeviceCredentials,
        *,
        port: int | None = None,
        timeout: float = 30,
        connect_timeout: float = 5,
    ) -> None:
        """``connect_timeout`` bounds the TCP/SSH connect; ``timeout`` bounds each command."""
        if not getattr(type(self), "vendor", None):
            raise TypeError(f"{type(self).__name__} must define a 'vendor' class attribute")
        self.host = host
        self.credentials = credentials
        self.port = port
        self.timeout = timeout
        self.connect_timeout = connect_timeout

    # -- lifecycle ---------------------------------------------------------

    @abc.abstractmethod
    def connect(self) -> None:
        """Open a session to the device.

        Raises:
            CollectorConnectionError: on network or authentication failure.
        """

    @abc.abstractmethod
    def disconnect(self) -> None:
        """Close the session. Must be safe to call when not connected."""

    # -- data gathering ----------------------------------------------------

    @abc.abstractmethod
    def get_platform_info(self) -> PlatformInfo:
        """Return device identity (model, OS, version, serial)."""

    @abc.abstractmethod
    def get_crypto_config(self) -> CryptoConfig:
        """Return transport crypto configuration (SSH, TLS, IPsec).

        Protocols the device does not support or that cannot be queried should
        be left empty or None, with an explanation added to ``notes``.
        """

    @abc.abstractmethod
    def get_boot_integrity(self) -> BootIntegrity:
        """Return Secure Boot and image signing state.

        Use None for facts that cannot be determined. Do not guess.
        """

    def get_neighbors(self) -> list[Neighbor]:
        """Directly connected neighbors (CDP/LLDP). Optional; the default is none.

        Every command sent must be on ``core.allowlist.READ_ONLY_COMMANDS``.
        """
        return []

    def get_protocol_configs(self) -> ProtocolCollection:
        """Protocols the wire does not show, read from configuration. Optional.

        Settings use the vocabulary of ``config_protocols`` in standards/catalog.yaml.
        Never return keys, passwords or community strings; only their length in bits.
        Every command sent must be on ``core.allowlist.READ_ONLY_COMMANDS``.
        """
        return ProtocolCollection()

    def abort(self) -> None:  # noqa: B027 - optional hook, no-op by default
        """Stop an in-progress collection. Called from another thread; must not block.

        The orchestrator calls this when a host exceeds its time limit, because
        a worker thread cannot be killed. Afterwards every further command must
        fail fast. The default does nothing, so a timed-out collection runs
        until the vendor library's own timeouts end it.
        """

    # -- context manager ---------------------------------------------------

    def __enter__(self) -> Self:
        self.connect()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.disconnect()
