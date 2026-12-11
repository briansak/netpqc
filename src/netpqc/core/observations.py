"""What credential-less probes and model-driven sources observed on a host.

These are plain data models shared by discovery (which fills them) and the
evaluators (which score them). They hold no secrets. None means "not observed".
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

# Provenance tags: where a piece of data came from.
SOURCE_SSH_CLI = "ssh_cli"
SOURCE_SSH_PROBE = "ssh_probe"
SOURCE_TLS_PROBE = "tls_probe"
SOURCE_NETCONF = "netconf"
SOURCE_RESTCONF = "restconf"
SOURCE_SNMP = "snmp"
SOURCE_CT_LOG = "ct_log"
SOURCE_IKE_PROBE = "ike_probe"
SOURCE_REDFISH = "redfish"
SOURCE_MOCK = "mock"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


StepOutcome = Literal["accepted", "refused", "info", "error"]


class ProbeStep(_Model):
    """One exchange of a credential-less probe: what was sent and what came back.

    Text is a readable summary of the messages (no raw bytes, no key material).
    """

    at: datetime
    title: str = Field(max_length=160)
    sent: str | None = Field(default=None, max_length=4000)
    received: str | None = Field(default=None, max_length=4000)
    outcome: StepOutcome = "info"


class CertificateInfo(_Model):
    """Facts about one X.509 certificate (no private data)."""

    subject: str | None = None
    issuer: str | None = None
    serial_number: str | None = None
    # Normalized key type: "rsa", "ec", "ed25519", "ed448", "ml-dsa-65", "slh-dsa-...", ...
    public_key_algorithm: str
    public_key_oid: str | None = None
    key_bits: int | None = None  # RSA modulus / DSA size
    curve: str | None = None  # "secp384r1", ...
    # Normalized signature algorithm, e.g. "sha256WithRSAEncryption", "ecdsa-with-SHA384".
    signature_algorithm: str | None = None
    signature_oid: str | None = None
    signature_hash: str | None = None  # "sha256", "sha384", None for ML-DSA / EdDSA
    dns_names: list[str] = Field(default_factory=list)
    not_before: datetime | None = None
    not_after: datetime | None = None
    sct_count: int = 0  # embedded Signed Certificate Timestamps
    is_wildcard: bool = False
    self_signed: bool = False
    is_ca: bool = False  # Basic Constraints says this certificate may issue certificates


# What the server sent as its certificate chain (leaf first). The scanner holds no trust
# store, so this describes the chain as sent, never whether it is trusted.
ChainStatus = Literal["self_signed", "leaf_only", "partial", "complete", "not_visible"]
CHAIN_STATUS_LABELS: dict[str, str] = {
    "self_signed": "Self-signed certificate",
    "leaf_only": "Leaf only; the issuing CA was not sent",
    "partial": "Chain sent without its root",
    "complete": "Chain sent, root included",
    "not_visible": "Chain not visible; only the leaf was read",
}


def classify_chain(chain: list[CertificateInfo], *, visible: bool = True) -> ChainStatus | None:
    """How complete the chain a server sent is. None when there is no certificate."""
    if not chain:
        return None
    if not visible:
        return "not_visible"
    if len(chain) == 1:
        return "self_signed" if chain[0].self_signed else "leaf_only"
    return "complete" if chain[-1].self_signed else "partial"


def chain_role(chain: list[CertificateInfo], index: int) -> str:
    """ "leaf", "intermediate" or "root" for one certificate of a chain."""
    if index == 0:
        return "leaf"
    return "root" if chain[index].self_signed else "intermediate"


class HostKeyInfo(_Model):
    """One SSH host key, from a credential-less probe or the device config."""

    algorithm: str  # as negotiated, e.g. "rsa-sha2-512", "ecdsa-sha2-nistp384"
    key_type: str  # key blob type, e.g. "ssh-rsa", "ecdsa-sha2-nistp384", "ssh-ed25519"
    bits: int | None = None
    curve: str | None = None  # "nistp384", ...
    fingerprint: str | None = None  # OpenSSH style, "SHA256:<base64>"


class SshProbeResult(_Model):
    """SSH server identity and algorithm lists from its KEXINIT, without logging in."""

    port: int = 22
    banner: str | None = None
    kex_algorithms: list[str] = Field(default_factory=list)
    host_key_algorithms: list[str] = Field(default_factory=list)
    encryption_algorithms: list[str] = Field(default_factory=list)
    mac_algorithms: list[str] = Field(default_factory=list)
    host_keys: list[HostKeyInfo] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    transcript: list[ProbeStep] = Field(default_factory=list)


class TlsProbeResult(_Model):
    """One TLS listener, probed with crafted ClientHellos (no application data)."""

    port: int
    server_name: str | None = None
    versions: list[str] = Field(default_factory=list)  # "TLSv1.3", "TLSv1.2"
    # Groups the server accepted, by IANA name (e.g. "X25519MLKEM768", "secp384r1").
    groups: list[str] = Field(default_factory=list)
    groups_tested: list[str] = Field(default_factory=list)
    # The group the server picked when offered every group, post-quantum ones first (what
    # a modern client gets): None when TLS 1.3 was not observed.
    preferred_group: str | None = None
    negotiated_cipher: str | None = None
    # Every cipher suite accepted per version, in the order the server picked them when
    # offered all (TLS 1.3: IANA names; TLS 1.2: OpenSSL names). Empty when not enumerated.
    cipher_suites: dict[str, list[str]] = Field(default_factory=dict)
    certificate: CertificateInfo | None = None
    chain: list[CertificateInfo] = Field(default_factory=list)  # leaf first, when available
    chain_status: ChainStatus | None = None
    notes: list[str] = Field(default_factory=list)
    transcript: list[ProbeStep] = Field(default_factory=list)


class CtCertificate(_Model):
    """A certificate seen in Certificate Transparency logs."""

    log_id: int | None = None  # crt.sh id
    common_name: str | None = None
    names: list[str] = Field(default_factory=list)
    issuer: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    is_wildcard: bool = False
    expired: bool = False
    expiring_soon: bool = False
    details: CertificateInfo | None = None  # when the certificate itself was fetched


class CtAudit(_Model):
    """CT log results for one domain. Names found here are recorded, never scanned."""

    domain: str
    source: str = "crt.sh"
    names: list[str] = Field(default_factory=list)
    certificates: list[CtCertificate] = Field(default_factory=list)
    truncated: bool = False
    notes: list[str] = Field(default_factory=list)


class IkeProposal(_Model):
    """Transforms an IKEv2 responder selected, by catalog name ("aes256gcm16", "ecp384", ...)."""

    encryption: str | None = None
    prf: str | None = None
    integrity: str | None = None
    key_exchange: str | None = None
    # RFC 9370 ADDKE1..ADDKE7, in order; "none" where the responder chose NONE.
    additional_key_exchanges: list[str] = Field(default_factory=list)


class IkeProbeResult(_Model):
    """An IKEv2 responder, probed with unauthenticated IKE_SA_INIT requests.

    Accepted/rejected lists are learned one transform at a time; a transform in
    neither list was not tested or got no answer.
    """

    port: int  # 500, or 4500 (NAT-T)
    ike_version: str | None = None  # "2.0"; "1.0" if only an IKEv1 answer came back
    selected: IkeProposal | None = None  # from the full IKE_SA_INIT exchange
    accepted_groups: list[str] = Field(default_factory=list)
    rejected_groups: list[str] = Field(default_factory=list)
    accepted_additional_key_exchanges: list[str] = Field(default_factory=list)
    # True if every accepted proposal needed an ML-KEM additional key exchange.
    additional_key_exchange_required: bool | None = None
    accepted_encryption: list[str] = Field(default_factory=list)
    accepted_integrity: list[str] = Field(default_factory=list)
    accepted_prf: list[str] = Field(default_factory=list)
    ke_payload_bytes: int | None = None  # responder KE data length
    # Status notifications, e.g. INTERMEDIATE_EXCHANGE_SUPPORTED, USE_PPK.
    notifications: list[str] = Field(default_factory=list)
    signature_hashes: list[str] = Field(default_factory=list)  # RFC 7427
    vendor_ids: list[str] = Field(default_factory=list)  # text, or hex when not printable
    vendor: str | None = None  # guessed from vendor IDs
    cookie_required: bool = False
    exchanges: int = 0
    notes: list[str] = Field(default_factory=list)
    transcript: list[ProbeStep] = Field(default_factory=list)


class RedfishProtocol(_Model):
    """One management protocol from a Redfish ManagerNetworkProtocol resource."""

    name: str  # "HTTPS", "SSH", "IPMI", "SNMP", "Telnet", ...
    enabled: bool | None = None
    port: int | None = None
    # Protocol-specific settings, e.g. SNMP {"EnableSNMPv2c": "true"}.
    settings: dict[str, str] = Field(default_factory=dict)


class RedfishCertificate(_Model):
    """A certificate installed on the BMC, with where Redfish lists it."""

    location: str  # @odata.id
    usage: str  # "https" (the BMC's server certificate) or "other" (trust store, LDAP, ...)
    certificate: CertificateInfo | None = None
    notes: list[str] = Field(default_factory=list)


class RedfishResult(_Model):
    """A Redfish service (BMC / chassis manager). Read-only GETs; no settings changed."""

    port: int
    redfish_version: str | None = None
    vendor: str | None = None
    product: str | None = None
    authenticated: bool = False
    # The BMC answered the login with 401/403: it is not retried (see core.loginguard).
    authentication_failed: bool = False
    managers: list[str] = Field(default_factory=list)  # @odata.id of each manager
    model: str | None = None
    firmware_version: str | None = None
    certificates: list[RedfishCertificate] = Field(default_factory=list)
    protocols: list[RedfishProtocol] = Field(default_factory=list)
    # Algorithm lists found in security resources, keyed by JSON path.
    security_settings: dict[str, list[str]] = Field(default_factory=dict)
    security_state: str | None = None  # e.g. HPE iLO "Production", "FIPS", "CNSA"
    notes: list[str] = Field(default_factory=list)


class ProtocolConfig(_Model):
    """One protocol as configured on a device, for protocols the wire does not show.

    ``protocol`` and the setting names and values use the catalog's vocabulary
    (``config_protocols`` in standards/catalog.yaml), for example protocol ``bgp``,
    service ``neighbor 192.0.2.1``, settings ``{"auth": "tcp-ao", "mac": "hmac-sha-256"}``.
    Keys and passwords are never stored, only their length in bits when the device shows it.
    """

    protocol: str = Field(max_length=32)
    service: str = Field(max_length=200)  # what it is configured on: a neighbor, an interface
    settings: dict[str, str] = Field(default_factory=dict)
    key_bits: int | None = Field(default=None, ge=0, le=65536)
    source: str | None = None
