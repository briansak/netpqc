"""Risk matrix: CNSA 2.0 / NIST PQC rating of an endpoint across five pillars.

Pillars (columns of the UI risk matrix):

1. CNSA approval  overall endpoint rating, from the pillars below plus symmetric ciphers
2. SSH KEX        key exchange algorithms the SSH server accepts
3. HTTPS KEX      TLS versions and supported groups the TLS listeners accept
4. Host key       SSH host key types, sizes and signature hashes
5. Cert key       certificate public keys, curves/moduli and signature hashes

Optional pillar, present only for hosts probed with the ikev2 method:

6. IKE KEX        IKEv2 key exchange methods and RFC 9370 ML-KEM additional key
                  exchanges the responder accepts. A hybrid whose ML-KEM part the
                  responder requires rates as that ML-KEM parameter set.

Algorithm tiers come from ``standards/catalog.yaml``; this module only combines
them. Two combination rules:

- Offered sets (a server accepts any of several algorithms): all compliant ->
  COMPLIANT; any PQC/hybrid option among them -> TRANSITION ("hybrid or
  mixed"); classical only -> EXPOSED if anything exposed is accepted, else LEGACY.
- One key: the worse of its key rating and its signature hash rating.

Symmetric ciphers and MACs (SSH, TLS, IKE transforms) are rated as the worst
one offered. They can only lower the overall rating (3DES offered exposes the
endpoint); AES-256 never raises it. Management protocols a BMC reports enabled
through Redfish (IPMI over LAN, Telnet, HTTP, SNMPv1/v2c) lower it the same way.

Deprecated protocol versions (NSA CSA PP-26-4956) are rated per host and lower
the overall rating the same way, each with its own finding_code:

- DEPRECATED_TLS_VERSION  TLS below 1.3 accepted. TLS 1.1 or older -> EXPOSED;
  TLS 1.2 -> LEGACY (EXPOSED with non-CNSA groups or RSA key transport), or
  TRANSITION when the listener also offers TLS 1.3 with a PQC group.
- DEPRECATED_SSH_VERSION  SSH protocol 1 (banner or configured 1.x/1.99) -> EXPOSED.
- DEPRECATED_IKE_VERSION  IKEv1 (probe answer or configured policy) -> EXPOSED.

Threat vectors (catalog.yaml "advisory"): key exchange pillars are HNDL, host
key and certificate pillars TNFL; ``threat_vector_tiers`` gives the worst tier
per vector for reports and the CBOM.

Observed data (credential-less probes) is preferred over configured data (CLI,
NETCONF, RESTCONF); each pillar records which source it used. The rules-based
transport/platform pillars (gates and YAML vendor rules) are separate and not
changed by this module.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from netpqc.collectors.base import SignedComponent
from netpqc.core.observations import (
    CHAIN_STATUS_LABELS,
    SOURCE_CT_LOG,
    SOURCE_IKE_PROBE,
    SOURCE_REDFISH,
    SOURCE_SSH_CLI,
    SOURCE_SSH_PROBE,
    SOURCE_TLS_PROBE,
    CertificateInfo,
    HostKeyInfo,
    chain_role,
)
from netpqc.db.models import (
    CnsaTier,
    EvalStandard,
    FindingCategory,
    MatrixPillar,
    PQCStatus,
    ThreatVector,
)
from netpqc.evaluators.findings import FindingDraft
from netpqc.evaluators.host import HostSnapshot
from netpqc.evaluators.support import (
    SUPPORT_FIX,
    SUPPORT_LABELS,
    Support,
    SupportGroup,
    build_group,
    worst_support,
)
from netpqc.evaluators.support import remediation as support_remediation
from netpqc.evaluators.trust_notices import (
    chrome_p256_finding,
    chrome_p256_hits,
    chrome_p256_note,
)
from netpqc.evaluators.vendor_path import vendor_path_notes
from netpqc.rules import PlatformRules
from netpqc.rules.versions import parse_tls_version
from netpqc.standards import Catalog, Rating, default_catalog

SOFTWARE_SIGNATURE_CODE = "SOFTWARE_SIGNATURE_NOT_APPROVED"

PQC_STATUS_BY_TIER: dict[CnsaTier, PQCStatus] = {
    CnsaTier.COMPLIANT: PQCStatus.READY,
    CnsaTier.TRANSITION: PQCStatus.HYBRID,
    CnsaTier.LEGACY: PQCStatus.UPGRADABLE,
    CnsaTier.EXPOSED: PQCStatus.VULNERABLE,
    CnsaTier.UNKNOWN: PQCStatus.UNKNOWN,
}

# For "the worse of" within one key. UNKNOWN sits below EXPOSED: an unknown
# hash never hides an exposed key.
_SEVERITY_RANK = {
    CnsaTier.COMPLIANT: 0,
    CnsaTier.TRANSITION: 1,
    CnsaTier.LEGACY: 2,
    CnsaTier.UNKNOWN: 3,
    CnsaTier.EXPOSED: 4,
}
_PQC_TIERS = frozenset({CnsaTier.COMPLIANT, CnsaTier.TRANSITION})

STANDARD_LABELS = {EvalStandard.CNSA_2_0: "CNSA 2.0", EvalStandard.NIST_PQC: "NIST PQC"}
PILLAR_TITLES = {
    MatrixPillar.CNSA_APPROVAL: "CNSA approval",
    MatrixPillar.SSH_KEX: "SSH key exchange",
    MatrixPillar.HTTPS_KEX: "HTTPS key exchange",
    MatrixPillar.HOST_KEY: "SSH host key",
    MatrixPillar.CERT_KEY: "Certificate key",
    MatrixPillar.IKE_KEX: "IPsec key exchange (IKE)",
}
# Rated only when their discovery method ran; absent from the matrix otherwise.
OPTIONAL_PILLARS = frozenset({MatrixPillar.IKE_KEX})


class Assessment(BaseModel):
    """One rated algorithm, key or certificate within a pillar."""

    model_config = ConfigDict(extra="forbid")

    name: str
    tier: CnsaTier
    kind: str | None = None
    note: str | None = None


class PillarResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pillar: MatrixPillar
    tier: CnsaTier
    source: str | None = None
    assessments: list[Assessment] = Field(default_factory=list)
    remediation: str | None = None
    notes: list[str] = Field(default_factory=list)
    # Does the endpoint accept a compliant option at all (see evaluators/support.py)?
    # None when the pillar has no choice to classify (a single key, or nothing observed).
    support: Support | None = None
    support_groups: list[SupportGroup] = Field(default_factory=list)


class Deprecation(BaseModel):
    """A protocol version with no PQC path (catalog.yaml advisory.deprecations)."""

    model_config = ConfigDict(extra="forbid")

    code: str  # "DEPRECATED_TLS_VERSION", "DEPRECATED_SSH_VERSION", "DEPRECATED_IKE_VERSION"
    protocol: str  # "tls", "ssh", "ike"
    pillar: MatrixPillar
    tier: CnsaTier
    versions: list[str]  # the deprecated versions accepted, e.g. ["TLSv1.2"]
    listeners: list[str]  # where, e.g. ["tcp/443 (TLSv1.3, TLSv1.2)"]
    source: str | None = None


class Preference(BaseModel):
    """Which key exchange a modern client would actually negotiate with this server.

    Support is not use: a server can accept ML-KEM and still prefer a classical group.
    """

    model_config = ConfigDict(extra="forbid")

    pillar: MatrixPillar
    protocol: str  # "tls", "ssh"
    listener: str  # "tcp/443"
    # pqc_preferred: a standard post-quantum option is negotiated; pqc_not_preferred: it is
    # supported but a classical one is negotiated; prestandard_preferred: the negotiated
    # option is a pre-standard hybrid although a standard one is supported.
    status: Literal["pqc_preferred", "pqc_not_preferred", "prestandard_preferred"]
    negotiated: str
    negotiated_tier: CnsaTier
    supported: list[str]  # standard post-quantum options the server accepts
    basis: str  # how the negotiated option was determined
    source: str | None = None


class RiskMatrix(BaseModel):
    """The five pillar ratings for one host, plus the inputs shown in reports."""

    model_config = ConfigDict(extra="forbid")

    standard: EvalStandard
    cnsa_approval: CnsaTier
    pillars: dict[MatrixPillar, PillarResult]
    symmetric: PillarResult | None = None
    # Redfish-reported management protocols (BMCs only).
    management: PillarResult | None = None
    # Protocols read from the device configuration (BGP, SNMP, MACsec, ...), by class.
    protocols: PillarResult | None = None
    # Signatures on the running software, one per signed part (informational: does not change
    # the tiers above; the exposed and legacy parts also become findings).
    software_signing: PillarResult | None = None
    deprecations: list[Deprecation] = Field(default_factory=list)
    # Worst support across the pillars and ciphers: enforced, configurable (a compliant option
    # is accepted next to others: fix by configuration) or unsupported (needs an upgrade).
    support: Support | None = None
    # Post-quantum support versus what clients negotiate (informational; does not change tiers).
    preferences: list[Preference] = Field(default_factory=list)
    # Worst tier per CSA threat vector (see threat_vector_tiers).
    threat_vectors: dict[ThreatVector, CnsaTier] = Field(default_factory=dict)
    # Protocol versions seen per listener, e.g. "tls tcp/443: TLSv1.3, TLSv1.2".
    protocol_versions: list[str] = Field(default_factory=list)
    ssh_kex_algorithms: list[str] = Field(default_factory=list)
    tls_probed_groups: list[str] = Field(default_factory=list)
    host_key_details: list[str] = Field(default_factory=list)
    cert_key_details: list[str] = Field(default_factory=list)
    ike_details: list[str] = Field(default_factory=list)
    management_details: list[str] = Field(default_factory=list)
    protocol_details: list[str] = Field(default_factory=list)


class MatrixEvaluation(BaseModel):
    matrix: RiskMatrix
    findings: list[FindingDraft]


# -- combination rules ----------------------------------------------------------


def worse(*tiers: CnsaTier) -> CnsaTier:
    return max(tiers, key=_SEVERITY_RANK.__getitem__)


def combine_offered(tiers: Iterable[CnsaTier]) -> CnsaTier:
    """Rating of a set of algorithms the endpoint accepts (see module docstring)."""
    rated = [t for t in tiers if t is not CnsaTier.UNKNOWN]
    if not rated:
        return CnsaTier.UNKNOWN
    if all(t is CnsaTier.COMPLIANT for t in rated):
        return CnsaTier.COMPLIANT
    if any(t in _PQC_TIERS for t in rated):
        return CnsaTier.TRANSITION
    return CnsaTier.EXPOSED if CnsaTier.EXPOSED in rated else CnsaTier.LEGACY


def combine_overall(pillars: Iterable[CnsaTier]) -> CnsaTier:
    """Endpoint rating from pillar ratings; NOT_APPLICABLE pillars are skipped."""
    tiers = [t for t in pillars if t is not CnsaTier.NOT_APPLICABLE]
    known = [t for t in tiers if t is not CnsaTier.UNKNOWN]
    if not known:
        return CnsaTier.UNKNOWN
    if CnsaTier.EXPOSED in known:
        return CnsaTier.EXPOSED
    if all(t is CnsaTier.COMPLIANT for t in known):
        # Compliance cannot be claimed while a pillar is unobserved.
        return CnsaTier.COMPLIANT if len(known) == len(tiers) else CnsaTier.UNKNOWN
    if any(t in _PQC_TIERS for t in known):
        return CnsaTier.TRANSITION
    return CnsaTier.LEGACY


def _assess(rating: Rating) -> Assessment:
    return Assessment(name=rating.name, tier=rating.tier, kind=rating.kind, note=rating.note)


def _offenders(assessments: list[Assessment], tier: CnsaTier) -> list[str]:
    """Names to quote in remediation: the weakest rated entries."""
    if tier is CnsaTier.COMPLIANT:
        return []
    ranked = [a for a in assessments if a.tier in _SEVERITY_RANK and a.tier is not CnsaTier.UNKNOWN]
    if not ranked:
        return []
    worst = max(_SEVERITY_RANK[a.tier] for a in ranked)
    return [a.name for a in ranked if _SEVERITY_RANK[a.tier] == worst]


def _pillar(
    pillar: MatrixPillar,
    tier: CnsaTier,
    assessments: list[Assessment],
    source: str | None,
    catalog: Catalog,
    notes: list[str] | None = None,
    groups: list[SupportGroup] | None = None,
) -> PillarResult:
    groups = groups or []
    return PillarResult(
        pillar=pillar,
        tier=tier,
        source=source,
        assessments=assessments,
        # Where a fix is known to be a configuration change or an upgrade, say which.
        remediation=support_remediation(groups, catalog)
        or catalog.remediation_for(pillar.value, tier, _offenders(assessments, tier)),
        notes=list(notes or []),
        support=worst_support(groups),
        support_groups=groups,
    )


def _not_applicable(pillar: MatrixPillar, source: str | None, note: str) -> PillarResult:
    return PillarResult(pillar=pillar, tier=CnsaTier.NOT_APPLICABLE, source=source, notes=[note])


# -- key helpers ------------------------------------------------------------------


def catalog_key_type(algorithm: str, curve: str | None = None) -> str:
    """Catalog public_keys name for a normalized key or signature algorithm."""
    algorithm = algorithm.lower()
    if algorithm == "ec":
        return f"ec:{curve}" if curve else "ec:unknown"
    if algorithm.startswith("slh-dsa"):
        return "slh-dsa"
    if algorithm.startswith("composite"):
        return "composite"
    return algorithm


def rate_certificate_key(
    *,
    key_algorithm: str,
    curve: str | None,
    key_bits: int | None,
    signature_algorithm: str | None,
    signature_hash: str | None,
    standard: EvalStandard,
    catalog: Catalog,
    check_signature: bool = True,
) -> Rating:
    """Rating of a certificate's public key and (unless a root) its signature."""
    key_type = catalog_key_type(key_algorithm, curve)
    key = catalog.rate_public_key(key_type, key_bits, standard)
    tiers = [key.tier]
    signature = (signature_algorithm or "").lower()
    sig_type = catalog_key_type(signature)
    if not check_signature:
        pass  # a root signs itself: only its key matters
    elif signature and sig_type in catalog.public_keys and sig_type not in ("rsa", "dsa"):
        # PQC / EdDSA signatures have no separate hash; rate the algorithm itself.
        tiers.append(catalog.rate_public_key(sig_type, None, standard).tier)
    elif signature_hash:
        hash_rating = catalog.rate_hash(signature_hash, standard)
        tiers.append(hash_rating.tier if hash_rating else CnsaTier.UNKNOWN)
    elif signature:
        tiers.append(CnsaTier.UNKNOWN)
    return Rating(name="", tier=worse(*tiers), kind=key.kind, note=key.note)


def _rate_certificate(
    cert: CertificateInfo, standard: EvalStandard, catalog: Catalog, *, is_root: bool = False
) -> Rating:
    rating = rate_certificate_key(
        key_algorithm=cert.public_key_algorithm,
        curve=cert.curve,
        key_bits=cert.key_bits,
        signature_algorithm=cert.signature_algorithm,
        signature_hash=cert.signature_hash,
        standard=standard,
        catalog=catalog,
        check_signature=not is_root,
    )
    return Rating(
        name=describe_certificate(cert), tier=rating.tier, kind=rating.kind, note=rating.note
    )


def _common_name(subject: str) -> str:
    """The CN of an RFC 4514 subject, else the whole string."""
    for part in subject.split(","):
        if part.strip().upper().startswith("CN="):
            return part.strip()[3:] or subject
    return subject


def describe_certificate(cert: CertificateInfo) -> str:
    key = cert.public_key_algorithm.upper()
    if cert.key_bits:
        key += f"-{cert.key_bits}"
    if cert.curve:
        key += f" {cert.curve}"
    subject = cert.dns_names[0] if cert.dns_names else (cert.subject or "certificate")
    if cert.is_ca:
        subject = f"CA {_common_name(subject)}"
    return f"{subject}: {key}, {cert.signature_algorithm or 'unknown signature'}"


def _host_key_type(info: HostKeyInfo) -> str:
    key_type = info.key_type.lower()
    if "rsa" in key_type:
        return "rsa"
    if "ed25519" in key_type:
        return "ed25519"
    if "ed448" in key_type:
        return "ed448"
    if "dss" in key_type:
        return "dsa"
    curve = info.curve or key_type.rsplit("-", 1)[-1]
    return {
        "nistp256": "ec:secp256r1",
        "nistp384": "ec:secp384r1",
        "nistp521": "ec:secp521r1",
    }.get(curve, key_type)


def _key_label(key_type: str, bits: int | None) -> str:
    """'rsa', 3072 -> 'RSA-3072'; 'ec:secp384r1' -> 'P-384'."""
    if key_type.startswith("ec:secp") and key_type.endswith("r1"):
        return "P-" + key_type.removeprefix("ec:secp").removesuffix("r1")
    return f"{key_type.upper()}-{bits}" if bits else key_type.upper()


def _rate_host_key_algorithm(
    algorithm: str,
    keys: list[HostKeyInfo],
    cli_bits: int | None,
    standard: EvalStandard,
    catalog: Catalog,
) -> Rating:
    spec = catalog.ssh_host_keys.get(algorithm)
    if spec is None:
        return Rating(name=algorithm, tier=CnsaTier.UNKNOWN, note="Unrecognized host key algorithm")
    bits = next((k.bits for k in keys if _host_key_type(k) == spec.key and k.bits), None)
    if bits is None and spec.key == "rsa":
        bits = cli_bits
    key = catalog.rate_public_key(spec.key, bits, standard)
    tiers = [key.tier]
    if spec.hash:
        hash_rating = catalog.rate_hash(spec.hash, standard)
        tiers.append(hash_rating.tier if hash_rating else CnsaTier.UNKNOWN)
    label = f"{algorithm} ({_key_label(spec.key, bits)})" if bits else algorithm
    return Rating(name=label, tier=worse(*tiers), kind=key.kind, note=key.note)


# -- pillars ----------------------------------------------------------------------


def _ssh_kex(snapshot: HostSnapshot, standard: EvalStandard, catalog: Catalog) -> PillarResult:
    probe = snapshot.ssh_probe
    ssh = snapshot.crypto.ssh if snapshot.crypto else None
    source: str | None
    if probe is not None and probe.kex_algorithms:
        names, source = probe.kex_algorithms, SOURCE_SSH_PROBE
    elif ssh is not None:
        source = snapshot.sources.get("ssh", SOURCE_SSH_CLI)
        if not ssh.enabled:
            return _not_applicable(MatrixPillar.SSH_KEX, source, "SSH server is disabled.")
        names = ssh.kex_algorithms
    elif probe is not None:
        return _not_applicable(MatrixPillar.SSH_KEX, SOURCE_SSH_PROBE, "No SSH server answered.")
    else:
        names, source = [], None

    ratings = [r for name in names if (r := catalog.rate_ssh_kex(name, standard))]
    assessments = [_assess(r) for r in ratings]
    tier = combine_offered(a.tier for a in assessments)
    notes = [] if names else ["Key exchange algorithms not observed."]
    groups = _kex_groups("SSH key exchange", assessments)
    return _pillar(MatrixPillar.SSH_KEX, tier, assessments, source, catalog, notes, groups)


def _host_key(snapshot: HostSnapshot, standard: EvalStandard, catalog: Catalog) -> PillarResult:
    probe = snapshot.ssh_probe
    ssh = snapshot.crypto.ssh if snapshot.crypto else None
    keys: list[HostKeyInfo] = []
    cli_bits: int | None = None
    source: str | None
    if probe is not None and (probe.host_keys or probe.host_key_algorithms):
        algorithms = probe.host_key_algorithms or [k.algorithm for k in probe.host_keys]
        keys, source = probe.host_keys, SOURCE_SSH_PROBE
        if ssh is not None:
            cli_bits = ssh.host_key_bits
    elif ssh is not None:
        source = snapshot.sources.get("ssh", SOURCE_SSH_CLI)
        if not ssh.enabled:
            return _not_applicable(MatrixPillar.HOST_KEY, source, "SSH server is disabled.")
        algorithms, cli_bits = ssh.host_key_algorithms, ssh.host_key_bits
        if not algorithms and cli_bits:
            # Only the RSA modulus is known: rate the key size, not a signature hash.
            key = catalog.rate_public_key("rsa", cli_bits, standard)
            rating = Rating(name=f"RSA-{cli_bits} host key", tier=key.tier, kind=key.kind)
            return _pillar(
                MatrixPillar.HOST_KEY,
                key.tier,
                [_assess(rating)],
                source,
                catalog,
                ["Host key signature algorithms not reported; rated on key size only."],
            )
    elif probe is not None:
        return _not_applicable(MatrixPillar.HOST_KEY, SOURCE_SSH_PROBE, "No SSH server answered.")
    else:
        algorithms, source = [], None

    assessments = [
        _assess(_rate_host_key_algorithm(a, keys, cli_bits, standard, catalog)) for a in algorithms
    ]
    tier = combine_offered(a.tier for a in assessments)
    notes = [] if algorithms else ["Host key algorithms not observed."]
    return _pillar(MatrixPillar.HOST_KEY, tier, assessments, source, catalog, notes)


def _https_kex(snapshot: HostSnapshot, standard: EvalStandard, catalog: Catalog) -> PillarResult:
    probes = snapshot.tls_probes
    assessments: list[Assessment] = []
    notes: list[str] = []
    source: str | None
    if probes:
        source = SOURCE_TLS_PROBE
        groups = sorted({g for p in probes for g in p.groups})
        versions = sorted({v for p in probes for v in p.versions})
        if not groups:
            notes.append("TLS answered but no tested group was accepted.")
            rsa_bits = [
                p.certificate.key_bits or 0
                for p in probes
                if p.certificate and p.certificate.public_key_algorithm == "rsa"
            ]
            if rsa_bits and "TLSv1.3" not in versions:
                # No (EC)DHE group accepted on TLS <= 1.2: RSA key transport.
                bits = min(rsa_bits) or None
                key = catalog.rate_public_key("rsa", bits, standard)
                assessments.append(
                    Assessment(
                        name=f"RSA key transport (RSA-{bits})",
                        tier=key.tier,
                        kind="classical",
                        note="No forward secrecy; no PQC key exchange possible before TLS 1.3.",
                    )
                )
    elif snapshot.sources.get("tls") == SOURCE_TLS_PROBE:
        return _not_applicable(
            MatrixPillar.HTTPS_KEX, SOURCE_TLS_PROBE, "No TLS listener answered."
        )
    elif snapshot.crypto and snapshot.crypto.tls:
        source = snapshot.sources.get("tls", SOURCE_SSH_CLI)
        groups = sorted({g for e in snapshot.crypto.tls for g in e.key_exchange_groups})
        versions = sorted({v for e in snapshot.crypto.tls for v in e.protocol_versions})
        if not groups:
            notes.append("Configured TLS listeners do not report key exchange groups.")
    elif snapshot.tls_collected:
        return _not_applicable(
            MatrixPillar.HTTPS_KEX, snapshot.sources.get("tls"), "No TLS listeners configured."
        )
    else:
        source, groups, versions = None, [], []
        notes.append("TLS not observed.")

    key_transport = bool(assessments)
    for version in versions:
        rating = catalog.rate_tls_version(version, standard)
        if rating is not None:
            assessments.append(_assess(rating))
    assessments += [_assess(catalog.rate_tls_group(g, standard)) for g in groups]
    static_rsa = sorted({s for p in probes for s in _static_rsa_suites(p.cipher_suites)})
    if static_rsa:
        assessments.append(
            Assessment(
                name="Static RSA key exchange",
                tier=CnsaTier.EXPOSED,
                kind="classical",
                note=(
                    f"Accepted by {', '.join(static_rsa[:3])}"
                    f"{' and others' if len(static_rsa) > 3 else ''}: no forward secrecy, so "
                    "recorded traffic stays readable if the RSA key is ever broken."
                ),
            )
        )
    if groups or key_transport or static_rsa:
        tier = combine_offered(a.tier for a in assessments)
    elif any(a.tier is CnsaTier.EXPOSED for a in assessments):
        tier = CnsaTier.EXPOSED  # an obsolete TLS version alone is enough
    else:
        tier = CnsaTier.UNKNOWN
    return _pillar(
        MatrixPillar.HTTPS_KEX, tier, assessments, source, catalog, notes,
        _https_groups(snapshot, standard, catalog),
    )  # fmt: skip


def _chain_assessments(
    snapshot: HostSnapshot,
    leaves: dict[tuple[str | None, str | None, str], CertificateInfo],
    standard: EvalStandard,
    catalog: Catalog,
    notes: list[str],
) -> list[Assessment]:
    """Rate the CA certificates a server sent next to its own certificate.

    A CA that signs the endpoint certificate has to move to post-quantum signatures too, and
    replacing the endpoint certificate does not change that. A root is rated by its key only
    (it signs itself). What was not sent is not rated: the scanner holds no trust store.
    """
    assessments: list[Assessment] = []
    seen = {(c.serial_number, c.issuer) for c in leaves.values()}
    for probe in snapshot.tls_probes:
        if probe.chain_status is not None:
            notes.append(f"tcp/{probe.port}: {CHAIN_STATUS_LABELS[probe.chain_status]}.")
        for index, cert in enumerate(probe.chain):
            if index == 0 or (cert.serial_number, cert.issuer) in seen:
                continue
            seen.add((cert.serial_number, cert.issuer))
            is_root = chain_role(probe.chain, index) == "root"
            assessments.append(_assess(_rate_certificate(cert, standard, catalog, is_root=is_root)))
    weak = [a for a in assessments if a.tier in (CnsaTier.EXPOSED, CnsaTier.LEGACY)]
    if weak:
        notes.append(
            f"{len(weak)} CA certificate(s) in the chain do not meet the standard. Replacing "
            "the endpoint certificate does not fix that: the CA operator has to reissue the "
            "CA with an approved key and signature."
        )
    return assessments


def _cert_key(snapshot: HostSnapshot, standard: EvalStandard, catalog: Catalog) -> PillarResult:
    notes: list[str] = []
    probe_certs = [p.certificate for p in snapshot.tls_probes if p.certificate is not None]
    ct = snapshot.ct
    ct_certs = [c.details for c in (ct.certificates if ct else []) if c.details is not None]
    redfish = snapshot.redfish
    # The BMC's HTTPS server certificate(s); trust store / LDAP certificates are not rated.
    bmc_certs = [
        c.certificate
        for c in (redfish.certificates if redfish else [])
        if c.usage == "https" and c.certificate is not None
    ]
    source: str | None
    if probe_certs:
        certs, source = probe_certs + bmc_certs, SOURCE_TLS_PROBE
    elif snapshot.certificates:
        certs, source = snapshot.certificates, snapshot.sources.get("certificates")
    elif bmc_certs:
        certs, source = bmc_certs, SOURCE_REDFISH
    elif ct_certs:
        certs, source = ct_certs, SOURCE_CT_LOG
        notes.append("Rated from CT log certificates; the deployed certificate was not probed.")
    elif snapshot.sources.get("tls") == SOURCE_TLS_PROBE:
        return _not_applicable(MatrixPillar.CERT_KEY, SOURCE_TLS_PROBE, "No TLS listener answered.")
    else:
        certs, source = [], None
        notes.append("No certificate observed.")

    unique: dict[tuple[str | None, str | None, str], CertificateInfo] = {}
    for cert in certs:
        unique.setdefault((cert.serial_number, cert.issuer, describe_certificate(cert)), cert)
    assessments = [_assess(_rate_certificate(c, standard, catalog)) for c in unique.values()]
    if source == SOURCE_TLS_PROBE:
        assessments += _chain_assessments(snapshot, unique, standard, catalog, notes)
    tier = combine_offered(a.tier for a in assessments)
    if redfish is not None and any(c.self_signed for c in unique.values()):
        notes.append(
            "Self-signed BMC certificate (often the factory default); replace it with a "
            "CA-issued certificate."
        )
    if ct is not None:
        flagged = [c for c in ct.certificates if c.is_wildcard or c.expiring_soon or c.expired]
        if flagged:
            notes.append(
                f"CT: {sum(c.is_wildcard for c in ct.certificates)} wildcard, "
                f"{sum(c.expiring_soon for c in ct.certificates)} expiring within 30 days, "
                f"{sum(c.expired for c in ct.certificates)} expired of "
                f"{len(ct.certificates)} logged certificate(s)."
            )
    return _pillar(MatrixPillar.CERT_KEY, tier, assessments, source, catalog, notes)


def _symmetric(
    snapshot: HostSnapshot, standard: EvalStandard, catalog: Catalog
) -> PillarResult | None:
    names: list[str] = []
    probe = snapshot.ssh_probe
    ssh = snapshot.crypto.ssh if snapshot.crypto else None
    if probe is not None and probe.encryption_algorithms:
        names += probe.encryption_algorithms + probe.mac_algorithms
    elif ssh is not None and ssh.enabled:
        names += ssh.encryption_algorithms + ssh.mac_algorithms
    for p in snapshot.tls_probes:
        names += [s for suites in p.cipher_suites.values() for s in suites]
        if p.negotiated_cipher:
            names.append(p.negotiated_cipher)
    if snapshot.crypto:
        names += [c for e in snapshot.crypto.tls for c in e.cipher_suites]
    if snapshot.redfish:
        names += [
            name
            for path, values in snapshot.redfish.security_settings.items()
            if "cipher" in path.lower() or "macalgorithm" in path.lower()
            for name in values
        ]
    assessments = [_assess(catalog.rate_symmetric(n, standard)) for n in dict.fromkeys(names)]
    assessments += [
        _assess(catalog.rate_ike_transform(n, standard)) for n in _ike_transforms(snapshot)
    ]
    if not assessments:
        return None
    # No "PQC offered" notion here: any weak cipher or MAC offered is a downgrade target.
    known = [a.tier for a in assessments if a.tier is not CnsaTier.UNKNOWN]
    tier = worse(*known) if known else CnsaTier.UNKNOWN
    groups = _symmetric_groups(snapshot, standard, catalog)
    return PillarResult(
        pillar=MatrixPillar.CNSA_APPROVAL,
        tier=tier,
        assessments=assessments,
        remediation=(
            support_remediation(groups, catalog)
            or catalog.remediation_for("symmetric", tier, _offenders(assessments, tier))
        )
        if tier is CnsaTier.EXPOSED
        else None,
        support=worst_support(groups),
        support_groups=groups,
    )


_TLS_FORWARD_SECRET = ("ECDHE-", "DHE-", "EDH-")


def _static_rsa_suites(cipher_suites: dict[str, list[str]]) -> list[str]:
    """TLS 1.2 suites with RSA key transport (no ECDHE or DHE), by OpenSSL name."""
    return [s for s in cipher_suites.get("TLSv1.2", []) if not s.startswith(_TLS_FORWARD_SECRET)]


def _kex_flag(assessment: Assessment) -> bool | None:
    """A key exchange option meets the standard if it is a standard post-quantum one."""
    if assessment.tier is CnsaTier.UNKNOWN:
        return None
    return assessment.tier in _PQC_TIERS and assessment.kind in _STANDARD_PQ_KINDS


def _kex_groups(label: str, assessments: list[Assessment]) -> list[SupportGroup]:
    group = build_group(label, "kex", [(a.name, _kex_flag(a)) for a in assessments])
    return [group] if group else []


def _https_groups(
    snapshot: HostSnapshot, standard: EvalStandard, catalog: Catalog
) -> list[SupportGroup]:
    """Per TLS listener: is TLS 1.3 accepted, and is a post-quantum group accepted?"""
    listeners: list[tuple[str, list[str], list[str], bool]] = []
    if snapshot.tls_probes:
        for p in snapshot.tls_probes:
            rsa = bool(
                p.certificate
                and p.certificate.public_key_algorithm == "rsa"
                and "TLSv1.3" not in p.versions
            )
            listeners.append((f"TLS tcp/{p.port}", p.versions, p.groups, rsa))
    elif snapshot.crypto:
        for e in snapshot.crypto.tls:
            where = f"TLS {e.name}:{e.port}" if e.port else f"TLS {e.name}"
            listeners.append((where, e.protocol_versions, e.key_exchange_groups, False))
    found: list[SupportGroup] = []
    for where, versions, groups, rsa_transport in listeners:
        accepted = [parse_tls_version(v) for v in versions]
        if any(accepted):
            version_group = build_group(
                f"{where} versions", "tls_version", [(v, parse_tls_version(v) == _TLS_13)
                                                      for v in versions]
            )  # fmt: skip
            if version_group:
                found.append(version_group)
        rated = [(g, _kex_flag(_assess(catalog.rate_tls_group(g, standard)))) for g in groups]
        if rsa_transport and not groups:
            rated.append(("RSA key transport", False))
        kex_group = build_group(f"{where} key exchange", "kex", rated)
        if kex_group:
            found.append(kex_group)
    return found


def _symmetric_groups(
    snapshot: HostSnapshot, standard: EvalStandard, catalog: Catalog
) -> list[SupportGroup]:
    """Cipher and MAC choices as separate groups, so a compliant cipher cannot hide a weak MAC."""

    def flag(name: str) -> bool | None:
        tier = catalog.rate_symmetric(name, standard).tier
        return None if tier is CnsaTier.UNKNOWN else tier is CnsaTier.COMPLIANT

    found: list[SupportGroup] = []

    def add(group: SupportGroup | None) -> None:
        if group:
            found.append(group)

    probe = snapshot.ssh_probe
    ssh = snapshot.crypto.ssh if snapshot.crypto else None
    if probe is not None and probe.encryption_algorithms:
        ciphers, macs = probe.encryption_algorithms, probe.mac_algorithms
    elif ssh is not None and ssh.enabled:
        ciphers, macs = ssh.encryption_algorithms, ssh.mac_algorithms
    else:
        ciphers, macs = [], []
    if ciphers or macs:
        aead = [c for c in ciphers if flag(c) and "gcm" in c.lower()]
        add(build_group("SSH ciphers", "cipher", [(n, flag(n)) for n in ciphers]))
        add(build_group("SSH MACs", "cipher", [(n, flag(n)) for n in macs], stand_in=aead))
    for p in snapshot.tls_probes:
        suites = [s for names in p.cipher_suites.values() for s in names]
        add(
            build_group(f"TLS tcp/{p.port} cipher suites", "cipher", [(n, flag(n)) for n in suites])
        )
    if snapshot.crypto and not snapshot.tls_probes:
        for e in snapshot.crypto.tls:
            where = f"TLS {e.name}:{e.port}" if e.port else f"TLS {e.name}"
            add(build_group(f"{where} cipher suites", "cipher",
                            [(n, flag(n)) for n in e.cipher_suites]))  # fmt: skip
    probe_ike = snapshot.ike_probe
    if probe_ike is not None:
        encryption = list(dict.fromkeys(probe_ike.accepted_encryption))
        aead = [n for n in encryption if flag_ike(catalog, n, standard) and "gcm" in n]
        for label, names, stand_in in (
            ("IKE encryption", encryption, []),
            ("IKE PRF", probe_ike.accepted_prf, []),
            ("IKE integrity", probe_ike.accepted_integrity, aead),
        ):
            add(build_group(label, "cipher",
                            [(n, flag_ike(catalog, n, standard)) for n in names],
                            stand_in=stand_in))  # fmt: skip
    return found


def flag_ike(catalog: Catalog, name: str, standard: EvalStandard) -> bool | None:
    tier = catalog.rate_ike_transform(name, standard).tier
    return None if tier is CnsaTier.UNKNOWN else tier is CnsaTier.COMPLIANT


def _ike_transforms(snapshot: HostSnapshot) -> list[str]:
    probe = snapshot.ike_probe
    if probe is None:
        return []
    names = probe.accepted_encryption + probe.accepted_prf + probe.accepted_integrity
    if not names and probe.selected:
        selected = probe.selected
        names = [n for n in (selected.encryption, selected.prf, selected.integrity) if n]
    return list(dict.fromkeys(names))


def _ike_kex(
    snapshot: HostSnapshot, standard: EvalStandard, catalog: Catalog
) -> PillarResult | None:
    """None unless the ikev2 method ran; NOT_APPLICABLE if nothing answered."""
    probe = snapshot.ike_probe
    if probe is None:
        if snapshot.sources.get("ike") == SOURCE_IKE_PROBE:
            return _not_applicable(
                MatrixPillar.IKE_KEX,
                SOURCE_IKE_PROBE,
                "No IKE responder answered on UDP 500/4500 (not proof that IPsec is absent: "
                "responders may only answer configured peers).",
            )
        return None
    notes = list(probe.notes)
    if probe.ike_version == "1.0":
        exposed = Assessment(
            name="IKEv1 only",
            tier=CnsaTier.EXPOSED,
            kind="classical",
            note="IKEv1 is deprecated (RFC 9395) and has no post-quantum key exchange.",
        )
        return _pillar(MatrixPillar.IKE_KEX, CnsaTier.EXPOSED, [exposed], SOURCE_IKE_PROBE,
                       catalog, notes, _kex_groups("IKE key exchange", [exposed]))  # fmt: skip
    selected = probe.selected
    groups = probe.accepted_groups or (
        [selected.key_exchange] if selected and selected.key_exchange else []
    )
    additional = probe.accepted_additional_key_exchanges or [
        a for a in (selected.additional_key_exchanges if selected else []) if a != "none"
    ]
    assessments: list[Assessment] = []
    if additional and probe.additional_key_exchange_required:
        # Every SA includes the ML-KEM exchange, so each option is as strong as its ML-KEM part.
        for group in groups:
            for extra in additional:
                rating = catalog.rate_ike_group(extra, standard)
                assessments.append(
                    Assessment(
                        name=f"{group}+{extra}",
                        tier=rating.tier,
                        kind="hybrid",
                        note=f"RFC 9370 hybrid; {extra} required",
                    )
                )
    else:
        assessments += [_assess(catalog.rate_ike_group(g, standard)) for g in groups]
        base = next((g for g in groups if not g.startswith("mlkem")), "classical")
        for extra in additional:
            rating = catalog.rate_ike_group(extra, standard)
            assessments.append(
                Assessment(
                    name=f"{base}+{extra}",
                    tier=rating.tier,
                    kind="hybrid",
                    note=f"RFC 9370 hybrid; {extra} optional",
                )
            )
    if not assessments:
        notes.append("No IKE key exchange method was accepted or reported.")
    if "USE_PPK" in probe.notifications:
        notes.append(
            "Responder supports RFC 8784 post-quantum preshared keys (USE_PPK); they protect "
            "only tunnels whose peers are configured with a PPK."
        )
    tier = combine_offered(a.tier for a in assessments)
    return _pillar(
        MatrixPillar.IKE_KEX,
        tier,
        assessments,
        SOURCE_IKE_PROBE,
        catalog,
        notes,
        _kex_groups("IKE key exchange", assessments),
    )


def _management(
    snapshot: HostSnapshot, standard: EvalStandard, catalog: Catalog
) -> PillarResult | None:
    """Weak management protocols a BMC reports enabled; None without Redfish protocol data."""
    redfish = snapshot.redfish
    if redfish is None or not redfish.protocols:
        return None
    assessments: list[Assessment] = []
    for protocol in redfish.protocols:
        if protocol.enabled is not True:
            continue
        names = [protocol.name]
        if protocol.name == "SNMP":
            settings = protocol.settings
            names = [v for v in ("SNMPv1", "SNMPv2c") if settings.get(f"Enable{v}") == "true"]
            if settings.get("EnableSNMPv3") == "true":
                for key, label in (
                    ("AuthenticationProtocol", "auth"),
                    ("EncryptionProtocol", "privacy"),
                ):
                    if settings.get(key):
                        names.append(f"SNMP {label} {settings[key]}")
        for name in names:
            rating = catalog.rate_management_protocol(name, standard)
            if rating is not None:
                port = f" (port {protocol.port})" if protocol.port and " " not in name else ""
                assessments.append(
                    Assessment(name=f"{name}{port}", tier=rating.tier, note=rating.note)
                )
    notes = []
    if redfish.security_state:
        notes.append(f"BMC security state: {redfish.security_state}.")
    others = sum(1 for c in redfish.certificates if c.usage != "https")
    if others:
        notes.append(f"{others} other installed certificate(s) (trust store, LDAP, ...) not rated.")
    known = [a.tier for a in assessments if a.tier is not CnsaTier.UNKNOWN]
    tier = worse(*known) if known else CnsaTier.COMPLIANT
    return PillarResult(
        pillar=MatrixPillar.CNSA_APPROVAL,
        tier=tier,
        source=SOURCE_REDFISH,
        assessments=assessments,
        remediation=catalog.remediation_for("management", tier, _offenders(assessments, tier))
        if tier is CnsaTier.EXPOSED
        else None,
        notes=notes,
    )


def _config_protocols(
    snapshot: HostSnapshot, standard: EvalStandard, catalog: Catalog
) -> PillarResult | None:
    """Rate protocols read from the device configuration; None when none were collected.

    Each configuration gets one assessment: the worst of its recognized settings, with the
    class (asymmetric, symmetric_psk, weak) of that setting as its ``kind``. They can only
    lower the overall rating, like weak ciphers and management protocols.
    """
    if not snapshot.protocol_configs:
        return None
    assessments: list[Assessment] = []
    for config in snapshot.protocol_configs:
        title = catalog.config_protocol_title(config.protocol.lower())
        name = f"{title} {config.service}"
        ratings = catalog.rate_config_protocol(
            config.protocol, config.settings, config.key_bits, standard
        )
        if not ratings:
            assessments.append(
                Assessment(
                    name=name,
                    tier=CnsaTier.UNKNOWN,
                    note=f"Protocol or settings not in the catalog ({config.protocol}).",
                )
            )
            continue
        worst = max(ratings, key=lambda r: _SEVERITY_RANK[r.tier])
        settings = ", ".join(r.name for r in ratings)
        note = f"{settings}." + (f" {worst.note}." if worst.note else "")
        assessments.append(
            Assessment(name=name, tier=worst.tier, kind=worst.klass, note=note.replace("..", "."))
        )
    known = [a.tier for a in assessments if a.tier is not CnsaTier.UNKNOWN]
    tier = worse(*known) if known else CnsaTier.UNKNOWN
    offenders = [a for a in assessments if a.tier is tier]
    classes = sorted({a.kind for a in offenders if a.kind})
    notes = []
    if classes and tier is not CnsaTier.COMPLIANT:
        notes.append(f"The configurations setting this rating rest on: {', '.join(classes)}.")
    return PillarResult(
        pillar=MatrixPillar.CNSA_APPROVAL,
        tier=tier,
        source=snapshot.protocol_configs[0].source,
        assessments=assessments,
        remediation=catalog.remediation_for("config_protocols", tier, _offenders(assessments, tier))
        if tier in (CnsaTier.EXPOSED, CnsaTier.LEGACY)
        else None,
        notes=notes,
    )


# -- signatures on the running software -----------------------------------------------

_NOT_RATED_NOTE = "not a public-key signature; not rated"


def _rate_signature(
    component: SignedComponent, standard: EvalStandard, catalog: Catalog
) -> Assessment:
    """Rate one signed part by its signature. ML-DSA, LMS and XMSS are rated by the catalog's
    public key entries; RSA by its size and its hash (both must pass); a hardware-anchor HMAC
    is not a public-key signature and stays unrated."""
    algorithm = component.signature_algorithm or "unknown"
    key = re.sub(r"[-_ ]", "", algorithm.lower())
    details = []
    if key == "hmac":
        return Assessment(name=component.name, tier=CnsaTier.UNKNOWN, note=_NOT_RATED_NOTE)
    if m := re.fullmatch(r"mldsa(\d+)", key):
        rating = catalog.rate_public_key(f"ml-dsa-{m.group(1)}", None, standard, label=algorithm)
    elif key in ("lms", "xmss"):
        rating = catalog.rate_public_key(key, None, standard, label=algorithm)
    elif m := re.fullmatch(r"(\d+)bitrsa", key):
        key_rating = catalog.rate_public_key("rsa", int(m.group(1)), standard, label=algorithm)
        hash_rating = (
            catalog.rate_hash(component.hash_algorithm, standard)
            if component.hash_algorithm
            else None
        )
        hash_tier = hash_rating.tier if hash_rating else CnsaTier.UNKNOWN
        rating = key_rating
        if hash_rating is not None and hash_tier != key_rating.tier:
            # the hash is the weaker link: say so, the key alone would rate better
            rating = key_rating.model_copy(
                update={"tier": worse(key_rating.tier, hash_tier), "note": hash_rating.note}
            )
        details.append(f"{component.hash_algorithm or 'no hash'} hash")
    else:
        return Assessment(
            name=component.name,
            tier=CnsaTier.UNKNOWN,
            note=f"Signature algorithm not in the catalog ({algorithm}).",
        )
    if rating.tier is CnsaTier.UNKNOWN and rating.note is None:
        rating = rating.model_copy(update={"note": "Signature not rated"})
    if component.signer:
        details.append(f"signed by {component.signer}")
    if component.image_type and component.image_type.lower() not in ("production", "release"):
        details.append(f"{component.image_type.lower()} image type")
    text = ", ".join(details)
    return Assessment(
        name=component.name,
        tier=rating.tier,
        kind=rating.kind,
        note=(
            f"{algorithm}"
            + (f"; {text}" if text else "")
            + (f". {rating.note}" if rating.note else "")
        ),
    )


def _software_signing(
    snapshot: HostSnapshot, standard: EvalStandard, catalog: Catalog
) -> PillarResult | None:
    """Rate every signed part of the running software; None when none was read.

    Informational for the tiers: the rating of the software does not lower the CNSA approval
    of the endpoint (those are the key exchange, certificate and configuration pillars).
    Each exposed or legacy part becomes a finding instead.
    """
    boot = snapshot.boot
    if boot is None or not boot.components:
        return None
    assessments = [_rate_signature(c, standard, catalog) for c in boot.components]
    known = [a.tier for a in assessments if a.tier is not CnsaTier.UNKNOWN]
    tier = worse(*known) if known else CnsaTier.UNKNOWN
    offenders = [a.name for a in assessments if a.tier is tier]
    return PillarResult(
        pillar=MatrixPillar.CNSA_APPROVAL,
        tier=tier,
        source=snapshot.sources.get("boot"),
        assessments=assessments,
        remediation=catalog.remediation_for("software_signing", tier, offenders)
        if tier in (CnsaTier.EXPOSED, CnsaTier.LEGACY)
        else None,
        notes=["Informational: the software rating does not change the endpoint's tiers."],
    )


def _signature_findings(
    components: list[SignedComponent],
    signing: PillarResult,
    standard: EvalStandard,
    catalog: Catalog,
) -> list[FindingDraft]:
    """One finding per signed part rated exposed or legacy."""
    label = STANDARD_LABELS[standard]
    by_name = {c.name: c for c in components}
    findings = []
    for assessment in signing.assessments:
        if assessment.tier not in (CnsaTier.EXPOSED, CnsaTier.LEGACY):
            continue
        component = by_name[assessment.name]
        algorithm = component.signature_algorithm or "an unknown signature"
        findings.append(
            FindingDraft(
                category=FindingCategory.PLATFORM,
                protocol="image_signing",
                pqc_status=(
                    PQCStatus.VULNERABLE
                    if assessment.tier is CnsaTier.EXPOSED
                    else PQCStatus.UPGRADABLE
                ),
                title=(
                    f"Software signed with {algorithm} is not approved ({label}): {assessment.name}"
                ),
                description=assessment.note or "",
                algorithm=algorithm,
                recommendation=catalog.remediation_for(
                    "software_signing", assessment.tier, [assessment.name]
                ),
                evidence={
                    "standard": standard.value,
                    "component": assessment.name,
                    "signature": algorithm,
                    "variant": component.variant,
                    "hash": component.hash_algorithm,
                    "signer": component.signer,
                    "tier": assessment.tier.value,
                },
                source=signing.source,
                finding_code=SOFTWARE_SIGNATURE_CODE,
            )
        )
    return findings


# -- deprecated protocol versions (NSA CSA PP-26-4956) -------------------------------

_TLS_13 = (1, 3)
_TLS_12 = (1, 2)


class _TlsListener(BaseModel):
    label: str
    versions: list[tuple[int, int]]  # highest first
    groups: list[str]
    rsa_bits: int | None = None  # RSA certificate key, for RSA key transport


def _tls_label(version: tuple[int, int]) -> str:
    major, minor = version
    return f"SSLv{minor}" if major == 0 else f"TLSv{major}.{minor}"


def _parse_versions(raw: Iterable[str]) -> list[tuple[int, int]]:
    return sorted({v for text in raw if (v := parse_tls_version(text))}, reverse=True)


def _tls_listeners(snapshot: HostSnapshot) -> tuple[list[_TlsListener], str | None]:
    """TLS listeners with known versions; probes first, then configuration."""
    if snapshot.tls_probes:
        listeners = [
            _TlsListener(
                label=f"tcp/{p.port}",
                versions=_parse_versions(p.versions),
                groups=p.groups,
                rsa_bits=p.certificate.key_bits
                if p.certificate and p.certificate.public_key_algorithm == "rsa"
                else None,
            )
            for p in snapshot.tls_probes
        ]
        source: str | None = SOURCE_TLS_PROBE
    elif snapshot.crypto and snapshot.crypto.tls:
        listeners = [
            _TlsListener(
                label=f"{e.name}:{e.port}" if e.port else e.name,
                versions=_parse_versions(e.protocol_versions),
                groups=e.key_exchange_groups,
            )
            for e in snapshot.crypto.tls
        ]
        source = snapshot.sources.get("tls", SOURCE_SSH_CLI)
    else:
        return [], None
    return [entry for entry in listeners if entry.versions], source


def _tls_listener_tier(
    listener: _TlsListener, standard: EvalStandard, catalog: Catalog
) -> CnsaTier:
    """Rating of a listener that accepts a version below TLS 1.3."""
    if any(v < _TLS_12 for v in listener.versions):
        return CnsaTier.EXPOSED
    rated = [catalog.rate_tls_group(g, standard).tier for g in listener.groups]
    if _TLS_13 in listener.versions and any(t in _PQC_TIERS for t in rated):
        # PQC on TLS 1.3, with TLS 1.2 kept as a classical fallback.
        return CnsaTier.TRANSITION
    classical = combine_offered(t for t in rated if t not in _PQC_TIERS)
    if classical is CnsaTier.UNKNOWN and listener.rsa_bits:
        classical = catalog.rate_public_key("rsa", listener.rsa_bits, standard).tier
    if classical is CnsaTier.UNKNOWN:
        return CnsaTier.LEGACY
    return worse(CnsaTier.LEGACY, classical)


def _tls_deprecation(
    snapshot: HostSnapshot, standard: EvalStandard, catalog: Catalog
) -> Deprecation | None:
    """TLS 1.3 is required for compliance; 1.2 is the CNSA 1.0 fallback (Action 2)."""
    listeners, source = _tls_listeners(snapshot)
    affected = [entry for entry in listeners if min(entry.versions) < _TLS_13]
    if not affected:
        return None
    old = sorted({v for entry in affected for v in entry.versions if v < _TLS_13}, reverse=True)
    return Deprecation(
        code="DEPRECATED_TLS_VERSION",
        protocol="tls",
        pillar=MatrixPillar.HTTPS_KEX,
        tier=worse(*(_tls_listener_tier(entry, standard, catalog) for entry in affected)),
        versions=[_tls_label(v) for v in old],
        listeners=[
            f"{entry.label} ({', '.join(_tls_label(v) for v in entry.versions)})"
            for entry in affected
        ],
        source=source,
    )


def _ssh_version(snapshot: HostSnapshot) -> tuple[str, str, str | None] | None:
    """(protocol version, listener, source): "2.0", "1.99" (v1 and v2), "1.5"."""
    probe = snapshot.ssh_probe
    if probe is not None and probe.banner and probe.banner.startswith("SSH-"):
        return probe.banner.split("-", 2)[1], f"tcp/{probe.port}", SOURCE_SSH_PROBE
    ssh = snapshot.crypto.ssh if snapshot.crypto else None
    if ssh is not None and ssh.enabled and ssh.protocol_version:
        return ssh.protocol_version, "SSH server", snapshot.sources.get("ssh", SOURCE_SSH_CLI)
    return None


def _ssh_deprecation(snapshot: HostSnapshot) -> Deprecation | None:
    seen = _ssh_version(snapshot)
    if seen is None or not seen[0].startswith("1"):
        return None
    version, listener, source = seen
    return Deprecation(
        code="DEPRECATED_SSH_VERSION",
        protocol="ssh",
        pillar=MatrixPillar.SSH_KEX,
        tier=CnsaTier.EXPOSED,
        versions=[f"SSH-{version}"],
        listeners=[listener],
        source=source,
    )


def _ike_versions(snapshot: HostSnapshot) -> list[tuple[str, str, str | None]]:
    """(listener or policy, "IKEv1" / "IKEv2", source)."""
    seen: list[tuple[str, str, str | None]] = []
    probe = snapshot.ike_probe
    if probe is not None and probe.ike_version:
        major = probe.ike_version.split(".", 1)[0]
        seen.append((f"udp/{probe.port}", f"IKEv{major}", SOURCE_IKE_PROBE))
    source = snapshot.sources.get("ipsec", SOURCE_SSH_CLI)
    for policy in snapshot.crypto.ipsec if snapshot.crypto else []:
        if policy.ike_version is not None:
            seen.append((f"policy {policy.name}", f"IKEv{policy.ike_version}", source))
    return seen


def _ike_deprecation(snapshot: HostSnapshot) -> Deprecation | None:
    v1 = [(where, source) for where, version, source in _ike_versions(snapshot)
          if version == "IKEv1"]  # fmt: skip
    if not v1:
        return None
    return Deprecation(
        code="DEPRECATED_IKE_VERSION",
        protocol="ike",
        pillar=MatrixPillar.IKE_KEX,
        tier=CnsaTier.EXPOSED,
        versions=["IKEv1"],
        listeners=[where for where, _ in v1],
        source=v1[0][1],
    )


def _protocol_versions(snapshot: HostSnapshot) -> list[str]:
    listeners, _ = _tls_listeners(snapshot)
    seen = [
        f"tls {entry.label}: {', '.join(_tls_label(v) for v in entry.versions)}"
        for entry in listeners
    ]
    ssh = _ssh_version(snapshot)
    if ssh is not None:
        seen.append(f"ssh {ssh[1]}: {ssh[0]}")
    seen += [f"ike {where}: {version}" for where, version, _ in _ike_versions(snapshot)]
    return seen


def deprecations(
    snapshot: HostSnapshot,
    standard: EvalStandard = EvalStandard.CNSA_2_0,
    catalog: Catalog | None = None,
) -> list[Deprecation]:
    catalog = catalog or default_catalog()
    found = [
        _tls_deprecation(snapshot, standard, catalog),
        _ssh_deprecation(snapshot),
        _ike_deprecation(snapshot),
    ]
    return [d for d in found if d is not None]


# -- threat vector exposure -----------------------------------------------------------

EXPOSURE_LABELS: dict[CnsaTier, str] = {
    CnsaTier.COMPLIANT: "none",
    CnsaTier.TRANSITION: "low",
    CnsaTier.LEGACY: "legacy_cnsa1",
    CnsaTier.EXPOSED: "high",
    CnsaTier.UNKNOWN: "unknown",
    CnsaTier.NOT_APPLICABLE: "not_applicable",
}
# Quantum-vulnerable: classical-only cryptography, approved (CNSA 1.0) or not.
EXPOSED_TIERS = frozenset({CnsaTier.LEGACY, CnsaTier.EXPOSED})
RATED_VECTORS = (ThreatVector.HNDL, ThreatVector.TNFL)


def _vector_tier(tiers: list[CnsaTier]) -> CnsaTier:
    known = [t for t in tiers if t not in (CnsaTier.UNKNOWN, CnsaTier.NOT_APPLICABLE)]
    if not known:
        return CnsaTier.UNKNOWN if CnsaTier.UNKNOWN in tiers else CnsaTier.NOT_APPLICABLE
    tier = worse(*known)
    if tier is CnsaTier.COMPLIANT and CnsaTier.UNKNOWN in tiers:
        return CnsaTier.UNKNOWN  # no "none" while a pillar of this vector is unobserved
    return tier


def threat_vector_tiers(
    matrix: RiskMatrix, catalog: Catalog | None = None
) -> dict[ThreatVector, CnsaTier]:
    """Worst tier per threat vector: HNDL from the key exchange pillars, TNFL from
    the host key and certificate pillars, plus deprecated protocol versions."""
    catalog = catalog or default_catalog()
    advisory = catalog.advisory
    tiers: dict[ThreatVector, list[CnsaTier]] = {v: [] for v in RATED_VECTORS}
    for pillar, result in matrix.pillars.items():
        vector = advisory.pillars[pillar].threat_vector
        if vector in tiers:
            tiers[vector].append(result.tier)
    for deprecation in matrix.deprecations:
        spec = advisory.deprecations.get(deprecation.code)
        if spec is not None and spec.threat_vector in tiers:
            tiers[spec.threat_vector].append(deprecation.tier)
    return {vector: _vector_tier(found) for vector, found in tiers.items()}


# -- support versus use ---------------------------------------------------------------

# KexAlgorithms of a current OpenSSH client, in its preference order. SSH lets the client's
# list decide (RFC 4253 7.1), so this is the key exchange most users actually get.
OPENSSH_CLIENT_KEX = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
)
_STANDARD_PQ_KINDS = frozenset({"pqc", "hybrid"})  # pre-standard drafts do not count
PREFERENCE_CODE = "PQC_NOT_PREFERRED"


def _preference(
    pillar: MatrixPillar,
    protocol: str,
    listener: str,
    supported: list[str],
    negotiated: Rating,
    basis: str,
    source: str | None,
) -> Preference:
    if negotiated.kind in _STANDARD_PQ_KINDS:
        status: Literal["pqc_preferred", "pqc_not_preferred", "prestandard_preferred"] = (
            "pqc_preferred"
        )
    elif negotiated.kind == "pre-standard":
        status = "prestandard_preferred"
    else:
        status = "pqc_not_preferred"
    return Preference(
        pillar=pillar,
        protocol=protocol,
        listener=listener,
        status=status,
        negotiated=negotiated.name,
        negotiated_tier=negotiated.tier,
        supported=supported,
        basis=basis,
        source=source,
    )


def _ssh_preference(
    snapshot: HostSnapshot, standard: EvalStandard, catalog: Catalog
) -> list[Preference]:
    probe = snapshot.ssh_probe
    ssh = snapshot.crypto.ssh if snapshot.crypto else None
    if probe is not None and probe.kex_algorithms:
        names, source = probe.kex_algorithms, SOURCE_SSH_PROBE
    elif ssh is not None and ssh.enabled and ssh.kex_algorithms:
        names, source = ssh.kex_algorithms, snapshot.sources.get("ssh", SOURCE_SSH_CLI)
    else:
        return []
    ratings = {r.name: r for n in names if (r := catalog.rate_ssh_kex(n, standard))}
    supported = [n for n, r in ratings.items() if r.kind in _STANDARD_PQ_KINDS]
    if not supported:
        return []  # nothing post-quantum to prefer
    pick = next((ratings[n] for n in OPENSSH_CLIENT_KEX if n in ratings), None)
    if pick is None:
        return []
    return [
        _preference(
            MatrixPillar.SSH_KEX,
            "ssh",
            "tcp/22",
            supported,
            pick,
            "the key exchange list of a current OpenSSH client (the client's order decides)",
            source,
        )  # fmt: skip
    ]


def _tls_preference(
    snapshot: HostSnapshot, standard: EvalStandard, catalog: Catalog
) -> list[Preference]:
    found: list[Preference] = []
    for probe in snapshot.tls_probes:
        if probe.preferred_group is None:
            continue
        supported = [
            g
            for g in probe.groups
            if catalog.rate_tls_group(g, standard).kind in _STANDARD_PQ_KINDS
        ]
        if not supported:
            continue
        found.append(
            _preference(
                MatrixPillar.HTTPS_KEX,
                "tls",
                f"tcp/{probe.port}",
                supported,
                catalog.rate_tls_group(probe.preferred_group, standard),
                "the group the server chose when offered post-quantum groups first",
                SOURCE_TLS_PROBE,
            )  # fmt: skip
        )
    return found


def preference_checks(
    snapshot: HostSnapshot, standard: EvalStandard, catalog: Catalog
) -> list[Preference]:
    """Post-quantum options a server supports, and whether a modern client would get them."""
    return _ssh_preference(snapshot, standard, catalog) + _tls_preference(
        snapshot, standard, catalog
    )


def _preference_note(p: Preference) -> str:
    supported = ", ".join(p.supported)
    where = f"{p.protocol.upper()} {p.listener}"
    if p.status == "pqc_preferred":
        return f"{where}: negotiates {p.negotiated} ({p.basis}); post-quantum is in use."
    if p.status == "prestandard_preferred":
        return (
            f"{where}: supports {supported} but negotiates the pre-standard {p.negotiated} "
            f"({p.basis})."
        )
    return (
        f"{where}: supports {supported} but negotiates {p.negotiated} ({p.basis}), so "
        "post-quantum protection is available yet not used."
    )


_PREFERENCE_ADVICE = {
    "tls": (
        "Make a post-quantum group the server's first choice (for example X25519MLKEM768 "
        "ahead of x25519 in the group list, with server-side preference enabled) so clients "
        "that offer it negotiate it."
    ),
    "ssh": (
        "Offer a standard post-quantum key exchange (mlkem768x25519-sha256 or a name current "
        "clients know) and remove classical-only options once clients allow it."
    ),
}


def _preference_finding(p: Preference, standard: EvalStandard, catalog: Catalog) -> FindingDraft:
    label = STANDARD_LABELS[standard]
    supported = ", ".join(p.supported)
    return FindingDraft(
        category=FindingCategory.TRANSPORT,
        protocol=p.pillar.value,
        pqc_status=(
            PQCStatus.HYBRID if p.status == "prestandard_preferred" else PQCStatus.UPGRADABLE
        ),
        title=f"{PILLAR_TITLES[p.pillar]}: post-quantum supported but not preferred ({label})",
        description=_preference_note(p),
        algorithm=p.negotiated[:128],
        recommendation=_PREFERENCE_ADVICE[p.protocol],
        evidence={
            "standard": standard.value,
            "listener": p.listener,
            "negotiated": p.negotiated,
            "negotiated_tier": p.negotiated_tier.value,
            "supported_post_quantum": p.supported,
            "basis": p.basis,
            "supported": supported,
        },
        source=p.source,
        matrix_pillar=p.pillar,
        finding_code=PREFERENCE_CODE,
    )


# -- entry point --------------------------------------------------------------------


def evaluate_matrix(
    snapshot: HostSnapshot,
    standard: EvalStandard = EvalStandard.CNSA_2_0,
    catalog: Catalog | None = None,
    rules: PlatformRules | None = None,
) -> MatrixEvaluation:
    """Rate every pillar for one host and build one finding per rated pillar.

    ``rules`` is the platform entry the host matched, if any; it adds the vendor's documented
    post-quantum path as notes on the pillars still on a classical key exchange.
    """
    catalog = catalog or default_catalog()
    pillars = {
        MatrixPillar.SSH_KEX: _ssh_kex(snapshot, standard, catalog),
        MatrixPillar.HTTPS_KEX: _https_kex(snapshot, standard, catalog),
        MatrixPillar.HOST_KEY: _host_key(snapshot, standard, catalog),
        MatrixPillar.CERT_KEY: _cert_key(snapshot, standard, catalog),
    }
    ike = _ike_kex(snapshot, standard, catalog)
    if ike is not None:
        pillars[MatrixPillar.IKE_KEX] = ike
    symmetric = _symmetric(snapshot, standard, catalog)
    management = _management(snapshot, standard, catalog)
    protocols = _config_protocols(snapshot, standard, catalog)
    software_signing = _software_signing(snapshot, standard, catalog)
    deprecated = deprecations(snapshot, standard, catalog)
    preferences = preference_checks(snapshot, standard, catalog)
    for preference in preferences:  # shown with the pillar; never changes a tier
        pillars[preference.pillar].notes.append(_preference_note(preference))
    chrome_hits = chrome_p256_hits(snapshot)
    chrome_notice = catalog.trust_notices.get("chrome_p256_ca")
    if chrome_notice is not None and MatrixPillar.CERT_KEY in pillars:
        for hit in chrome_hits:  # shown with the pillar; never changes a tier
            pillars[MatrixPillar.CERT_KEY].notes.append(
                chrome_p256_note(hit, chrome_notice.effective.isoformat())
            )
    vendor_notes = vendor_path_notes(
        rules, snapshot.platform.os_version, {p: r.tier for p, r in pillars.items()}
    )
    for pillar_key, texts in vendor_notes.items():  # shown with the pillar; never changes a tier
        pillars[pillar_key].notes.extend(texts)
    overall_tier = combine_overall(p.tier for p in pillars.values())
    lowering = [e.tier for e in (symmetric, management, protocols) if e is not None]
    lowering += [d.tier for d in deprecated]
    for tier in lowering:
        if tier not in (CnsaTier.COMPLIANT, CnsaTier.UNKNOWN):
            # These can only lower the rating, never raise it.
            overall_tier = worse(overall_tier, tier)
    overall_assessments = [
        Assessment(name=PILLAR_TITLES[p], tier=r.tier) for p, r in pillars.items()
    ]
    if symmetric is not None:
        overall_assessments.append(Assessment(name="Symmetric ciphers / MACs", tier=symmetric.tier))
    if management is not None:
        overall_assessments.append(Assessment(name="Management protocols", tier=management.tier))
    if protocols is not None:
        overall_assessments.append(Assessment(name="Configured protocols", tier=protocols.tier))
    overall_assessments += [
        Assessment(name=f"Deprecated: {', '.join(d.versions)}", tier=d.tier) for d in deprecated
    ]
    support_groups = [
        group
        for result in (*pillars.values(), symmetric)
        if result is not None
        for group in result.support_groups
    ]
    overall = PillarResult(
        pillar=MatrixPillar.CNSA_APPROVAL,
        tier=overall_tier,
        assessments=overall_assessments,
        support=worst_support(support_groups),
        support_groups=support_groups,
        remediation=catalog.remediation_for("cnsa_approval", overall_tier, []),
        notes=[
            f"{PILLAR_TITLES[p]} not observed."
            for p, r in pillars.items()
            if r.tier is CnsaTier.UNKNOWN
        ],
    )
    all_pillars = {MatrixPillar.CNSA_APPROVAL: overall, **pillars}

    probes = snapshot.tls_probes
    matrix = RiskMatrix(
        standard=standard,
        cnsa_approval=overall_tier,
        pillars=all_pillars,
        symmetric=symmetric,
        management=management,
        protocols=protocols,
        software_signing=software_signing,
        ssh_kex_algorithms=[a.name for a in pillars[MatrixPillar.SSH_KEX].assessments],
        tls_probed_groups=sorted({g for p in probes for g in p.groups}),
        host_key_details=[a.name for a in pillars[MatrixPillar.HOST_KEY].assessments],
        cert_key_details=[a.name for a in pillars[MatrixPillar.CERT_KEY].assessments],
        ike_details=[a.name for a in ike.assessments] if ike else [],
        management_details=[a.name for a in management.assessments] if management else [],
        protocol_details=[f"{a.name} [{a.tier.value}]" for a in protocols.assessments]
        if protocols
        else [],
        deprecations=deprecated,
        support=overall.support,
        preferences=preferences,
        protocol_versions=_protocol_versions(snapshot),
    )
    matrix.threat_vectors = threat_vector_tiers(matrix, catalog)
    findings = [
        _finding(
            result,
            standard,
            symmetric if pillar is MatrixPillar.CNSA_APPROVAL else None,
            management if pillar is MatrixPillar.CNSA_APPROVAL else None,
            protocols if pillar is MatrixPillar.CNSA_APPROVAL else None,
            catalog=catalog,
        )
        for pillar, result in all_pillars.items()
        if result.tier is not CnsaTier.NOT_APPLICABLE
    ]
    findings += [_deprecation_finding(d, standard, catalog) for d in deprecated]
    findings += [
        _preference_finding(p, standard, catalog)
        for p in preferences
        if p.status != "pqc_preferred"
    ]
    chrome_finding = chrome_p256_finding(chrome_hits, standard, catalog)
    if chrome_finding is not None:
        findings.append(chrome_finding)
    if software_signing is not None and snapshot.boot is not None:
        findings += _signature_findings(
            snapshot.boot.components, software_signing, standard, catalog
        )
    return MatrixEvaluation(matrix=matrix, findings=findings)


def _deprecation_finding(
    deprecation: Deprecation, standard: EvalStandard, catalog: Catalog
) -> FindingDraft:
    spec = catalog.advisory.deprecations[deprecation.code]
    listeners = ", ".join(deprecation.listeners)
    versions = ", ".join(deprecation.versions)
    label = STANDARD_LABELS[standard]
    return FindingDraft(
        category=FindingCategory.TRANSPORT,
        protocol=deprecation.protocol,
        pqc_status=PQC_STATUS_BY_TIER[deprecation.tier],
        title=f"{spec.title}: {deprecation.tier.value} ({label})",
        description=f"Rated against {label}. {versions} accepted on {listeners}.",
        algorithm=versions[:128],
        recommendation=spec.remediation.replace("{listeners}", listeners).replace(
            "{versions}", versions
        ),
        evidence={
            "standard": standard.value,
            "tier": deprecation.tier.value,
            **deprecation.model_dump(mode="json", include={"code", "versions", "listeners"}),
        },
        source=deprecation.source,
        matrix_pillar=deprecation.pillar,
        threat_vector=spec.threat_vector,
        csa_action_reference=catalog.advisory.reference(spec.action),
        finding_code=deprecation.code,
    )


def _finding(
    result: PillarResult,
    standard: EvalStandard,
    symmetric: PillarResult | None,
    management: PillarResult | None = None,
    protocols: PillarResult | None = None,
    *,
    catalog: Catalog | None = None,
) -> FindingDraft:
    vector, reference = (catalog or default_catalog()).advisory.tag(
        FindingCategory.TRANSPORT, result.pillar.value, result.pillar
    )
    label = STANDARD_LABELS[standard]
    title = f"{PILLAR_TITLES[result.pillar]}: {result.tier.value} ({label})"
    offenders = _offenders(result.assessments, result.tier)
    rated = ", ".join(f"{a.name} [{a.tier.value}]" for a in result.assessments)
    description = f"Rated against {label}. " + (f"Observed: {rated}." if rated else "")
    if result.notes:
        description += " " + " ".join(result.notes)
    if result.support is not None:
        description += (
            f" Support: {SUPPORT_LABELS[result.support]} ({SUPPORT_FIX[result.support]})."
        )
    if management is not None and management.notes:
        description += " " + " ".join(management.notes)
    if protocols is not None and protocols.assessments:
        listed = ", ".join(f"{a.name} [{a.tier.value}]" for a in protocols.assessments)
        description += f" Configured protocols: {listed}."
    extras = [e.remediation for e in (symmetric, management, protocols) if e is not None]
    recommendation = " ".join(filter(None, [result.remediation, *extras])) or None
    evidence: dict[str, object] = {
        "standard": standard.value,
        "tier": result.tier.value,
        "assessments": [a.model_dump(mode="json") for a in result.assessments],
    }
    if result.support is not None:
        evidence["support"] = result.support
        evidence["support_groups"] = [g.model_dump(mode="json") for g in result.support_groups]
    if symmetric is not None:
        evidence["symmetric"] = [a.model_dump(mode="json") for a in symmetric.assessments]
    if management is not None:
        evidence["management"] = [a.model_dump(mode="json") for a in management.assessments]
    if protocols is not None:
        evidence["protocols"] = [a.model_dump(mode="json") for a in protocols.assessments]
    return FindingDraft(
        category=FindingCategory.TRANSPORT,
        protocol=result.pillar.value,
        pqc_status=PQC_STATUS_BY_TIER[result.tier],
        title=title,
        description=description.strip(),
        algorithm=offenders[0][:128] if offenders else None,
        recommendation=recommendation,
        evidence=evidence,
        source=result.source,
        matrix_pillar=result.pillar,
        threat_vector=vector,
        csa_action_reference=reference,
    )
