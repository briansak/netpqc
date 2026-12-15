"""CycloneDX 1.6 Cryptography Bill of Materials (CBOM) for one scan.

Layout:

- ``metadata``: the netpqc tool, the CSA advisory (``csa_advisory_reference``)
  and the ``evaluation_standard`` the tiers were rated against.
- One ``device`` component per scanned host, with the risk matrix summary as
  properties (``cnsa_approval_status``, ``hndl_exposure``, ``tnfl_exposure``,
  ``requires_isolation``, per-pillar status) and its cryptographic assets
  nested: protocols (TLS per listener and version, SSH, IKE), certificates and
  public keys (``related-crypto-material``).
- One top-level ``cryptographic-asset`` per algorithm, shared by every host and
  referenced by bom-ref from protocols, certificates and keys. Primitive,
  parameter set, curve and security levels come from catalog.yaml ``cbom``;
  the ``tier`` property is the netpqc rating under the evaluation standard.
- ``dependencies``: device -> assets, asset -> algorithms / keys.

Built only from stored rows (the host snapshot and risk matrix); nothing is
collected or re-evaluated.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from netpqc import __version__
from netpqc.core.observations import CertificateInfo, HostKeyInfo
from netpqc.db.models import CnsaTier, EvalStandard, MatrixPillar, Scan, ScanHost, ThreatVector
from netpqc.evaluators.cnsa2 import (
    EXPOSURE_LABELS,
    RiskMatrix,
    catalog_key_type,
    threat_vector_tiers,
)
from netpqc.evaluators.coverage import coverage_for
from netpqc.evaluators.host import HostSnapshot
from netpqc.rules.versions import parse_tls_version
from netpqc.standards import Catalog, default_catalog

SPEC_VERSION = "1.6"
SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.6.schema.json"
CBOM_MEDIA_TYPE = "application/vnd.cyclonedx+json; version=1.6"

_FUNCTIONS: dict[str, list[str]] = {
    "kem": ["keygen", "encapsulate", "decapsulate"],
    "key-agree": ["keygen", "keyderive"],
    "signature": ["sign", "verify"],
    "ae": ["encrypt", "decrypt", "tag"],
    "block-cipher": ["encrypt", "decrypt"],
    "stream-cipher": ["encrypt", "decrypt"],
    "pke": ["encrypt", "decrypt"],
    "mac": ["tag"],
    "hash": ["digest"],
    "kdf": ["keyderive"],
}
_KEY_BITS = re.compile(r"-(\d{3,5})$")


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9._@+-]+", "-", name.lower()).strip("-") or "unknown"


def _prop(name: str, value: object) -> dict[str, str]:
    return {"name": name, "value": str(value).lower() if isinstance(value, bool) else str(value)}


def _time(value: datetime) -> str:
    aware = value if value.tzinfo else value.replace(tzinfo=UTC)
    return aware.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _tls_label(version: tuple[int, int]) -> str:
    major, minor = version
    return f"SSLv{minor}" if major == 0 else f"{major}.{minor}"


def _key_algorithm(algorithm: str, bits: int | None, curve: str | None) -> str:
    """Algorithm name for a public key: "RSA-3072", "ECDSA-secp384r1", "ML-DSA-87"."""
    algorithm = algorithm.lower()
    if algorithm == "rsa":
        return f"RSA-{bits}" if bits else "RSA"
    if algorithm == "ec":
        return f"ECDSA-{curve}" if curve else "ECDSA"
    if algorithm.startswith(("ml-dsa", "slh-dsa", "ml-kem")):
        return algorithm.upper()
    return {"ed25519": "Ed25519", "ed448": "Ed448", "dsa": "DSA"}.get(algorithm, algorithm)


def _host_key_parts(info: HostKeyInfo) -> tuple[str, str | None]:
    """(catalog key type, curve) for an SSH host key blob type."""
    key_type = info.key_type.lower()
    if "rsa" in key_type:
        return "rsa", None
    if "ed25519" in key_type:
        return "ed25519", None
    if "ed448" in key_type:
        return "ed448", None
    if "dss" in key_type:
        return "dsa", None
    curve = {"nistp256": "secp256r1", "nistp384": "secp384r1", "nistp521": "secp521r1"}.get(
        info.curve or key_type.rsplit("-", 1)[-1]
    )
    return ("ec", curve) if curve else (key_type, None)


class _Builder:
    def __init__(self, catalog: Catalog, standard: EvalStandard) -> None:
        self.catalog = catalog
        self.standard = standard
        self.algorithms: dict[str, dict[str, Any]] = {}
        self.dependencies: dict[str, list[str]] = {}
        self._refs: set[str] = set()

    # -- shared pieces ------------------------------------------------------------

    def _unique(self, ref: str) -> str:
        candidate, n = ref, 1
        while candidate in self._refs:
            n += 1
            candidate = f"{ref}#{n}"
        self._refs.add(candidate)
        return candidate

    def _depends(self, ref: str, on: Iterable[str]) -> None:
        targets = self.dependencies.setdefault(ref, [])
        targets += [t for t in on if t not in targets]

    def algorithm(self, name: str, tier: CnsaTier | None = None, oid: str | None = None) -> str:
        ref = f"netpqc:algorithm:{_slug(name)}"
        if ref in self.algorithms:
            return ref
        self._refs.add(ref)
        properties: dict[str, Any] = {}
        spec = self.catalog.cbom.describe(name)
        primitive = spec.primitive if spec else "unknown"
        properties["primitive"] = primitive
        if spec is not None:
            if spec.parameter_set:
                properties["parameterSetIdentifier"] = spec.parameter_set
            if spec.curve:
                properties["curve"] = spec.curve
            if spec.mode:
                properties["mode"] = spec.mode
        properties["cryptoFunctions"] = _FUNCTIONS.get(primitive, ["unknown"])
        classical = spec.classical if spec else None
        if spec is not None and spec.size_levels and (bits := _KEY_BITS.search(name)):
            classical = self.catalog.cbom.size_level(int(bits.group(1)))
        if classical is not None:
            properties["classicalSecurityLevel"] = classical
        if spec is not None and spec.nist is not None:
            properties["nistQuantumSecurityLevel"] = spec.nist
        crypto: dict[str, Any] = {"assetType": "algorithm", "algorithmProperties": properties}
        if oid and not oid.startswith("oid:"):
            crypto["oid"] = oid
        component: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": name,
            "cryptoProperties": crypto,
        }
        if tier is not None:
            component["properties"] = [_prop("tier", tier.value)]
        self.algorithms[ref] = component
        return ref

    def _asset(
        self,
        ref: str,
        name: str,
        crypto: dict[str, Any],
        depends_on: Iterable[str] = (),
        properties: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        component: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": name,
            "cryptoProperties": crypto,
        }
        if properties:
            component["properties"] = properties
        refs = list(dict.fromkeys(depends_on))
        if refs:
            self._depends(ref, refs)
        return component

    def _protocol(
        self,
        ref: str,
        name: str,
        properties: dict[str, Any],
        refs: list[str],
    ) -> dict[str, Any]:
        refs = list(dict.fromkeys(refs))
        if refs:
            properties["cryptoRefArray"] = refs
        return self._asset(
            ref, name, {"assetType": "protocol", "protocolProperties": properties}, refs
        )

    # -- per-host assets -----------------------------------------------------------

    def public_key(
        self, owner: str, label: str, algorithm: str, bits: int | None, tier: CnsaTier
    ) -> tuple[str, dict[str, Any]]:
        ref = self._unique(f"{owner}:public-key")
        algorithm_ref = self.algorithm(algorithm, tier)
        material: dict[str, Any] = {"type": "public-key", "algorithmRef": algorithm_ref}
        if bits:
            material["size"] = bits
        component = self._asset(
            ref,
            label,
            {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": material},
            [algorithm_ref],
            [_prop("tier", tier.value)],
        )
        return ref, component

    def certificate(self, host_ref: str, cert: CertificateInfo) -> tuple[str, list[dict[str, Any]]]:
        ident = cert.serial_number or _slug(cert.subject or "certificate")
        ref = self._unique(f"{host_ref}:certificate:{ident}")
        key_type = catalog_key_type(cert.public_key_algorithm, cert.curve)
        key_rating = self.catalog.rate_public_key(key_type, cert.key_bits, self.standard)
        key_name = _key_algorithm(cert.public_key_algorithm, cert.key_bits, cert.curve)
        key_ref, key_component = self.public_key(
            ref, f"{key_name} public key", key_name, cert.key_bits, key_rating.tier
        )
        properties: dict[str, Any] = {"certificateFormat": "X.509"}
        if cert.subject:
            properties["subjectName"] = cert.subject
        if cert.issuer:
            properties["issuerName"] = cert.issuer
        if cert.not_before:
            properties["notValidBefore"] = _time(cert.not_before)
        if cert.not_after:
            properties["notValidAfter"] = _time(cert.not_after)
        refs = [key_ref]
        if cert.signature_algorithm:
            sig_ref = self.algorithm(cert.signature_algorithm, oid=cert.signature_oid)
            properties["signatureAlgorithmRef"] = sig_ref
            refs.insert(0, sig_ref)
        properties["subjectPublicKeyRef"] = key_ref
        extra = [_prop("self_signed", cert.self_signed)]
        if cert.dns_names:
            extra.append(_prop("dns_names", ", ".join(cert.dns_names)))
        name = cert.dns_names[0] if cert.dns_names else (cert.subject or "certificate")
        component = self._asset(
            ref,
            name,
            {"assetType": "certificate", "certificateProperties": properties},
            refs,
            extra,
        )
        return ref, [component, key_component]

    def tls(self, host_ref: str, snapshot: HostSnapshot) -> list[dict[str, Any]]:
        components: list[dict[str, Any]] = []
        certs: dict[tuple[str | None, str | None, str | None], str] = {}

        def cert_ref(cert: CertificateInfo) -> str:
            key = (cert.serial_number, cert.issuer, cert.subject)
            if key not in certs:
                ref, parts = self.certificate(host_ref, cert)
                certs[key] = ref
                components.extend(parts)
            return certs[key]

        # Suites per version for enumerated probes; the key None applies to the first version.
        listeners: list[
            tuple[str, list[str], list[str], dict[tuple[int, int] | None, list[str]], list[str]]
        ] = []
        for probe in snapshot.tls_probes:
            refs = [cert_ref(probe.certificate)] if probe.certificate else []
            by_version: dict[tuple[int, int] | None, list[str]] = {}
            for text, suites in probe.cipher_suites.items():
                if (parsed_version := parse_tls_version(text)) is not None:
                    by_version[parsed_version] = suites
            if not by_version and probe.negotiated_cipher:
                by_version[None] = [probe.negotiated_cipher]
            listeners.append((f"tcp/{probe.port}", probe.versions, probe.groups, by_version, refs))
        if not snapshot.tls_probes and snapshot.crypto:
            for endpoint in snapshot.crypto.tls:
                label = f"{endpoint.name}:{endpoint.port}" if endpoint.port else endpoint.name
                configured: dict[tuple[int, int] | None, list[str]] = (
                    {None: endpoint.cipher_suites} if endpoint.cipher_suites else {}
                )
                listeners.append(
                    (label, endpoint.protocol_versions, endpoint.key_exchange_groups,
                     configured, [])
                )  # fmt: skip
        for label, raw_versions, groups, suites_by_version, extra_refs in listeners:
            parsed = sorted(
                {v for text in raw_versions if (v := parse_tls_version(text))}, reverse=True
            )
            versions: list[tuple[int, int] | None] = [*parsed] or [None]
            for version in versions:
                tls13 = version is not None and version >= (1, 3)
                usable = [
                    g for g in groups if tls13 or version is None or self._classical_tls_group(g)
                ]
                group_refs = [
                    self.algorithm(g, self.catalog.rate_tls_group(g, self.standard).tier)
                    for g in usable
                ]
                properties: dict[str, Any] = {"type": "tls"}
                version_text = _tls_label(version) if version else None
                if version_text:
                    properties["version"] = version_text
                if version in suites_by_version:
                    ciphers = suites_by_version[version]
                elif version is None or version == versions[0]:
                    ciphers = suites_by_version.get(None, [])
                else:
                    ciphers = []
                if ciphers:
                    properties["cipherSuites"] = [{"name": c} for c in ciphers]
                ref = self._unique(f"{host_ref}:tls:{label}:{version_text or 'unknown'}")
                name = f"TLS {version_text} ({label})" if version_text else f"TLS ({label})"
                components.append(self._protocol(ref, name, properties, group_refs + extra_refs))
        for cert in snapshot.certificates + self._bmc_certificates(snapshot):
            cert_ref(cert)
        return components

    def _classical_tls_group(self, name: str) -> bool:
        group = next((g for n, g in self.catalog.tls_groups.items() if n.lower() == name.lower()),
                     None)  # fmt: skip
        return group is None or group.kind == "classical"

    @staticmethod
    def _bmc_certificates(snapshot: HostSnapshot) -> list[CertificateInfo]:
        redfish = snapshot.redfish
        return [
            c.certificate
            for c in (redfish.certificates if redfish else [])
            if c.usage == "https" and c.certificate is not None
        ]

    def ssh(self, host_ref: str, snapshot: HostSnapshot) -> list[dict[str, Any]]:
        probe = snapshot.ssh_probe
        config = snapshot.crypto.ssh if snapshot.crypto else None
        if probe is not None and probe.kex_algorithms:
            kex, host_keys = probe.kex_algorithms, probe.host_key_algorithms
            symmetric = probe.encryption_algorithms + probe.mac_algorithms
            banner = probe.banner or ""
            version = banner.split("-", 2)[1] if banner.startswith("SSH-") else None
            label, keys = f"tcp/{probe.port}", probe.host_keys
        elif config is not None and config.enabled:
            kex, host_keys = config.kex_algorithms, config.host_key_algorithms
            symmetric = config.encryption_algorithms + config.mac_algorithms
            version, label, keys = config.protocol_version, "configured", []
        else:
            return []
        components: list[dict[str, Any]] = []
        refs: list[str] = []
        for name in kex:
            rating = self.catalog.rate_ssh_kex(name, self.standard)
            if rating is not None:  # ext-info-c, kex-strict-*: signalling only
                refs.append(self.algorithm(name, rating.tier))
        refs += [self.algorithm(name) for name in host_keys]
        refs += [
            self.algorithm(name, self.catalog.rate_symmetric(name, self.standard).tier)
            for name in dict.fromkeys(symmetric)
        ]
        for info in keys:
            key_type, curve = _host_key_parts(info)
            key_name = _key_algorithm(key_type, info.bits, curve)
            tier = self.catalog.rate_public_key(
                catalog_key_type(key_type, curve), info.bits, self.standard
            ).tier
            key_ref, component = self.public_key(
                f"{host_ref}:ssh-host-key:{_slug(info.key_type)}",
                f"SSH host key {info.key_type}",
                key_name,
                info.bits,
                tier,
            )
            components.append(component)
            refs.append(key_ref)
        properties: dict[str, Any] = {"type": "ssh"}
        if version:
            properties["version"] = version
        ref = self._unique(f"{host_ref}:ssh:{label}")
        components.insert(0, self._protocol(ref, f"SSH ({label})", properties, refs))
        return components

    def _ike_group(self, name: str) -> str:
        """Catalog name for "group20" / "20" style configured groups."""
        match = re.fullmatch(r"(?:group)?(\d+)", name.lower())
        if match:
            return self.catalog.ike_group_name(int(match.group(1))) or name
        return name

    def _ike_refs(
        self, encr: list[str], prf: list[str], integ: list[str], ke: list[str]
    ) -> dict[str, list[str]]:
        rate_t = self.catalog.rate_ike_transform
        rate_g = self.catalog.rate_ike_group
        transforms = {
            "encr": [self.algorithm(n, rate_t(n, self.standard).tier) for n in encr],
            "prf": [self.algorithm(n, rate_t(n, self.standard).tier) for n in prf],
            "integ": [self.algorithm(n, rate_t(n, self.standard).tier) for n in integ],
            "ke": [
                self.algorithm(g, rate_g(g, self.standard).tier)
                for g in dict.fromkeys(self._ike_group(n) for n in ke if n != "none")
            ],
        }
        return {k: list(dict.fromkeys(v)) for k, v in transforms.items() if v}

    def ike(self, host_ref: str, snapshot: HostSnapshot) -> list[dict[str, Any]]:
        components: list[dict[str, Any]] = []
        probe = snapshot.ike_probe
        if probe is not None and probe.ike_version:
            selected = probe.selected
            properties: dict[str, Any] = {"type": "ike", "version": probe.ike_version}
            transforms: dict[str, list[str]] = {}
            if not probe.ike_version.startswith("1"):
                transforms = self._ike_refs(
                    probe.accepted_encryption
                    or ([selected.encryption] if selected and selected.encryption else []),
                    probe.accepted_prf or ([selected.prf] if selected and selected.prf else []),
                    probe.accepted_integrity
                    or ([selected.integrity] if selected and selected.integrity else []),
                    (probe.accepted_groups
                     or ([selected.key_exchange] if selected and selected.key_exchange else []))
                    + (probe.accepted_additional_key_exchanges
                       or (selected.additional_key_exchanges if selected else [])),
                )  # fmt: skip
            if transforms:
                properties["ikev2TransformTypes"] = transforms
            ref = self._unique(f"{host_ref}:ike:udp/{probe.port}")
            refs = [r for refs in transforms.values() for r in refs]
            components.append(
                self._asset(
                    ref,
                    f"IKEv{probe.ike_version.split('.', 1)[0]} (udp/{probe.port})",
                    {"assetType": "protocol", "protocolProperties": properties},
                    refs,
                )
            )
        elif snapshot.crypto:
            for policy in snapshot.crypto.ipsec:
                properties = {"type": "ike"}
                if policy.ike_version is not None:
                    properties["version"] = f"{policy.ike_version}.0"
                transforms = {}
                if policy.ike_version != 1:
                    transforms = self._ike_refs(
                        [policy.encryption] if policy.encryption else [],
                        [],
                        [policy.integrity] if policy.integrity else [],
                        ([policy.dh_group] if policy.dh_group else [])
                        + policy.additional_key_exchanges,
                    )
                if transforms:
                    properties["ikev2TransformTypes"] = transforms
                ref = self._unique(f"{host_ref}:ike:policy:{_slug(policy.name)}")
                refs = [r for refs in transforms.values() for r in refs]
                components.append(
                    self._asset(
                        ref,
                        f"IKE policy {policy.name}",
                        {"assetType": "protocol", "protocolProperties": properties},
                        refs,
                    )
                )
        return components

    def device(self, scan_host: ScanHost) -> dict[str, Any]:
        host = scan_host.host
        ref = self._unique(f"netpqc:host:{host.address}")
        matrix = _matrix(scan_host)
        snapshot = _snapshot(scan_host)
        vectors = threat_vector_tiers(matrix, self.catalog) if matrix else {}
        cnsa = scan_host.cnsa_status
        properties = [
            _prop("address", host.address),
            _prop("cnsa_approval_status", cnsa.value if cnsa else "NOT_EVALUATED"),
        ]
        for vector, key in ((ThreatVector.HNDL, "hndl_exposure"),
                            (ThreatVector.TNFL, "tnfl_exposure")):  # fmt: skip
            tier = vectors.get(vector)
            properties.append(_prop(key, EXPOSURE_LABELS[tier] if tier else "not_evaluated"))
        properties.append(_prop("requires_isolation", bool(scan_host.requires_isolation)))
        if scan_host.isolation_reasons:
            properties.append(_prop("isolation_reasons", "; ".join(scan_host.isolation_reasons)))
        if matrix is not None:
            properties += [
                _prop(f"{pillar.value}_status", result.tier.value)
                for pillar, result in matrix.pillars.items()
                if pillar is not MatrixPillar.CNSA_APPROVAL
            ]
            properties += [_prop("deprecation", d.code) for d in matrix.deprecations]
            properties += [
                _prop("pqc_not_preferred", f"{p.protocol} {p.listener}: {p.negotiated}")
                for p in matrix.preferences
                if p.status != "pqc_preferred"
            ]
        coverage = coverage_for(scan_host)
        properties.append(_prop("coverage", coverage.level))
        if coverage.vendor_source:
            properties.append(_prop("vendor_source", coverage.vendor_source))
        for name, value in (("model", host.model), ("os_name", host.os_name),
                            ("discovered_via", scan_host.discovered_via),
                            ("error", scan_host.error)):  # fmt: skip
            if value:
                properties.append(_prop(name, value))
        component: dict[str, Any] = {
            "type": "device",
            "bom-ref": ref,
            "name": host.hostname or host.address,
        }
        if host.vendor:
            component["manufacturer"] = {"name": host.vendor}
        if host.os_version:
            component["version"] = host.os_version
        component["properties"] = properties
        assets: list[dict[str, Any]] = []
        if snapshot is not None:
            assets = self.tls(ref, snapshot) + self.ssh(ref, snapshot) + self.ike(ref, snapshot)
        if assets:
            component["components"] = assets
            self._depends(ref, [a["bom-ref"] for a in assets])
        return component


def _matrix(scan_host: ScanHost) -> RiskMatrix | None:
    if not scan_host.matrix:
        return None
    try:
        return RiskMatrix.model_validate(scan_host.matrix)
    except ValidationError:
        return None


def _snapshot(scan_host: ScanHost) -> HostSnapshot | None:
    if not scan_host.snapshot:
        return None
    try:
        return HostSnapshot.model_validate(scan_host.snapshot)
    except ValidationError:
        return None  # stored by an incompatible version: device without assets


def build_cbom(
    scan: Scan,
    *,
    catalog: Catalog | None = None,
    serial_number: uuid.UUID | None = None,
    timestamp: datetime | None = None,
    environment_id: int | None = None,
) -> dict[str, Any]:
    """CycloneDX 1.6 CBOM (JSON object) for a scan loaded with its hosts.

    For an environment, pass its transient scan (see netpqc.environment) and its id:
    the metadata then names the environment instead of a scan.
    """
    catalog = catalog or default_catalog()
    standard = scan.eval_standard or EvalStandard.CNSA_2_0
    builder = _Builder(catalog, standard)
    devices = [builder.device(scan_host) for scan_host in scan.scan_hosts]
    advisory = catalog.advisory
    metadata_properties = [
        _prop("csa_advisory_reference", advisory.id),
        _prop("evaluation_standard", standard.value),
    ]
    if environment_id is None:
        metadata_properties += [
            _prop("scan_id", scan.id),
            _prop("scan_status", scan.status.value),
        ]
    else:
        metadata_properties.append(_prop("environment_id", environment_id))
    return {
        "$schema": SCHEMA_URL,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": (serial_number or uuid.uuid4()).urn,
        "version": 1,
        "metadata": {
            "timestamp": _time(timestamp or datetime.now(UTC)),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "netpqc",
                        "version": __version__,
                        "description": "Multi-vendor PQC readiness scanner",
                    }
                ]
            },
            "properties": metadata_properties,
        },
        "components": devices + [builder.algorithms[r] for r in sorted(builder.algorithms)],
        "dependencies": [
            {"ref": ref, "dependsOn": on} for ref, on in builder.dependencies.items() if on
        ],
    }
