"""Loads and queries ``catalog.yaml``, the algorithm-to-tier source of truth."""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import date
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from netpqc.db.models import CnsaTier, EvalStandard, FindingCategory, MatrixPillar, ThreatVector

TierName = Literal["compliant", "transition", "legacy", "exposed", "ignore"]
TierSpec = TierName | dict[EvalStandard, TierName]
SizeRef = Literal["size:rsa", "size:dh"]

TIER_BY_NAME: dict[str, CnsaTier] = {
    "compliant": CnsaTier.COMPLIANT,
    "transition": CnsaTier.TRANSITION,
    "legacy": CnsaTier.LEGACY,
    "exposed": CnsaTier.EXPOSED,
}


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _resolve(spec: TierSpec, standard: EvalStandard) -> CnsaTier | None:
    """Tier for ``standard``; None for "ignore"."""
    name = spec if isinstance(spec, str) else spec[standard]
    return TIER_BY_NAME.get(name)


def _check_spec(spec: TierSpec) -> TierSpec:
    if isinstance(spec, dict) and set(spec) != set(EvalStandard):
        raise ValueError(f"Per-standard tier must list every standard: {sorted(EvalStandard)}")
    return spec


CheckedTier = Annotated[TierSpec, AfterValidator(_check_spec)]


class Rating(_Model):
    """How one algorithm rates under the chosen standard."""

    name: str
    tier: CnsaTier
    kind: str | None = None
    note: str | None = None


class StandardInfo(_Model):
    title: str
    description: str


class SizeRule(_Model):
    min_bits: int = Field(ge=0)
    tier: CheckedTier
    note: str | None = None


class Entry(_Model):
    # "size:rsa" / "size:dh" defer to key_sizes.
    tier: CheckedTier | SizeRef
    kind: str | None = None
    note: str | None = None


class TlsGroup(Entry):
    codepoint: int = Field(ge=0, le=0xFFFF)
    ecdhe: bool = False  # usable in TLS 1.2 ECDHE


class IkeGroup(Entry):
    number: int = Field(ge=0, le=0xFFFF)  # IKEv2 Transform Type 4 ID


class IkeTransform(Entry):
    type: Literal["encr", "prf", "integ"]
    id: int = Field(ge=0, le=0xFFFF)
    key_length: int | None = None  # Key Length attribute (AES)


class SshHostKey(_Model):
    key: str
    hash: str | None = None


class Pattern(_Model):
    regex: str
    tier: CheckedTier
    note: str | None = None


class Symmetric(_Model):
    names: dict[str, Entry]
    patterns: list[Pattern] = Field(default_factory=list)


ActionNumber = Annotated[int, Field(ge=1, le=6)]


class AdvisoryTag(_Model):
    """Threat vector and advisory action for a pillar, protocol or category."""

    threat_vector: ThreatVector | None = None  # None: fall back to the category
    action: ActionNumber


class Deprecation(_Model):
    action: ActionNumber
    threat_vector: ThreatVector
    title: str
    remediation: str


class TrustNotice(_Model):
    """A dated policy change outside the cryptography grade (for example a browser's plan to
    stop trusting a kind of CA key). Reported as a finding that never changes a tier.

    ``remediation`` may use ``{listeners}``.
    """

    title: str
    effective: date
    sources: list[str] = Field(min_length=1)
    summary: str
    remediation: str


class Advisory(_Model):
    """NSA CSA PP-26-4956 actions and how findings map onto them."""

    id: str
    name: str
    actions: dict[ActionNumber, str]
    pillars: dict[MatrixPillar, AdvisoryTag]
    protocols: dict[str, AdvisoryTag]
    categories: dict[FindingCategory, AdvisoryTag]
    deprecations: dict[str, Deprecation]

    @model_validator(mode="after")
    def _complete(self) -> Advisory:
        if set(self.actions) != set(range(1, 7)):
            raise ValueError("advisory.actions must list actions 1-6")
        if set(self.pillars) != set(MatrixPillar):
            raise ValueError("advisory.pillars must tag every matrix pillar")
        if set(self.categories) != set(FindingCategory):
            raise ValueError("advisory.categories must tag every finding category")
        if any(c.threat_vector is None for c in self.categories.values()):
            raise ValueError("advisory.categories need a threat_vector")
        if any(p.threat_vector is None for p in self.pillars.values()):
            raise ValueError("advisory.pillars need a threat_vector")
        return self

    def reference(self, action: int) -> str:
        """'Action 2: Move TLS services to TLS 1.3 with approved crypto profiles'."""
        return f"Action {action}: {self.actions[action]}"

    def tag(
        self,
        category: FindingCategory,
        protocol: str,
        pillar: MatrixPillar | None = None,
    ) -> tuple[ThreatVector, str]:
        """(threat vector, action reference) for a finding."""
        fallback = self.categories[category]
        entry = self.pillars[pillar] if pillar is not None else self.protocols.get(protocol)
        entry = entry or fallback
        vector = entry.threat_vector or fallback.threat_vector
        assert vector is not None
        return vector, self.reference(entry.action)


CbomPrimitive = Literal[
    "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof",
    "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown",
]  # fmt: skip
CbomMode = Literal["cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown"]


class CbomAlgorithm(_Model):
    regex: str
    primitive: CbomPrimitive
    parameter_set: str | None = None
    curve: str | None = None
    mode: CbomMode | None = None
    classical: int | None = Field(default=None, ge=0)
    nist: int | None = Field(default=None, ge=0, le=6)
    size_levels: bool = False

    @model_validator(mode="after")
    def _compiles(self) -> CbomAlgorithm:
        re.compile(self.regex)
        return self


class KeySizeLevel(_Model):
    min_bits: int = Field(ge=0)
    level: int = Field(ge=0)


class Cbom(_Model):
    key_size_levels: list[KeySizeLevel]
    algorithms: list[CbomAlgorithm]

    @model_validator(mode="after")
    def _ordered(self) -> Cbom:
        bits = [r.min_bits for r in self.key_size_levels]
        if bits != sorted(bits, reverse=True) or bits[-1] != 0:
            raise ValueError("cbom.key_size_levels must be largest first and end with 0")
        return self

    def describe(self, name: str) -> CbomAlgorithm | None:
        return next((a for a in self.algorithms if re.search(a.regex, name, re.IGNORECASE)), None)

    def size_level(self, bits: int) -> int:
        return next(r.level for r in self.key_size_levels if bits >= r.min_bits)


ConfigClass = Literal["asymmetric", "symmetric_psk", "weak"]


class ConfigEntry(_Model):
    """One normalized value of a configuration setting, and what it rests on."""

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    klass: ConfigClass = Field(alias="class")
    tier: CheckedTier
    note: str | None = None


class ConfigProtocol(_Model):
    title: str
    settings: dict[str, dict[str, ConfigEntry]]


class ConfigProtocols(_Model):
    classes: dict[ConfigClass, str]
    key_bits: list[SizeRule]
    protocols: dict[str, ConfigProtocol]


class ConfigRating(_Model):
    """How one configured setting rates: ``name`` is "key=value"."""

    name: str
    tier: CnsaTier
    klass: ConfigClass | None = None
    note: str | None = None


class Catalog(_Model):
    """Validated catalog.yaml."""

    schema_version: Literal[1]
    standards: dict[EvalStandard, StandardInfo]
    key_sizes: dict[Literal["rsa", "dh"], list[SizeRule]]
    public_keys: dict[str, Entry]
    hashes: dict[str, Entry]
    ssh_host_keys: dict[str, SshHostKey]
    ssh_kex: dict[str, Entry]
    tls_groups: dict[str, TlsGroup]
    tls_versions: dict[str, Entry]
    symmetric: Symmetric
    ike_groups: dict[str, IkeGroup] = Field(default_factory=dict)
    ike_transforms: dict[str, IkeTransform] = Field(default_factory=dict)
    management_protocols: dict[str, Entry] = Field(default_factory=dict)
    config_protocols: ConfigProtocols | None = None
    trust_notices: dict[str, TrustNotice] = Field(default_factory=dict)
    remediation: dict[str, dict[str, str]]
    advisory: Advisory
    cbom: Cbom

    @model_validator(mode="after")
    def _consistent(self) -> Catalog:
        if set(self.standards) != set(EvalStandard):
            raise ValueError("catalog must describe every EvalStandard")
        for kind, rules in self.key_sizes.items():
            if [r.min_bits for r in rules] != sorted((r.min_bits for r in rules), reverse=True):
                raise ValueError(f"key_sizes.{kind} must be ordered largest first")
            if rules[-1].min_bits != 0:
                raise ValueError(f"key_sizes.{kind} must end with min_bits: 0")
        for name, host_key in self.ssh_host_keys.items():
            if host_key.key not in self.public_keys:
                raise ValueError(f"ssh_host_keys.{name}: unknown key type {host_key.key!r}")
            if host_key.hash is not None and host_key.hash not in self.hashes:
                raise ValueError(f"ssh_host_keys.{name}: unknown hash {host_key.hash!r}")
        codepoints = [g.codepoint for g in self.tls_groups.values()]
        if len(codepoints) != len(set(codepoints)):
            raise ValueError("tls_groups code points must be unique")
        numbers = [g.number for g in self.ike_groups.values()]
        if len(numbers) != len(set(numbers)):
            raise ValueError("ike_groups numbers must be unique")
        if self.config_protocols is not None:
            bits = [r.min_bits for r in self.config_protocols.key_bits]
            if bits != sorted(bits, reverse=True) or bits[-1] != 0:
                raise ValueError("config_protocols.key_bits must be largest first and end with 0")
        transforms = [(t.type, t.id, t.key_length) for t in self.ike_transforms.values()]
        if len(transforms) != len(set(transforms)):
            raise ValueError("ike_transforms (type, id, key_length) must be unique")
        return self

    # -- lookups ---------------------------------------------------------------

    def _rate(self, table: Mapping[str, Entry], name: str, standard: EvalStandard) -> Rating | None:
        entry = table.get(name) or table.get(name.lower())
        if entry is None:
            return None
        if entry.tier == "size:rsa" or entry.tier == "size:dh":
            raise ValueError(f"{name} needs a key size")
        tier = _resolve(entry.tier, standard)
        if tier is None:
            return None
        return Rating(name=name, tier=tier, kind=entry.kind, note=entry.note)

    def is_ignored(self, table: Mapping[str, Entry], name: str) -> bool:
        entry = table.get(name)
        return entry is not None and entry.tier == "ignore"

    def rate_size(
        self, kind: Literal["rsa", "dh"], bits: int, standard: EvalStandard, name: str
    ) -> Rating:
        rule = next(r for r in self.key_sizes[kind] if bits >= r.min_bits)
        tier = _resolve(rule.tier, standard) or CnsaTier.UNKNOWN
        return Rating(name=name, tier=tier, kind="classical", note=rule.note)

    def rate_public_key(
        self, key_type: str, bits: int | None, standard: EvalStandard, label: str | None = None
    ) -> Rating:
        """``key_type`` is a public_keys name ("rsa", "ec:secp384r1", "ml-dsa-87", ...)."""
        label = label or key_type
        entry = self.public_keys.get(key_type)
        if entry is None:
            return Rating(name=label, tier=CnsaTier.UNKNOWN, note="Unrecognized key type")
        if entry.tier == "size:rsa":
            if bits is None:
                return Rating(name=label, tier=CnsaTier.UNKNOWN, note="RSA key size unknown")
            return self.rate_size("rsa", bits, standard, label)
        rating = self._rate(self.public_keys, key_type, standard)
        assert rating is not None
        return rating.model_copy(update={"name": label})

    def rate_hash(self, name: str, standard: EvalStandard) -> Rating | None:
        return self._rate(self.hashes, name.lower().replace("_", "-"), standard)

    def rate_ssh_kex(self, name: str, standard: EvalStandard) -> Rating | None:
        """None for ignored pseudo-algorithms; UNKNOWN for unrecognized names."""
        if self.is_ignored(self.ssh_kex, name):
            return None
        return self._rate(self.ssh_kex, name, standard) or Rating(
            name=name, tier=CnsaTier.UNKNOWN, note="Unrecognized key exchange"
        )

    def tls_group_name(self, codepoint: int) -> str | None:
        return next((n for n, g in self.tls_groups.items() if g.codepoint == codepoint), None)

    def rate_tls_group(self, name: str, standard: EvalStandard) -> Rating:
        canonical = next((n for n in self.tls_groups if n.lower() == name.lower()), None)
        if canonical is None:
            return Rating(name=name, tier=CnsaTier.UNKNOWN, note="Unrecognized TLS group")
        rating = self._rate(self.tls_groups, canonical, standard)
        assert rating is not None
        return rating

    def rate_tls_version(self, name: str, standard: EvalStandard) -> Rating | None:
        return self._rate(self.tls_versions, name, standard)

    def rate_symmetric(self, name: str, standard: EvalStandard) -> Rating:
        exact = self._rate(self.symmetric.names, name, standard)
        if exact is not None:
            return exact
        for pattern in self.symmetric.patterns:
            if re.search(pattern.regex, name, re.IGNORECASE):
                tier = _resolve(pattern.tier, standard) or CnsaTier.UNKNOWN
                return Rating(name=name, tier=tier, note=pattern.note)
        return Rating(name=name, tier=CnsaTier.UNKNOWN, note="Unrecognized cipher or MAC")

    def ike_group_name(self, number: int) -> str | None:
        return next((n for n, g in self.ike_groups.items() if g.number == number), None)

    def ike_transform_name(
        self, kind: str, transform_id: int, key_length: int | None
    ) -> str | None:
        return next(
            (
                n
                for n, t in self.ike_transforms.items()
                if t.type == kind and t.id == transform_id and t.key_length == key_length
            ),
            None,
        )

    def rate_ike_group(self, name: str, standard: EvalStandard) -> Rating:
        return self._rate(self.ike_groups, name, standard) or Rating(
            name=name, tier=CnsaTier.UNKNOWN, note="Unrecognized IKE key exchange method"
        )

    def rate_ike_transform(self, name: str, standard: EvalStandard) -> Rating:
        return self._rate(self.ike_transforms, name, standard) or Rating(
            name=name, tier=CnsaTier.UNKNOWN, note="Unrecognized IKE transform"
        )

    def rate_management_protocol(self, name: str, standard: EvalStandard) -> Rating | None:
        """None for protocols rated elsewhere (HTTPS, SSH) or not in the catalog."""
        return self._rate(self.management_protocols, name, standard)

    def config_protocol_title(self, protocol: str) -> str:
        known = self.config_protocols.protocols.get(protocol) if self.config_protocols else None
        return known.title if known else protocol

    def rate_config_protocol(
        self,
        protocol: str,
        settings: Mapping[str, str],
        key_bits: int | None,
        standard: EvalStandard,
    ) -> list[ConfigRating]:
        """Rate each recognized setting of one configured protocol.

        An empty list means the protocol or none of its settings are in the catalog. An
        unrecognized value of a known setting is rated UNKNOWN. A key length, when given, is
        rated as a pre-shared symmetric key.
        """
        known = (
            self.config_protocols.protocols.get(protocol.lower()) if self.config_protocols else None
        )
        if known is None or self.config_protocols is None:
            return []
        ratings: list[ConfigRating] = []
        for key, table in known.settings.items():
            raw = settings.get(key)
            if raw is None:
                continue
            value = raw.strip().lower()
            entry = table.get(value)
            if entry is None:
                ratings.append(
                    ConfigRating(
                        name=f"{key}={raw}", tier=CnsaTier.UNKNOWN, note=f"Unrecognized {key}"
                    )
                )
                continue
            tier = _resolve(entry.tier, standard) or CnsaTier.UNKNOWN
            ratings.append(
                ConfigRating(name=f"{key}={value}", tier=tier, klass=entry.klass, note=entry.note)
            )
        if key_bits is not None:
            rule = next(r for r in self.config_protocols.key_bits if key_bits >= r.min_bits)
            tier = _resolve(rule.tier, standard) or CnsaTier.UNKNOWN
            ratings.append(
                ConfigRating(
                    name=f"key={key_bits} bits", tier=tier, klass="symmetric_psk", note=rule.note
                )
            )
        return ratings

    def remediation_for(self, pillar: str, tier: CnsaTier, algorithms: list[str]) -> str | None:
        key = {
            CnsaTier.EXPOSED: "exposed",
            CnsaTier.LEGACY: "legacy",
            CnsaTier.TRANSITION: "transition",
            CnsaTier.UNKNOWN: "unknown",
        }.get(tier)
        template = self.remediation.get(pillar, {}).get(key or "")
        if template is None:
            return None
        return template.replace("{algorithms}", ", ".join(algorithms) or "the weak algorithms")


def load_catalog(path: Path | None = None) -> Catalog:
    """Parse and validate a catalog file (default: the packaged catalog.yaml)."""
    if path is None:
        text = resources.files("netpqc.standards").joinpath("catalog.yaml").read_text("utf-8")
    else:
        text = path.read_text("utf-8")
    return Catalog.model_validate(yaml.safe_load(text))


@lru_cache(maxsize=1)
def default_catalog() -> Catalog:
    return load_catalog()
