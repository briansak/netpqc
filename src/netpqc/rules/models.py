"""Pydantic schema for vendor rules files (``rules/<vendor>.yaml``).

Unknown keys are rejected, so a typo in a rules file fails at load time rather
than silently disabling a check. Fields a platform entry omits fall back to the
defaults below: empty lists, "no floor" (None), and "not required" (False).
"""

from __future__ import annotations

import math
import re
from datetime import date
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from netpqc.collectors.base import PlatformInfo
from netpqc.rules.versions import parse_tls_version, parse_version, version_at_least

SUPPORTED_SCHEMA_VERSIONS = frozenset({1})


def _check_version(value: str) -> str:
    if parse_version(value) is None:
        raise ValueError(f"not a version string: {value!r}")
    return value


def _check_regex(value: str) -> str:
    try:
        re.compile(value)
    except re.error as exc:
        raise ValueError(f"invalid regex {value!r}: {exc}") from exc
    return value


def _check_tls_version(value: str) -> str:
    if parse_tls_version(value) is None:
        raise ValueError(f"not a TLS version: {value!r}")
    return value


VersionStr = Annotated[str, AfterValidator(_check_version)]
TLSVersionStr = Annotated[str, AfterValidator(_check_tls_version)]
RegexStr = Annotated[str, AfterValidator(_check_regex)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


# -- transport -----------------------------------------------------------------


class SSHRules(_Model):
    kex_ready: list[str] = Field(default_factory=list)
    kex_upgradable: list[str] = Field(default_factory=list)
    # Below this version, SSH PQC readiness is "unknown".
    min_version_for_pqc: VersionStr | None = None
    min_key_bits: int | None = None


class TLSRules(_Model):
    min_version: TLSVersionStr | None = None
    cipher_ready: list[str] = Field(default_factory=list)
    min_cert_sig_alg: str | None = None


class IPsecRules(_Model):
    ike_version_min: int | None = None
    groups_ready: list[str] = Field(default_factory=list)
    groups_upgradable: list[str] = Field(default_factory=list)


class TransportRules(_Model):
    ssh: SSHRules = Field(default_factory=SSHRules)
    tls: TLSRules = Field(default_factory=TLSRules)
    ipsec: IPsecRules = Field(default_factory=IPsecRules)


# -- platform / boot -------------------------------------------------------------


class PlatformRulesSection(_Model):
    secure_boot_required: bool = False
    trust_anchor_required: bool = False
    image_signature_required: bool = False
    # None means there is no known PQC path; evaluators report "unknown".
    min_version_for_pqc: VersionStr | None = None
    # True when the rules do not assess the platform at all (Linux: the OpenSSH banner says
    # nothing about the distribution's boot chain). Then a null floor means "not assessed",
    # not "no release has PQC", and it is never a reason to isolate the host.
    not_assessed: bool = False
    # Models that can never reach "ready" and need a hardware refresh.
    hardware_refresh_models: list[str] = Field(default_factory=list)


# -- matching --------------------------------------------------------------------


class PlatformMatch(_Model):
    os_regex: RegexStr
    model_regex: RegexStr = ".*"
    version_min: VersionStr | None = None


class PqcFeature(_Model):
    """One documented post-quantum capability of a platform, with where that was read.

    It never changes a rating. When a host's key exchange is classical, the report adds a
    "vendor path" note per feature: which release has it, how to turn it on, or that none is
    documented. ``since`` is the first release with the feature; ``null`` records that the
    vendor documents none (as of ``checked_on``), which is a finding of its own.
    """

    protocol: Literal["ssh", "tls", "ipsec"]
    feature: str
    since: VersionStr | None  # required, so "no support" is written down rather than omitted
    applies_to: str | None = None  # platforms or services the claim is limited to
    enable: str | None = None  # how to turn it on
    source: Annotated[str, Field(pattern=r"^https://\S+$")]  # the document that says so
    checked_on: date


class PlatformRules(_Model):
    name: str
    os_family: str
    match: PlatformMatch
    transport: TransportRules = Field(default_factory=TransportRules)
    platform: PlatformRulesSection = Field(default_factory=PlatformRulesSection)
    pqc_features: list[PqcFeature] = Field(default_factory=list)

    def matches(self, info: PlatformInfo) -> bool:
        """Does this entry apply to the given device?

        A device with no OS name never matches. If ``version_min`` is set, a
        device known to be below it does not match. A device whose version is
        missing or unparseable does match, because it cannot be ruled out; the
        evaluator gates then report its readiness as unknown.
        """
        if info.os_name is None or not re.search(self.match.os_regex, info.os_name):
            return False
        if not re.search(self.match.model_regex, info.model or ""):
            return False
        if self.match.version_min is not None:
            return version_at_least(info.os_version, self.match.version_min) is not False
        return True


# -- file ------------------------------------------------------------------------


class ScoreWeights(_Model):
    transport: float = Field(0.6, ge=0, le=1)
    platform: float = Field(0.4, ge=0, le=1)

    @model_validator(mode="after")
    def _sum_to_one(self) -> ScoreWeights:
        if not math.isclose(self.transport + self.platform, 1.0, abs_tol=1e-9):
            raise ValueError("score_weights must sum to 1.0")
        return self


class Defaults(_Model):
    # Missing facts are reported as "unknown", never as a pass.
    unknown_on_missing_data: bool = True
    score_weights: ScoreWeights = Field(default_factory=ScoreWeights)


class Ruleset(_Model):
    """Contents of one rules file."""

    schema_version: int
    platforms: list[PlatformRules] = Field(min_length=1)
    defaults: Defaults = Field(default_factory=Defaults)

    @model_validator(mode="after")
    def _unique_os_family(self) -> Ruleset:
        families = [p.os_family for p in self.platforms]
        duplicates = {f for f in families if families.count(f) > 1}
        if duplicates:
            raise ValueError(f"duplicate os_family values: {sorted(duplicates)}")
        return self

    def select_platform(self, info: PlatformInfo) -> PlatformRules | None:
        """Return the first platform entry that matches, or None."""
        return next((p for p in self.platforms if p.matches(info)), None)
