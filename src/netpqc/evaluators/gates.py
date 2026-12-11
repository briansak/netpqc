"""Pre-checks that run before any detailed protocol evaluation.

A gate can decide a result without looking at the device's crypto settings:

1. No rules matched the device         -> both pillars unknown.
2. Model is on hardware_refresh_models -> both pillars vulnerable.
3. No PQC path, or version too old     -> platform pillar and SSH unknown.

Detailed evaluators must skip any scope listed in ``GateResult.decided``.
"""

from __future__ import annotations

import re

from pydantic import BaseModel, Field

from netpqc.collectors.base import PlatformInfo
from netpqc.db.models import FindingCategory, PQCStatus
from netpqc.evaluators.findings import FindingDraft
from netpqc.rules import PlatformRules, RulesRegistry
from netpqc.rules.versions import version_at_least

# What "min_version_for_pqc: null" (no PQC path exists) maps to. Switch to
# VULNERABLE for a stricter policy. It must never be READY.
NO_PQC_PATH_STATUS = PQCStatus.UNKNOWN

HARDWARE_REFRESH_RECOMMENDATION = "hardware refresh required"

# Keys for GateResult.decided: the two pillars, plus protocols gated on their own.
PILLAR_TRANSPORT = FindingCategory.TRANSPORT.value
PILLAR_PLATFORM = FindingCategory.PLATFORM.value
SCOPE_SSH = "ssh"


class GateResult(BaseModel):
    rules: PlatformRules | None = None
    findings: list[FindingDraft] = Field(default_factory=list)
    # scope -> status already decided. Scopes are "transport", "platform" or "ssh".
    decided: dict[str, PQCStatus] = Field(default_factory=dict)


def _normalize(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _is_refresh_model(model: str | None, refresh_models: list[str]) -> bool:
    """Case and punctuation insensitive substring match, so "ISR4321" matches "ISR4321/K9"."""
    if not model:
        return False
    normalized = _normalize(model)
    return any((entry := _normalize(item)) and entry in normalized for item in refresh_models)


def _pqc_path_problem(
    version: str | None, minimum: str | None, subject: str
) -> tuple[PQCStatus, str] | None:
    """Return (status, reason) if the version gate blocks evaluation, else None."""
    if minimum is None:
        return NO_PQC_PATH_STATUS, f"No PQC path is documented for {subject}."
    ok = version_at_least(version, minimum)
    if ok is None:
        return (
            PQCStatus.UNKNOWN,
            f"OS version is unknown, so {subject} cannot be compared with the minimum "
            f"PQC version {minimum}.",
        )
    if not ok:
        return (
            PQCStatus.UNKNOWN,
            f"OS version {version} is below the minimum PQC version {minimum} for {subject}.",
        )
    return None


def apply_gates(
    info: PlatformInfo, registry: RulesRegistry, *, ssh_observed: bool = False
) -> GateResult:
    """Run all gates for one device.

    ``ssh_observed`` says the SSH server's own algorithm list was read by a probe. The SSH
    version floor then does not apply: it exists because a configuration read from a device
    below the floor cannot be trusted, and distributions backport features (Ubuntu 22.04
    ships OpenSSH 8.9p1 with a post-quantum key exchange), so a version proves nothing
    against what the server offers.
    """
    rules = registry.select_platform(info)

    # Gate 1: no matching rules.
    if rules is None:
        result = GateResult()
        for category in FindingCategory:
            result.decided[category.value] = PQCStatus.UNKNOWN
            result.findings.append(
                FindingDraft(
                    category=category,
                    protocol="rules",
                    pqc_status=PQCStatus.UNKNOWN,
                    title="No rules matched",
                    description=(
                        f"No rules matched this device (vendor={info.vendor!r}, "
                        f"os={info.os_name!r}, model={info.model!r}, version={info.os_version!r}), "
                        "so PQC readiness cannot be assessed."
                    ),
                    recommendation="Add or update a rules entry for this platform.",
                    evidence=info.model_dump(),
                )
            )
        return result

    result = GateResult(rules=rules)

    # Gate 2: hardware that can never be ready. This overrides everything else.
    if _is_refresh_model(info.model, rules.platform.hardware_refresh_models):
        for category in FindingCategory:
            result.decided[category.value] = PQCStatus.VULNERABLE
            result.findings.append(
                FindingDraft(
                    category=category,
                    protocol="hardware",
                    pqc_status=PQCStatus.VULNERABLE,
                    title="Hardware cannot support PQC",
                    description=f"Model {info.model} cannot reach PQC readiness.",
                    recommendation=HARDWARE_REFRESH_RECOMMENDATION,
                    evidence={"model": info.model},
                )
            )
        return result

    # Gate 3: PQC version floors (null floor means no PQC path).
    gates = [
        (PILLAR_PLATFORM, FindingCategory.PLATFORM, "platform", "the platform firmware",
         rules.platform.min_version_for_pqc),
        (SCOPE_SSH, FindingCategory.TRANSPORT, "ssh", "SSH",
         rules.transport.ssh.min_version_for_pqc),
    ]  # fmt: skip
    for scope, category, protocol, subject, minimum in gates:
        if scope == SCOPE_SSH and ssh_observed:
            continue
        problem = _pqc_path_problem(info.os_version, minimum, subject)
        if problem is None:
            continue
        status, reason = problem
        result.decided[scope] = status
        result.findings.append(
            FindingDraft(
                category=category,
                protocol=protocol,
                pqc_status=status,
                title=f"PQC readiness of {subject} cannot be confirmed",
                description=reason,
                evidence={"os_version": info.os_version, "min_version_for_pqc": minimum},
            )
        )
    return result
