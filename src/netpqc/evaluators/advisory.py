"""Containment candidates (NSA CSA PP-26-4956 Action 6).

A device requires isolation when no software or configuration change can give
it PQC, according to the vendor rules:

- its model is on ``hardware_refresh_models`` (gate 2), or
- the rules say no release has PQC (``min_version_for_pqc: null``) for the
  platform or for SSH.

Only the rules decide this. Weak algorithms seen on the wire are not enough:
they can usually be fixed by configuration. The gates are re-run read-only, so
the gated pillar statuses are unchanged.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from netpqc.collectors.base import PlatformInfo
from netpqc.db.models import FindingCategory, PQCStatus
from netpqc.evaluators.findings import FindingDraft
from netpqc.evaluators.gates import apply_gates
from netpqc.rules import RulesRegistry
from netpqc.standards import Catalog, default_catalog

ISOLATION_CODE = "REQUIRES_ISOLATION"


class Containment(BaseModel):
    requires_isolation: bool = False
    reasons: list[str] = Field(default_factory=list)


def assess_containment(info: PlatformInfo, registry: RulesRegistry) -> Containment:
    gate = apply_gates(info, registry)
    if gate.rules is None:
        return Containment()  # no rules: unknown, not a containment candidate
    reasons: list[str] = []
    if any(f.protocol == "hardware" for f in gate.findings):
        reasons.append(f"model {info.model} is on the hardware refresh list")
    else:
        platform = gate.rules.platform
        if platform.min_version_for_pqc is None and not platform.not_assessed:
            reasons.append(f"no {gate.rules.name} release has a platform PQC path")
        if gate.rules.transport.ssh.min_version_for_pqc is None:
            reasons.append(f"no {gate.rules.name} release has PQC SSH key exchange")
    return Containment(requires_isolation=bool(reasons), reasons=reasons)


def isolation_finding(containment: Containment, catalog: Catalog | None = None) -> FindingDraft:
    advisory = (catalog or default_catalog()).advisory
    spec = advisory.deprecations[ISOLATION_CODE]
    reasons = "; ".join(containment.reasons)
    return FindingDraft(
        category=FindingCategory.PLATFORM,
        protocol="containment",
        pqc_status=PQCStatus.VULNERABLE,
        title=spec.title,
        description=f"Containment candidate: {reasons}.",
        recommendation=spec.remediation.replace("{reasons}", reasons),
        evidence={"reasons": containment.reasons},
        threat_vector=spec.threat_vector,
        csa_action_reference=advisory.reference(spec.action),
        finding_code=ISOLATION_CODE,
    )
