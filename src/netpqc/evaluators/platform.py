"""Platform / boot integrity evaluation: one finding per required check.

For each ``*_required`` flag set in the rules' ``platform`` section:

    fact is True    -> ready
    fact is False   -> vulnerable
    fact is None    -> unknown ("could not determine")

Version floors (min_version_for_pqc, including "OS version is unknown") are
handled by the gates; if a gate decided the platform pillar this evaluator
adds nothing.
"""

from __future__ import annotations

from netpqc.collectors.base import BootIntegrity, PlatformInfo
from netpqc.db.models import FindingCategory, PQCStatus
from netpqc.evaluators._common import gated_status, require_rules, worst_status
from netpqc.evaluators.findings import EvaluationResult, FindingDraft
from netpqc.evaluators.gates import PILLAR_PLATFORM, GateResult

_UNDETERMINED = "Could not determine {label} from what the device reported."


def _finding(
    protocol: str,
    label: str,
    fact: bool | None,
    remediation: str,
    evidence: dict[str, object],
) -> FindingDraft:
    if fact is None:
        status, title = PQCStatus.UNKNOWN, f"{label.capitalize()} unknown"
        description, recommendation = _UNDETERMINED.format(label=label), None
    elif fact:
        status, title = PQCStatus.READY, f"{label.capitalize()} verified"
        description, recommendation = f"{label.capitalize()} is in place.", None
    else:
        status, title = PQCStatus.VULNERABLE, f"{label.capitalize()} missing"
        description = f"{label.capitalize()} is required but not in place."
        recommendation = remediation
    return FindingDraft(
        category=FindingCategory.PLATFORM,
        protocol=protocol,
        pqc_status=status,
        title=title,
        description=description,
        recommendation=recommendation,
        evidence={**evidence, "value": fact},
    )


def evaluate_platform(
    boot: BootIntegrity | None, platform_info: PlatformInfo, gate: GateResult
) -> EvaluationResult:
    """Evaluate Secure Boot, trust anchor and image signature requirements."""
    decided = gated_status(gate, PILLAR_PLATFORM)
    if decided is not None:
        return EvaluationResult(status=decided)
    rules = require_rules(gate).platform

    # A missing BootIntegrity means nothing was collected: every fact is unknown.
    facts = boot or BootIntegrity()
    evidence: dict[str, object] = {
        "model": platform_info.model,
        "os_version": platform_info.os_version,
        "signature_algorithm": facts.signature_algorithm,
        "hash_algorithm": facts.hash_algorithm,
    }

    checks = [
        (
            rules.secure_boot_required,
            "secure_boot",
            "secure boot",
            facts.secure_boot_enabled,
            "Enable Secure Boot.",
        ),
        (
            rules.trust_anchor_required,
            "trust_anchor",
            "hardware trust anchor",
            facts.trust_anchor_present,
            "Use hardware with an active trust anchor module.",
        ),
        (
            rules.image_signature_required,
            "image_signing",
            "image signature validity",
            facts.image_signature_valid,
            "Install a validly signed software image.",
        ),
    ]
    findings = [
        _finding(protocol, label, fact, remediation, evidence)
        for required, protocol, label, fact, remediation in checks
        if required
    ]

    if not findings:
        return EvaluationResult(
            status=PQCStatus.UNKNOWN,
            findings=[
                FindingDraft(
                    category=FindingCategory.PLATFORM,
                    protocol="platform",
                    pqc_status=PQCStatus.UNKNOWN,
                    title="No platform requirements defined",
                    description="The rules require no platform checks, so readiness is unknown.",
                    evidence=evidence,
                )
            ],
        )
    return EvaluationResult(status=worst_status(f.pqc_status for f in findings), findings=findings)
