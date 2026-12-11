"""IPsec / IKE readiness evaluation: one finding per policy.

Each policy is checked against ``transport.ipsec`` in the rules:

IKE version:
    below ike_version_min (e.g. IKEv1)      -> vulnerable

Key exchange groups (dh_group plus RFC 9370 additional key exchanges):
    every group in groups_ready              -> ready
    some ready, some not                     -> hybrid
    none ready, at least one upgradable      -> upgradable
    none ready, none upgradable              -> vulnerable

Missing data is unknown for that check. The policy status is the worst of its
checks.
"""

from __future__ import annotations

from netpqc.collectors.base import IPsecPolicy
from netpqc.db.models import FindingCategory, PQCStatus
from netpqc.evaluators._common import (
    Check,
    gated_status,
    normalize_name,
    require_rules,
    summarize,
    worst_status,
)
from netpqc.evaluators.findings import EvaluationResult, FindingDraft
from netpqc.evaluators.gates import PILLAR_TRANSPORT, GateResult
from netpqc.rules.models import IPsecRules


def _group_key(name: str) -> str:
    """Normalize group names so "19", "Group 19" and "group19" compare equal."""
    key = normalize_name(name)
    return f"group{key}" if key.isdigit() else key


def _check_ike_version(policy: IPsecPolicy, rules: IPsecRules) -> Check | None:
    if rules.ike_version_min is None:
        return None
    name = "IKE version"
    if policy.ike_version is None:
        return Check(name, PQCStatus.UNKNOWN, "IKE version was not reported.")
    if policy.ike_version < rules.ike_version_min:
        return Check(
            name,
            PQCStatus.VULNERABLE,
            f"IKEv{policy.ike_version} is below the minimum IKEv{rules.ike_version_min}.",
            f"Migrate this policy to IKEv{rules.ike_version_min}.",
        )
    return Check(name, PQCStatus.READY, f"IKEv{policy.ike_version}.")


def _check_groups(policy: IPsecPolicy, rules: IPsecRules) -> Check:
    name = "Key exchange"
    offered = [g for g in [policy.dh_group, *policy.additional_key_exchanges] if g]
    if not offered:
        return Check(name, PQCStatus.UNKNOWN, "key exchange groups were not reported.")

    ready_set = {_group_key(g) for g in rules.groups_ready}
    upgradable_set = {_group_key(g) for g in rules.groups_upgradable}
    ready = [g for g in offered if _group_key(g) in ready_set]
    upgradable = [g for g in offered if _group_key(g) in upgradable_set]
    groups = ", ".join(offered)

    if ready and len(ready) == len(offered):
        return Check(name, PQCStatus.READY, f"uses {groups}.")
    if ready:
        return Check(
            name,
            PQCStatus.HYBRID,
            f"combines PQC ({', '.join(ready)}) with classical groups in {groups}.",
        )
    upgrade_hint = (
        "Add a PQC key exchange: " + ", ".join(rules.groups_ready) + "."
        if rules.groups_ready
        else "No PQC key exchange is defined for this platform yet."
    )
    if upgradable:
        return Check(name, PQCStatus.UPGRADABLE, f"uses {groups}; no PQC group.", upgrade_hint)
    return Check(
        name,
        PQCStatus.VULNERABLE,
        f"uses {groups}, which is neither PQC-ready nor upgradable.",
        upgrade_hint,
    )


def _evaluate_policy(policy: IPsecPolicy, rules: IPsecRules) -> FindingDraft:
    checks = [c for c in (_check_ike_version(policy, rules), _check_groups(policy, rules)) if c]
    status, description, recommendation = summarize(checks)
    return FindingDraft(
        category=FindingCategory.TRANSPORT,
        protocol="ipsec",
        pqc_status=status,
        title=f"IPsec policy {policy.name}: {status.value}",
        description=description,
        algorithm=policy.dh_group,
        recommendation=recommendation,
        evidence={
            "policy": policy.model_dump(),
            "checks": {c.name: c.status.value for c in checks},
        },
    )


def evaluate_ipsec(
    ipsec: list[IPsecPolicy] | None, gate: GateResult, *, collected: bool = False
) -> EvaluationResult:
    """Evaluate every IPsec policy on a device.

    ``collected`` says whether an empty list means "none configured" (True) or
    "not collected" (False, reported as unknown).
    """
    decided = gated_status(gate, PILLAR_TRANSPORT)
    if decided is not None:
        return EvaluationResult(status=decided)
    rules = require_rules(gate).transport.ipsec

    if not ipsec and collected and ipsec is not None:
        # Collected and none configured: ready for the same reason as disabled
        # SSH, there is no IPsec key exchange to attack.
        return EvaluationResult(
            status=PQCStatus.READY,
            findings=[
                FindingDraft(
                    category=FindingCategory.TRANSPORT,
                    protocol="ipsec",
                    pqc_status=PQCStatus.READY,
                    title="No IPsec policies configured",
                    description="IPsec was collected and none is configured on this device.",
                )
            ],
        )
    if not ipsec:
        # Not collected (or the collector cannot tell): readiness is unknown.
        return EvaluationResult(
            status=PQCStatus.UNKNOWN,
            findings=[
                FindingDraft(
                    category=FindingCategory.TRANSPORT,
                    protocol="ipsec",
                    pqc_status=PQCStatus.UNKNOWN,
                    title="No IPsec policies collected",
                    description="IPsec configuration was not collected, so readiness is unknown.",
                )
            ],
        )

    findings = [_evaluate_policy(policy, rules) for policy in ipsec]
    return EvaluationResult(status=worst_status(f.pqc_status for f in findings), findings=findings)
