"""Helpers shared by the TLS, IPsec and platform evaluators."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import NamedTuple

from netpqc.db.models import PQCStatus
from netpqc.evaluators.gates import GateResult
from netpqc.rules import PlatformRules

# Combining statuses: the worst one wins. Unknown ranks above upgradable
# because an unconfirmed fact could hide a vulnerable one.
_RANK = {
    PQCStatus.READY: 0,
    PQCStatus.HYBRID: 1,
    PQCStatus.UPGRADABLE: 2,
    PQCStatus.UNKNOWN: 3,
    PQCStatus.VULNERABLE: 4,
}


class Check(NamedTuple):
    """Result of one check inside an evaluator."""

    name: str
    status: PQCStatus
    detail: str
    recommendation: str | None = None


def worst_status(statuses: Iterable[PQCStatus]) -> PQCStatus:
    """Combine statuses; an empty input is UNKNOWN (nothing was checked)."""
    return max(statuses, key=_RANK.__getitem__, default=PQCStatus.UNKNOWN)


def summarize(checks: list[Check]) -> tuple[PQCStatus, str, str | None]:
    """Return (status, description, recommendation) for a list of checks."""
    status = worst_status(c.status for c in checks)
    description = " ".join(f"{c.name}: {c.detail}" for c in checks) or "Nothing was checked."
    recommendations = [c.recommendation for c in checks if c.recommendation]
    return status, description, " ".join(recommendations) or None


def gated_status(gate: GateResult, *scopes: str) -> PQCStatus | None:
    """Status a gate already decided for the first matching scope, else None."""
    for scope in scopes:
        if scope in gate.decided:
            return gate.decided[scope]
    return None


def require_rules(gate: GateResult) -> PlatformRules:
    if gate.rules is None:
        raise ValueError("gate has no rules but decided nothing; run apply_gates first")
    return gate.rules


def normalize_name(text: str) -> str:
    """Lowercase and drop punctuation, so "ML-KEM-768" == "mlkem768"."""
    return re.sub(r"[^a-z0-9]", "", text.lower())
