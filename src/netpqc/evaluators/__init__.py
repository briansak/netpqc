"""Evaluators turn collected data plus rules into findings.

Entry point: ``evaluate_host(HostSnapshot)`` runs the gates, then the SSH, TLS,
IPsec and platform evaluators for any scope the gates did not decide.
"""

from netpqc.evaluators.collector_adapter import build_host_snapshot, collect_host_snapshot
from netpqc.evaluators.findings import (
    SEVERITY_BY_STATUS,
    EvaluationResult,
    FindingDraft,
    severity_for,
)
from netpqc.evaluators.gates import GateResult, apply_gates
from netpqc.evaluators.host import HostSnapshot, default_registry, evaluate_host, pillar_statuses
from netpqc.evaluators.ipsec import evaluate_ipsec
from netpqc.evaluators.platform import evaluate_platform
from netpqc.evaluators.ssh import evaluate_ssh
from netpqc.evaluators.tls import evaluate_tls

__all__ = [
    "SEVERITY_BY_STATUS",
    "EvaluationResult",
    "FindingDraft",
    "GateResult",
    "HostSnapshot",
    "apply_gates",
    "build_host_snapshot",
    "collect_host_snapshot",
    "default_registry",
    "evaluate_host",
    "evaluate_ipsec",
    "evaluate_platform",
    "evaluate_ssh",
    "evaluate_tls",
    "pillar_statuses",
    "severity_for",
]
