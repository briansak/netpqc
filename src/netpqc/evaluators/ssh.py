"""SSH readiness evaluation.

Inputs are the collected ``SSHConfig`` and the ``GateResult`` for the device.
KEX algorithms are classified with the platform rules:

    in kex_ready       -> ready
    in kex_upgradable  -> upgradable
    anything else      -> vulnerable

The overall SSH status is derived from what the server offers:

    every algorithm ready                  -> READY
    some ready, some not                   -> HYBRID  (PQC offered, classical fallback remains)
    none ready, at least one upgradable    -> UPGRADABLE
    none ready, none upgradable            -> VULNERABLE

Each vulnerable algorithm also gets its own finding so it can be removed.
Missing data (SSH not collected, no KEX list reported) is UNKNOWN, never a pass.
"""

from __future__ import annotations

from netpqc.collectors.base import SSHConfig
from netpqc.db.models import FindingCategory, MatrixPillar, PQCStatus
from netpqc.evaluators.findings import EvaluationResult, FindingDraft
from netpqc.evaluators.gates import PILLAR_TRANSPORT, SCOPE_SSH, GateResult
from netpqc.rules.models import SSHRules
from netpqc.standards import default_catalog

_TRANSPORT = FindingCategory.TRANSPORT


def _draft(status: PQCStatus, title: str, **kwargs: object) -> FindingDraft:
    return FindingDraft(
        category=_TRANSPORT,
        protocol="ssh",
        pqc_status=status,
        title=title,
        **kwargs,
    )


def _classify_kex(offered: list[str], rules: SSHRules) -> dict[str, list[str]]:
    ready = {a.lower() for a in rules.kex_ready}
    upgradable = {a.lower() for a in rules.kex_upgradable}
    groups: dict[str, list[str]] = {"ready": [], "upgradable": [], "vulnerable": []}
    for algorithm in offered:
        key = algorithm.lower()
        if key in ready:
            groups["ready"].append(algorithm)
        elif key in upgradable:
            groups["upgradable"].append(algorithm)
        else:
            groups["vulnerable"].append(algorithm)
    return groups


def _kex_status(groups: dict[str, list[str]]) -> PQCStatus:
    if groups["ready"]:
        has_classical = bool(groups["upgradable"] or groups["vulnerable"])
        return PQCStatus.HYBRID if has_classical else PQCStatus.READY
    if groups["upgradable"]:
        return PQCStatus.UPGRADABLE
    return PQCStatus.VULNERABLE


def _kex_summary(status: PQCStatus, groups: dict[str, list[str]], rules: SSHRules) -> FindingDraft:
    titles = {
        PQCStatus.READY: "SSH key exchange is PQC-ready",
        PQCStatus.HYBRID: "SSH offers PQC key exchange alongside classical algorithms",
        PQCStatus.UPGRADABLE: "SSH key exchange can be upgraded to PQC",
        PQCStatus.VULNERABLE: "SSH key exchange is not PQC-ready",
    }
    if status is PQCStatus.READY:
        recommendation = None
    elif status is PQCStatus.HYBRID:
        recommendation = "Remove classical-only key exchange algorithms once clients support PQC."
    elif rules.kex_ready:
        recommendation = "Update software or configuration to support one of: " + ", ".join(
            rules.kex_ready
        )
    else:
        recommendation = (
            "No PQC key exchange is defined for this platform; plan a software or hardware upgrade."
        )
    return _draft(
        status,
        titles[status],
        description="Classified by the key exchange algorithms the server offers.",
        recommendation=recommendation,
        evidence={"kex_algorithms": groups},
    )


def _host_key_draft(status: PQCStatus, title: str, **kwargs: object) -> FindingDraft:
    # Host keys sign the handshake: a forgery (TNFL) risk, unlike the key exchange.
    vector, reference = default_catalog().advisory.tag(_TRANSPORT, "ssh", MatrixPillar.HOST_KEY)
    return _draft(status, title, threat_vector=vector, csa_action_reference=reference, **kwargs)


def _host_key_findings(ssh: SSHConfig, rules: SSHRules) -> list[FindingDraft]:
    """Check the RSA host key size floor (min_key_bits)."""
    if rules.min_key_bits is None:
        return []
    if not any("rsa" in a.lower() for a in ssh.host_key_algorithms):
        return []
    if ssh.host_key_bits is None:
        return [
            _host_key_draft(
                PQCStatus.UNKNOWN,
                "RSA host key size not collected",
                description=(
                    f"Cannot compare the RSA host key with the {rules.min_key_bits}-bit floor."
                ),
                evidence={"host_key_algorithms": ssh.host_key_algorithms},
            )
        ]
    if ssh.host_key_bits < rules.min_key_bits:
        return [
            _host_key_draft(
                PQCStatus.VULNERABLE,
                "RSA host key is below the minimum size",
                description=(
                    f"RSA host key is {ssh.host_key_bits} bits; minimum is {rules.min_key_bits}."
                ),
                recommendation=(
                    f"Generate a new RSA host key of at least {rules.min_key_bits} bits."
                ),
                evidence={"host_key_bits": ssh.host_key_bits},
            )
        ]
    return []


def evaluate_ssh(ssh: SSHConfig | None, gate: GateResult) -> EvaluationResult:
    """Evaluate SSH readiness for one device."""
    # A gate already decided this scope and produced its own findings.
    decided = gate.decided.get(PILLAR_TRANSPORT)
    if decided is None:
        decided = gate.decided.get(SCOPE_SSH)
    if decided is not None:
        return EvaluationResult(status=decided)

    if gate.rules is None:
        raise ValueError("gate has no rules but decided nothing; run apply_gates first")
    rules = gate.rules.transport.ssh

    if ssh is None:
        return EvaluationResult(
            status=PQCStatus.UNKNOWN,
            findings=[_draft(PQCStatus.UNKNOWN, "SSH configuration not collected")],
        )

    if not ssh.enabled:
        # Ready because a disabled SSH server offers no key exchange for a
        # quantum attacker to record or break; it is not a claim of PQC support.
        return EvaluationResult(
            status=PQCStatus.READY,
            findings=[
                _draft(
                    PQCStatus.READY,
                    "SSH is disabled",
                    description=(
                        "The SSH server is not enabled, so there is no SSH key exchange to assess."
                    ),
                )
            ],
        )

    if not ssh.kex_algorithms:
        return EvaluationResult(
            status=PQCStatus.UNKNOWN,
            findings=[
                _draft(
                    PQCStatus.UNKNOWN,
                    "SSH key exchange algorithms not reported",
                    description=(
                        "The device did not list its KEX algorithms, so readiness is unknown."
                    ),
                )
            ],
        )

    groups = _classify_kex(ssh.kex_algorithms, rules)
    status = _kex_status(groups)
    findings = [_kex_summary(status, groups, rules)]
    findings += [
        _draft(
            PQCStatus.VULNERABLE,
            "Quantum-vulnerable SSH key exchange algorithm enabled",
            algorithm=algorithm,
            description=f"{algorithm} is not PQC-ready and is not on the upgrade list.",
            recommendation=f"Disable {algorithm} once clients support a PQC alternative.",
        )
        for algorithm in groups["vulnerable"]
    ]
    findings += _host_key_findings(ssh, rules)

    # The overall status is the KEX status. Host key findings are reported on
    # their own and do not change it.
    return EvaluationResult(status=status, findings=findings)
