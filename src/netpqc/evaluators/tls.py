"""TLS readiness evaluation: one finding per TLS endpoint.

Each endpoint is checked against ``transport.tls`` in the rules:

Protocol version (lowest offered, since clients can be downgraded to it):
    >= min_version                           -> ready
    TLS 1.2 when min_version is 1.3          -> upgradable (hybrid PQC groups need 1.3)
    anything else below min_version          -> vulnerable

Cipher suites (only if cipher_ready is set):
    all offered in cipher_ready              -> ready
    any offered not in cipher_ready          -> upgradable (a configuration change)

Certificate signature (only if min_cert_sig_alg is set):
    MD5 or SHA-1 based                       -> vulnerable
    weaker than min_cert_sig_alg             -> upgradable (reissue the certificate)
    at least min_cert_sig_alg                -> ready

Missing or unrecognized data is unknown for that check. The endpoint status is
the worst of its checks.
"""

from __future__ import annotations

from netpqc.collectors.base import TLSEndpoint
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
from netpqc.rules.models import TLSRules
from netpqc.rules.versions import parse_tls_version

_TLS_1_2 = (1, 2)
_TLS_1_3 = (1, 3)

# Coarse strength order for certificate signature algorithms, keyed by
# normalize_name(). Only meaningful relative to min_cert_sig_alg. Every
# classical algorithm here is quantum-vulnerable; the order reflects today's
# guidance until PQC signatures (ML-DSA) are deployable.
_BROKEN_RANK = 0
_SIG_ALG_RANK: dict[str, int] = {
    "md5withrsaencryption": _BROKEN_RANK,
    "sha1withrsaencryption": _BROKEN_RANK,
    "ecdsawithsha1": _BROKEN_RANK,
    "dsawithsha1": _BROKEN_RANK,
    "sha256withrsaencryption": 1,
    "sha384withrsaencryption": 1,
    "sha512withrsaencryption": 1,
    "rsassapss": 1,
    "ecdsawithsha256": 2,
    "ecdsawithsha384": 3,
    "ecdsawithsha512": 3,
    "ed25519": 3,
    "ed448": 3,
    "mldsa44": 10,
    "mldsa65": 10,
    "mldsa87": 10,
}


def _check_version(endpoint: TLSEndpoint, rules: TLSRules) -> Check | None:
    if rules.min_version is None:
        return None
    name = "Protocol version"
    if not endpoint.protocol_versions:
        return Check(name, PQCStatus.UNKNOWN, "offered TLS versions were not reported.")

    parsed = [parse_tls_version(v) for v in endpoint.protocol_versions]
    if any(p is None for p in parsed):
        return Check(
            name,
            PQCStatus.UNKNOWN,
            f"unrecognized TLS version in {endpoint.protocol_versions}.",
        )
    lowest = min(p for p in parsed if p is not None)
    minimum = parse_tls_version(rules.min_version)
    assert minimum is not None  # validated when the rules were loaded
    offered = ", ".join(endpoint.protocol_versions)

    if lowest >= minimum:
        return Check(name, PQCStatus.READY, f"offers {offered}; meets {rules.min_version}.")
    if lowest == _TLS_1_2 and minimum == _TLS_1_3:
        return Check(
            name,
            PQCStatus.UPGRADABLE,
            f"offers {offered}; TLS 1.2 cannot negotiate hybrid PQC key exchange.",
            "Disable TLS 1.2 and require TLS 1.3.",
        )
    return Check(
        name,
        PQCStatus.VULNERABLE,
        f"offers {offered}, below the minimum {rules.min_version}.",
        f"Disable TLS versions below {rules.min_version}.",
    )


def _check_ciphers(endpoint: TLSEndpoint, rules: TLSRules) -> Check | None:
    if not rules.cipher_ready:
        return None
    name = "Cipher suites"
    if not endpoint.cipher_suites:
        return Check(name, PQCStatus.UNKNOWN, "offered cipher suites were not reported.")
    ready = {c.upper() for c in rules.cipher_ready}
    not_ready = [c for c in endpoint.cipher_suites if c.upper() not in ready]
    if not not_ready:
        return Check(name, PQCStatus.READY, "all offered suites are on the ready list.")
    return Check(
        name,
        PQCStatus.UPGRADABLE,
        f"not on the ready list: {', '.join(not_ready)}.",
        "Restrict cipher suites to: " + ", ".join(rules.cipher_ready) + ".",
    )


def _check_certificate(endpoint: TLSEndpoint, rules: TLSRules) -> Check | None:
    if rules.min_cert_sig_alg is None:
        return None
    name = "Certificate signature"
    algorithm = endpoint.cert_signature_algorithm
    if algorithm is None:
        return Check(name, PQCStatus.UNKNOWN, "certificate signature algorithm was not reported.")

    have = _SIG_ALG_RANK.get(normalize_name(algorithm))
    want = _SIG_ALG_RANK.get(normalize_name(rules.min_cert_sig_alg))
    if have is None or want is None:
        unknown = algorithm if have is None else rules.min_cert_sig_alg
        return Check(name, PQCStatus.UNKNOWN, f"cannot rank signature algorithm {unknown!r}.")
    if have == _BROKEN_RANK:
        return Check(
            name,
            PQCStatus.VULNERABLE,
            f"{algorithm} is already broken.",
            f"Reissue the certificate with {rules.min_cert_sig_alg} or stronger.",
        )
    if have < want:
        return Check(
            name,
            PQCStatus.UPGRADABLE,
            f"{algorithm} is weaker than {rules.min_cert_sig_alg}.",
            f"Reissue the certificate with {rules.min_cert_sig_alg} or stronger.",
        )
    return Check(name, PQCStatus.READY, f"{algorithm} meets {rules.min_cert_sig_alg}.")


def _evaluate_endpoint(endpoint: TLSEndpoint, rules: TLSRules) -> FindingDraft:
    checks = [
        check
        for check in (
            _check_version(endpoint, rules),
            _check_ciphers(endpoint, rules),
            _check_certificate(endpoint, rules),
        )
        if check is not None
    ]
    status, description, recommendation = summarize(checks)
    label = f"{endpoint.name}:{endpoint.port}" if endpoint.port else endpoint.name
    return FindingDraft(
        category=FindingCategory.TRANSPORT,
        protocol="tls",
        pqc_status=status,
        title=f"TLS endpoint {label}: {status.value}",
        description=description,
        recommendation=recommendation,
        evidence={
            "endpoint": endpoint.model_dump(),
            "checks": {c.name: c.status.value for c in checks},
        },
    )


def evaluate_tls(
    tls: list[TLSEndpoint] | None, gate: GateResult, *, collected: bool = False
) -> EvaluationResult:
    """Evaluate every TLS endpoint on a device.

    ``collected`` says whether an empty list means "none configured" (True) or
    "not collected" (False, reported as unknown).
    """
    decided = gated_status(gate, PILLAR_TRANSPORT)
    if decided is not None:
        return EvaluationResult(status=decided)
    rules = require_rules(gate).transport.tls

    if not tls and collected and tls is not None:
        # Collected and none configured: ready for the same reason as disabled
        # SSH, there is no TLS key exchange to attack.
        return EvaluationResult(
            status=PQCStatus.READY,
            findings=[
                FindingDraft(
                    category=FindingCategory.TRANSPORT,
                    protocol="tls",
                    pqc_status=PQCStatus.READY,
                    title="No TLS endpoints configured",
                    description="TLS was collected and none is configured on this device.",
                )
            ],
        )
    if not tls:
        # Not collected (or the collector cannot tell): readiness is unknown.
        return EvaluationResult(
            status=PQCStatus.UNKNOWN,
            findings=[
                FindingDraft(
                    category=FindingCategory.TRANSPORT,
                    protocol="tls",
                    pqc_status=PQCStatus.UNKNOWN,
                    title="No TLS endpoints collected",
                    description="TLS configuration was not collected, so readiness is unknown.",
                )
            ],
        )

    findings = [_evaluate_endpoint(endpoint, rules) for endpoint in tls]
    return EvaluationResult(status=worst_status(f.pqc_status for f in findings), findings=findings)
