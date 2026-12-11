"""Dated trust-store notices: policy changes that sit outside the cryptography grade.

Today there is one: Chrome's announced block of TLS certificates whose chain to a Chrome Root
Store root has a CA certificate with an ECDSA P-256 key (effective 2027-03-15; the leaf's own
key is not affected). The date, text and sources live in ``catalog.yaml`` ("trust_notices").

Rules that keep this honest:

- It never changes a tier. It is a dated finding shown next to the certificate pillar.
- The scanner holds no trust store, so it cannot tell a publicly trusted chain from a private
  one. Every finding says so; a private PKI is not affected by the Chrome change.
- ``certain`` means a CA certificate the server sent has a P-256 key. ``likely`` means the
  server did not send the issuing CA, but the last certificate it sent was signed with
  ECDSA/SHA-256, which is what a P-256 CA produces. That is a hint, not proof.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from netpqc.core.observations import SOURCE_TLS_PROBE, CertificateInfo
from netpqc.db.models import EvalStandard, FindingCategory, MatrixPillar, PQCStatus
from netpqc.evaluators.findings import FindingDraft
from netpqc.evaluators.host import HostSnapshot
from netpqc.standards import Catalog

CHROME_P256_CODE = "CHROME_P256_CA_DISTRUST"
CHROME_P256_NOTICE = "chrome_p256_ca"

Confidence = Literal["certain", "likely"]


@dataclass(frozen=True)
class ChainHit:
    """One TLS listener whose chain is affected, or probably is."""

    listener: str  # "tcp/443"
    confidence: Confidence
    cas: tuple[str, ...]  # subjects of the P-256 CAs ("certain") or the issuer ("likely")
    basis: str


def _is_p256(cert: CertificateInfo) -> bool:
    return cert.public_key_algorithm == "ec" and cert.curve == "secp256r1"


def _signed_ecdsa_sha256(cert: CertificateInfo) -> bool:
    return "ecdsa" in (cert.signature_algorithm or "").lower() and cert.signature_hash == "sha256"


def chrome_p256_hits(snapshot: HostSnapshot) -> list[ChainHit]:
    """Listeners whose served chain has, or probably has, a P-256 CA certificate."""
    hits: list[ChainHit] = []
    for probe in snapshot.tls_probes:
        chain = probe.chain or ([probe.certificate] if probe.certificate else [])
        if not chain or probe.chain_status == "self_signed" or chain[0].self_signed:
            continue  # a self-signed certificate does not chain to a public root
        listener = f"tcp/{probe.port}"
        p256_cas = [c for c in chain[1:] if _is_p256(c)]
        last = chain[-1]
        if p256_cas:
            hits.append(
                ChainHit(
                    listener,
                    "certain",
                    tuple(c.subject or "unnamed CA" for c in p256_cas),
                    "a CA certificate the server sent has an ECDSA P-256 key",
                )
            )
        elif not last.self_signed and _signed_ecdsa_sha256(last):
            hits.append(
                ChainHit(
                    listener,
                    "likely",
                    (last.issuer or "unnamed issuer",),
                    "the issuing CA was not sent, but the certificate it signed uses "
                    "ECDSA with SHA-256, which a P-256 CA produces",
                )
            )
    return hits


def chrome_p256_note(hit: ChainHit, effective: str) -> str:
    """One line for the certificate pillar."""
    kind = "has a P-256 CA key" if hit.confidence == "certain" else "may have a P-256 CA key"
    return (
        f"{hit.listener}: chain {kind} ({hit.basis}); Chrome plans to block such chains from "
        f"{effective} if they lead to a Chrome Root Store root."
    )


def chrome_p256_finding(
    hits: list[ChainHit], standard: EvalStandard, catalog: Catalog
) -> FindingDraft | None:
    """One finding per host: certain beats likely; listeners are listed together."""
    notice = catalog.trust_notices.get(CHROME_P256_NOTICE)
    if notice is None or not hits:
        return None
    certain = any(h.confidence == "certain" for h in hits)
    effective = notice.effective.isoformat()
    listeners = ", ".join(h.listener for h in hits)
    cas = sorted({ca for h in hits for ca in h.cas})
    lead = "has an ECDSA P-256 CA key" if certain else "may have an ECDSA P-256 CA key"
    details = "\n".join(f"- {chrome_p256_note(h, effective)}" for h in hits)
    return FindingDraft(
        category=FindingCategory.TRANSPORT,
        protocol="tls",
        pqc_status=PQCStatus.VULNERABLE if certain else PQCStatus.UPGRADABLE,
        title=f"Certificate chain {lead}: Chrome plans to block it from {effective}",
        description=f"{notice.summary}\n\n{details}",
        algorithm="ECDSA P-256 CA",
        recommendation=notice.remediation.format(listeners=listeners),
        evidence={
            "standard": standard.value,
            "effective": effective,
            "confidence": "certain" if certain else "likely",
            "listeners": [
                {
                    "listener": h.listener,
                    "confidence": h.confidence,
                    "cas": list(h.cas),
                    "basis": h.basis,
                }
                for h in hits
            ],
            "cas": cas,
            "sources": list(notice.sources),
            "trust_store": "not checked; private PKIs are not affected",
        },
        source=SOURCE_TLS_PROBE,
        matrix_pillar=MatrixPillar.CERT_KEY,
        finding_code=CHROME_P256_CODE,
    )
