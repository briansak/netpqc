"""X.509 certificate parsing into ``CertificateInfo`` (keys, curves, hashes, SANs, SCTs).

Uses ``cryptography`` (already required by paramiko/Netmiko). Post-quantum key
and signature types are recognized by OID, so certificates the installed
``cryptography`` cannot load keys for (ML-DSA, SLH-DSA, composite) still parse.
"""

from __future__ import annotations

from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from netpqc.core.observations import CertificateInfo

# NIST CSOR / IETF LAMPS object identifiers.
_PQC_OIDS: dict[str, str] = {
    "2.16.840.1.101.3.4.3.17": "ml-dsa-44",
    "2.16.840.1.101.3.4.3.18": "ml-dsa-65",
    "2.16.840.1.101.3.4.3.19": "ml-dsa-87",
    "2.16.840.1.101.3.4.4.1": "ml-kem-512",
    "2.16.840.1.101.3.4.4.2": "ml-kem-768",
    "2.16.840.1.101.3.4.4.3": "ml-kem-1024",
    "1.2.840.113549.1.9.16.3.17": "lms",  # id-alg-hss-lms-hashsig
    "1.3.6.1.5.5.7.6.34": "xmss",
    "1.3.6.1.5.5.7.6.35": "xmss",  # XMSS^MT
}
_SLH_DSA = {f"2.16.840.1.101.3.4.3.{n}" for n in range(20, 32)}
# draft-ietf-lamps-pq-composite-sigs (current and early arcs).
_COMPOSITE_PREFIXES = ("1.3.6.1.5.5.7.6.", "2.16.840.1.114027.80.8.1.")
_COMPOSITE_RANGE = range(37, 55)

_CURVE_NAMES = {"secp256r1": "secp256r1", "prime256v1": "secp256r1"}


def pqc_name(oid: str) -> str | None:
    """Normalized name for a post-quantum (or composite) key/signature OID."""
    if oid in _PQC_OIDS:
        return _PQC_OIDS[oid]
    if oid in _SLH_DSA:
        return f"slh-dsa-{int(oid.rsplit('.', 1)[1]) - 20}"
    if oid.startswith(_COMPOSITE_PREFIXES[1]):
        return "composite"
    if oid.startswith(_COMPOSITE_PREFIXES[0]):
        arc = int(oid.rsplit(".", 1)[1])
        if arc in _COMPOSITE_RANGE:
            return "composite"
    return None


def _key_details(cert: x509.Certificate) -> tuple[str, str | None, int | None, str | None]:
    """(algorithm, oid, bits, curve)."""
    oid = cert.public_key_algorithm_oid.dotted_string
    name = pqc_name(oid)
    if name is not None:
        return name, oid, None, None
    try:
        key = cert.public_key()
    except Exception:  # unsupported key type in this cryptography build
        return f"oid:{oid}", oid, None, None
    if isinstance(key, rsa.RSAPublicKey):
        return "rsa", oid, key.key_size, None
    if isinstance(key, ec.EllipticCurvePublicKey):
        curve = _CURVE_NAMES.get(key.curve.name, key.curve.name)
        return "ec", oid, key.key_size, curve
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "ed25519", oid, 256, None
    if isinstance(key, ed448.Ed448PublicKey):
        return "ed448", oid, 456, None
    if isinstance(key, dsa.DSAPublicKey):
        return "dsa", oid, key.key_size, None
    return f"oid:{oid}", oid, None, None


def _signature(cert: x509.Certificate) -> tuple[str, str, str | None]:
    """(normalized name, oid, hash name)."""
    oid = cert.signature_algorithm_oid.dotted_string
    name = pqc_name(oid)
    if name is not None:
        return name, oid, None
    readable = getattr(cert.signature_algorithm_oid, "_name", None) or f"oid:{oid}"
    try:
        digest = cert.signature_hash_algorithm
    except Exception:  # unsupported hash for this build
        digest = None
    if readable.lower() in ("ed25519", "ed448"):
        return readable.lower(), oid, None
    return readable, oid, digest.name.lower() if digest is not None else None


def _dns_names(cert: x509.Certificate) -> list[str]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    return [str(n) for n in san.value.get_values_for_type(x509.DNSName)]


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except (x509.ExtensionNotFound, ValueError):
        return False


def _sct_count(cert: x509.Certificate) -> int:
    try:
        scts = cert.extensions.get_extension_for_class(
            x509.PrecertificateSignedCertificateTimestamps
        )
    except (x509.ExtensionNotFound, ValueError):
        return 0
    return len(list(scts.value))


def _common_name(name: x509.Name) -> str | None:
    values = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return str(values[0].value) if values else None


def parse_certificate(data: bytes) -> CertificateInfo:
    """Parse one DER (or PEM) certificate.

    Raises:
        ValueError: if the data is not a certificate.
    """
    cert = (
        x509.load_pem_x509_certificate(data)
        if data.lstrip().startswith(b"-----BEGIN")
        else x509.load_der_x509_certificate(data)
    )
    algorithm, key_oid, bits, curve = _key_details(cert)
    signature, signature_oid, digest = _signature(cert)
    dns_names = _dns_names(cert)
    subject_cn = _common_name(cert.subject)
    names = dns_names or ([subject_cn] if subject_cn else [])
    return CertificateInfo(
        subject=cert.subject.rfc4514_string() or None,
        issuer=cert.issuer.rfc4514_string() or None,
        serial_number=format(cert.serial_number, "x"),
        public_key_algorithm=algorithm,
        public_key_oid=key_oid,
        key_bits=bits,
        curve=curve,
        signature_algorithm=signature,
        signature_oid=signature_oid,
        signature_hash=digest,
        dns_names=dns_names,
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        sct_count=_sct_count(cert),
        is_wildcard=any(n.startswith("*.") for n in names),
        self_signed=cert.issuer == cert.subject,
        is_ca=_is_ca(cert),
    )


def days_until_expiry(cert: CertificateInfo, now: datetime | None = None) -> float | None:
    if cert.not_after is None:
        return None
    return (cert.not_after - (now or datetime.now(UTC))).total_seconds() / 86400
