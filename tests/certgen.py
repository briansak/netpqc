"""Throwaway X.509 certificates for tests (generated, never stored)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from functools import cache

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

PrivateKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey
_HASHES: dict[str, hashes.SHA256 | hashes.SHA384 | hashes.SHA512] = {
    "sha256": hashes.SHA256(),
    "sha384": hashes.SHA384(),
    "sha512": hashes.SHA512(),
}


@cache
def private_key(kind: str) -> PrivateKey:
    if kind.startswith("rsa"):
        return rsa.generate_private_key(public_exponent=65537, key_size=int(kind[3:]))
    if kind == "p256":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "p384":
        return ec.generate_private_key(ec.SECP384R1())
    if kind == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    raise ValueError(kind)


def key_pem(kind: str) -> bytes:
    return private_key(kind).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def make_certificate(
    kind: str = "rsa2048",
    *,
    hash_name: str = "sha256",
    names: tuple[str, ...] = ("device.example.internal",),
    days: int = 365,
    pem: bool = False,
) -> bytes:
    key = private_key(kind)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
    )
    algorithm = None if kind == "ed25519" else _HASHES[hash_name]
    cert = builder.sign(key, algorithm)
    return cert.public_bytes(serialization.Encoding.PEM if pem else serialization.Encoding.DER)


def _issued(
    kind: str,
    name: str,
    *,
    issuer_kind: str,
    issuer_name: str,
    ca: bool,
    hash_name: str = "sha384",
    sans: tuple[str, ...] = (),
) -> x509.Certificate:
    """A certificate for ``name`` signed by ``issuer_kind`` (itself when they match)."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key(kind).public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
    )
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in sans]), False
        )
    algorithm = None if issuer_kind == "ed25519" else _HASHES[hash_name]
    return builder.sign(private_key(issuer_kind), algorithm)


def make_chain(
    *,
    leaf: str = "p384",
    intermediate: str | None = "p384",
    root: str | None = "p384",
    root_hash: str = "sha384",
    intermediate_hash: str = "sha384",
    send_root: bool = True,
) -> list[bytes]:
    """DER certificates a server would send, leaf first.

    ``root=None`` leaves the root out of the PKI; ``send_root=False`` builds it but does not
    send it (the usual case). The root's own signature uses ``root_hash``.
    """
    certs: list[x509.Certificate] = []
    root_kind = root or intermediate or leaf
    issuer_kind, issuer_name = (
        (intermediate, "Issuing CA") if intermediate else (root_kind, "Root CA")
    )
    certs.append(
        _issued(leaf, "device.example.internal", issuer_kind=issuer_kind or leaf,
                issuer_name=issuer_name, ca=False, sans=("device.example.internal",))
    )  # fmt: skip
    if intermediate:
        certs.append(
            _issued(
                intermediate,
                "Issuing CA",
                issuer_kind=root_kind,
                issuer_name="Root CA",
                ca=True,
                hash_name=intermediate_hash,
            )
        )
    if root and send_root:
        certs.append(
            _issued(root, "Root CA", issuer_kind=root, issuer_name="Root CA", ca=True,
                    hash_name=root_hash)
        )  # fmt: skip
    return [c.public_bytes(serialization.Encoding.DER) for c in certs]


def chain_pem(chain: list[bytes]) -> bytes:
    """The chain as one PEM bundle, for a server's ``load_cert_chain``."""
    return b"".join(
        x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM)
        for der in chain
    )
