"""Load an SSH private key (and optional user certificate) from credential text.

Keys are parsed in memory from the ``DeviceCredentials`` secrets; nothing is written
to disk. Error messages never include key material.
"""

from __future__ import annotations

import io

import paramiko
from paramiko.pkey import PublicBlob

from netpqc.collectors.base import CollectorError, DeviceCredentials

_KEY_TYPES: tuple[type[paramiko.PKey], ...] = (
    paramiko.Ed25519Key,
    paramiko.ECDSAKey,
    paramiko.RSAKey,
)
MAX_KEY_CHARS = 16_384  # generous: an RSA-8192 key is about 6.5 KB


class PrivateKeyError(CollectorError):
    """The private key or certificate cannot be used (message is safe to show)."""


def load_private_key(credentials: DeviceCredentials) -> paramiko.PKey | None:
    """The paramiko key for ``credentials`` (None when it has no private key)."""
    if credentials.private_key is None:
        return None
    text = credentials.private_key.get_secret_value().strip()
    passphrase = (
        credentials.key_passphrase.get_secret_value() if credentials.key_passphrase else None
    ) or None
    if len(text) > MAX_KEY_CHARS or "PRIVATE KEY" not in text:
        raise PrivateKeyError("The private key is not in PEM or OpenSSH format")
    key = _parse(text + "\n", passphrase)
    if credentials.certificate is not None:
        _attach_certificate(key, credentials.certificate.get_secret_value())
    return key


def _parse(text: str, passphrase: str | None) -> paramiko.PKey:
    needs_passphrase = False
    for key_type in _KEY_TYPES:
        try:
            return key_type.from_private_key(io.StringIO(text), password=passphrase)
        except paramiko.PasswordRequiredException:
            needs_passphrase = True
        except (paramiko.SSHException, ValueError):
            continue
    if needs_passphrase:
        raise PrivateKeyError("The private key is encrypted: enter its passphrase")
    detail = "wrong passphrase, or " if passphrase else ""
    raise PrivateKeyError(
        f"The private key could not be read ({detail}not an RSA, ECDSA or Ed25519 key)"
    )


def _attach_certificate(key: paramiko.PKey, text: str) -> None:
    text = text.strip()
    if not text or len(text) > MAX_KEY_CHARS:
        raise PrivateKeyError("The SSH certificate is empty or too large")
    try:
        blob = PublicBlob.from_string(text)
    except (ValueError, TypeError, IndexError, UnicodeError):
        raise PrivateKeyError("The SSH certificate is not an OpenSSH user certificate") from None
    if "cert" not in blob.key_type:
        raise PrivateKeyError("The SSH certificate is a plain public key, not a certificate")
    key.public_blob = blob
