"""Vendor auto-detection from SNMP, the SSH banner or a TLS certificate.

Signals, strongest first:

1. SNMP ``sysObjectID``: the IANA enterprise number names the maker.
2. SNMP ``sysDescr``: free text, matched by name.
3. The SSH identification string: only a few makers put their name in it, and a
   Debian or Ubuntu tag means a general-purpose Linux host.
4. The subject and issuer of a TLS certificate: factory certificates often name
   the maker, but an administrator-installed one will not.

SNMP needs a client library that netpqc does not ship; pass any object that
implements ``SnmpClient`` to enable it. Without one, detection falls back to the
SSH banner, read with a plain TCP connect (no login, nothing sent). Every result
names the signal it came from and how much to trust it.
"""

from __future__ import annotations

import re
import socket
from collections.abc import Callable, Mapping
from typing import NamedTuple, Protocol

SYS_DESCR_OID = "1.3.6.1.2.1.1.1.0"
SYS_OBJECT_ID_OID = "1.3.6.1.2.1.1.2.0"

# How a detection was made, as recorded in the host's ``sources["vendor"]``.
METHOD_SNMP_OBJECT_ID = "snmp_sysobjectid"
METHOD_SNMP_DESCR = "snmp_sysdescr"
METHOD_SSH_BANNER = "ssh_banner"
METHOD_TLS_CERT = "tls_cert"
METHOD_HINT = "hint"  # the scan request named the vendor

# Patterns identify a vendor, they are not readiness thresholds. The keys are the
# vendor names used by rules files (``rules/<vendor>.yaml``) and collectors.
_SYS_DESCR_VENDORS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bCisco\b", re.IGNORECASE), "cisco"),
    (re.compile(r"\bJunos\b|\bJuniper\b", re.IGNORECASE), "juniper"),
    (re.compile(r"\bArista\b", re.IGNORECASE), "arista"),
    (re.compile(r"\bPalo Alto\b|\bPAN-OS\b", re.IGNORECASE), "paloalto"),
    (re.compile(r"\bForti(?:net|Gate|OS|Switch|Wifi|AP)\b", re.IGNORECASE), "fortinet"),
    (re.compile(r"\bArubaOS\b"), "aruba"),
    (re.compile(r"^Linux\s"), "linux"),
]

# IANA private enterprise numbers (iana.org/assignments/enterprise-numbers) of the
# makers the rules and reports know by name. Net-SNMP's number (8072) is left out:
# it runs on far more than Linux hosts.
_ENTERPRISE_VENDORS: dict[int, str] = {
    9: "cisco",
    11: "hpe",
    674: "dell",
    1916: "extreme",
    2011: "huawei",
    2620: "checkpoint",
    2636: "juniper",
    3375: "f5",
    6527: "nokia",
    12356: "fortinet",
    # Aruba controllers and APs (ArubaOS 6 and 8) use 14823. AOS-CX switches use HPE's 47196
    # (ARUBAWIRED-NETWORKING-OID: arubaOS-CX is 1.3.6.1.4.1.47196.4.1.1), which is the same maker.
    14823: "aruba",
    47196: "aruba",
    25461: "paloalto",
    30065: "arista",
}
# sysObjectID as numbers, as dotted names ("iso.3.6.1...") or as pysnmp prints a
# resolved one ("SNMPv2-SMI::enterprises.9...").
_ENTERPRISE_OID = re.compile(
    r"^\.?(?:(?:1|iso)\.3\.6\.1\.4\.1|(?:SNMPv2-SMI::)?enterprises)\.(\d+)(?:\.|$)", re.IGNORECASE
)

# Juniper and Arista usually present a stock OpenSSH banner, so most makers are not
# recognizable this way. A Debian or Ubuntu tag is a general-purpose Linux host
# (or a network OS built on one); FreeBSD is not used, because Junos shows it too.
_SSH_BANNER_VENDORS: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"^SSH-[\d.]+-Cisco", re.IGNORECASE), "cisco", "high"),
    (re.compile(r"^SSH-[\d.]+-Forti", re.IGNORECASE), "fortinet", "medium"),
    (re.compile(r"^SSH-[\d.]+-OpenSSH_\S+ (?:Ubuntu|Debian|Raspbian)\b"), "linux", "medium"),
]
# Factory certificates tend to name the maker in the subject or issuer.
_CERTIFICATE_VENDORS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bFortinet\b|\bFortiGate\b|\bFortiOS\b", re.IGNORECASE), "fortinet"),
    (re.compile(r"\bPalo Alto Networks\b", re.IGNORECASE), "paloalto"),
    (re.compile(r"\bJuniper Networks\b", re.IGNORECASE), "juniper"),
    (re.compile(r"\bArista\b", re.IGNORECASE), "arista"),
    (re.compile(r"\bCisco\b", re.IGNORECASE), "cisco"),
]


class SnmpClient(Protocol):
    """Minimal read-only SNMP interface (SNMPv3 recommended)."""

    def get(self, address: str, oid: str) -> str | None: ...

    def walk(self, address: str, oid: str) -> Mapping[str, bytes | str]: ...


class Detection(NamedTuple):
    vendor: str | None
    # "snmp_sysobjectid", "snmp_sysdescr", "ssh_banner", "tls_cert", or "none".
    method: str
    evidence: str | None
    # How far to trust it: "high" names the maker outright, "medium" infers it.
    confidence: str = "high"


def _match(text: str | None, patterns: list[tuple[re.Pattern[str], str]]) -> str | None:
    if not text:
        return None
    return next((vendor for pattern, vendor in patterns if pattern.search(text)), None)


def vendor_from_sys_descr(sys_descr: str | None) -> str | None:
    return _match(sys_descr, _SYS_DESCR_VENDORS)


def vendor_from_sys_object_id(object_id: str | None) -> str | None:
    """The maker named by the IANA enterprise number in a sysObjectID."""
    found = _ENTERPRISE_OID.match((object_id or "").strip())
    return _ENTERPRISE_VENDORS.get(int(found.group(1))) if found else None


def ssh_banner_detection(banner: str | None) -> Detection | None:
    for pattern, vendor, confidence in _SSH_BANNER_VENDORS:
        if banner and pattern.search(banner):
            return Detection(vendor, METHOD_SSH_BANNER, banner, confidence)
    return None


def vendor_from_ssh_banner(banner: str | None) -> str | None:
    detection = ssh_banner_detection(banner)
    return detection.vendor if detection else None


def certificate_detection(*names: str | None) -> Detection | None:
    """Vendor named in a certificate's subject or issuer (a weak signal)."""
    text = " ".join(n for n in names if n)
    vendor = _match(text, _CERTIFICATE_VENDORS)
    return Detection(vendor, METHOD_TLS_CERT, text[:200], "medium") if vendor else None


def snmp_detection(snmp: SnmpClient, address: str) -> Detection | None:
    """Identify a host from sysObjectID, then sysDescr; None if SNMP says nothing useful."""
    try:
        object_id = snmp.get(address, SYS_OBJECT_ID_OID)
        vendor = vendor_from_sys_object_id(object_id)
        if vendor:
            return Detection(vendor, METHOD_SNMP_OBJECT_ID, object_id)
        sys_descr = snmp.get(address, SYS_DESCR_OID)
    except Exception:  # SNMP is optional; callers fall back to other signals
        return None
    vendor = vendor_from_sys_descr(sys_descr)
    return Detection(vendor, METHOD_SNMP_DESCR, sys_descr) if vendor else None


def read_ssh_banner(address: str, port: int = 22, timeout: float = 5.0) -> str | None:
    """Return the server's "SSH-..." identification line, or None."""
    data = b""
    try:
        with socket.create_connection((address, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            while b"\n" not in data and len(data) < 1024:
                chunk = sock.recv(256)
                if not chunk:
                    break
                data += chunk
    except OSError:
        return None
    # RFC 4253 allows other lines before the identification string.
    for line in data.decode("ascii", "replace").splitlines():
        if line.startswith("SSH-"):
            return line.strip()
    return None


class VendorDetector:
    """Tries SNMP first (sysObjectID, then sysDescr), then the SSH banner."""

    def __init__(
        self,
        *,
        connect_timeout: float = 5.0,
        snmp: SnmpClient | None = None,
        banner_reader: Callable[[str, int, float], str | None] = read_ssh_banner,
    ) -> None:
        self.connect_timeout = connect_timeout
        self.snmp = snmp
        self.banner_reader = banner_reader

    def detect(self, address: str) -> Detection:
        if self.snmp is not None:
            detection = snmp_detection(self.snmp, address)
            if detection:
                return detection
        banner = self.banner_reader(address, 22, self.connect_timeout)
        return ssh_banner_detection(banner) or Detection(None, "none", banner)
