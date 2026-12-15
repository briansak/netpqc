"""Which operating system and release a host runs, read without logging in.

Rules are written per operating system and release (``rules/<vendor>.yaml``), so a host that
is only probed on the wire reaches them only if something says what it runs. Three places do,
none needing a login: the SNMP system description (and, for vendors whose description has no
version, one vendor OID), and the OpenSSH banner of a Linux server. What is read here is
published by the device itself; none of it is guessed. A description that does not parse gives
nothing, and the host then has no rules, which the report says plainly.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from netpqc.discovery.fingerprint import SYS_DESCR_OID, SnmpClient

METHOD_SNMP_SYS_DESCR = "snmp_sysdescr"
METHOD_SNMP_VENDOR_OID = "snmp_vendor_oid"
METHOD_SSH_BANNER = "ssh_banner"

# Vendor MIB objects that carry the software version when sysDescr has none.
PAN_SW_VERSION_OID = "1.3.6.1.4.1.25461.2.1.2.1.1.0"  # panSysSwVersion
FORTI_SYS_VERSION_OID = "1.3.6.1.4.1.12356.101.4.1.1.0"  # fgSysVersion


@dataclass(frozen=True)
class DeviceIdentity:
    """What a host says it runs. ``vendor`` is the vendor this was read for."""

    vendor: str
    os_name: str
    os_version: str | None = None
    model: str | None = None
    method: str = METHOD_SNMP_SYS_DESCR


def _first(pattern: str, text: str, flags: int = 0) -> str | None:
    match = re.search(pattern, text, flags)
    return match.group(1) if match else None


_JUNOS_RELEASE = r"JUNOS\s+(?:EVO\s+)?(\d+\.\d+[A-Za-z]\d+[\w.\-]*?)(?:[,\s]|$)"


def _juniper(text: str) -> DeviceIdentity | None:
    if "juniper" not in text.lower() and "junos" not in text.lower():
        return None
    evolved = re.search(r"JUNOS\s+EVO|-EVO\b|Junos OS Evolved", text, re.I) is not None
    return DeviceIdentity(
        vendor="juniper",
        os_name="Junos OS Evolved" if evolved else "Junos OS",
        os_version=_first(_JUNOS_RELEASE, text, re.I),
        model=_first(r"Juniper Networks, Inc\.\s+(\S+)", text),
    )


def _arista(text: str) -> DeviceIdentity | None:
    if "arista" not in text.lower():
        return None
    return DeviceIdentity(
        vendor="arista",
        os_name="Arista EOS",
        os_version=_first(r"\bEOS version\s+(\S+)", text, re.I),
        model=_first(r"running on an?\s+Arista Networks\s+(\S+)", text, re.I),
    )


def _cisco(text: str) -> DeviceIdentity | None:
    if "cisco" not in text.lower():
        return None
    xe = re.search(r"IOS[\s_-]?XE|_IOSXE", text, re.I) is not None
    return DeviceIdentity(
        vendor="cisco",
        os_name="IOS-XE" if xe else "IOS",
        os_version=_first(r"\bVersion\s+(\d+(?:\.\d+)+\w*)", text),
    )


def _paloalto(text: str) -> DeviceIdentity | None:
    if "palo alto" not in text.lower() and "pan-os" not in text.lower():
        return None
    return DeviceIdentity(
        vendor="paloalto",
        os_name="PAN-OS",
        model=_first(r"\b((?:PA|VM)-[\w-]+)", text),
    )


def _fortinet(text: str) -> DeviceIdentity | None:
    """FortiGate (FortiOS) or FortiWeb. Other Fortinet products run other software.

    FortiSwitch, FortiAP, FortiManager and the rest have their own releases and documents, so
    they are not given the FortiOS rules; they get no identity and the report says so.
    """
    if re.match(r"\s*FortiWeb", text, re.I):
        return DeviceIdentity(vendor="fortinet", os_name="FortiWeb", model=text.split()[0])
    if re.match(r"\s*Forti(?:Gate|Wi-?Fi|OS)", text, re.I):
        return DeviceIdentity(vendor="fortinet", os_name="FortiOS", model=text.split()[0])
    return None


def _aruba(text: str) -> DeviceIdentity | None:
    """ArubaOS controllers and APs, or AOS-CX switches.

    A controller says ``ArubaOS (MODEL: Aruba7005), Version 8.5.0.0-2.1.0.3 (77821)``. An
    AOS-CX switch may give only its release (``PL.10.11.1010``), so that form is accepted when
    it has the AOS-CX release shape (two letters, then ``10.NN.NNNN``).
    """
    if re.search(r"\bArubaOS(?!-CX)\b", text):
        return DeviceIdentity(
            vendor="aruba",
            os_name="ArubaOS",
            os_version=_first(r"\bVersion\s+(\d+(?:\.\d+)+)", text),
            model=_first(r"\(MODEL:\s*([\w-]+)", text),
        )
    release = _first(r"\b([A-Z]{2}\.10\.\d{2}\.\d{4}\w*)", text)
    if release is None and "arubaos-cx" not in text.lower():
        return None
    return DeviceIdentity(vendor="aruba", os_name="AOS-CX", os_version=release)


_SYS_DESCR_PARSERS = {
    "juniper": _juniper,
    "arista": _arista,
    "cisco": _cisco,
    "paloalto": _paloalto,
    "fortinet": _fortinet,
    "aruba": _aruba,
}

# For vendors whose sysDescr has no release: (OID, how to read the release from its value, the
# operating system the object belongs to). fgSysVersion is in the FortiGate MIB, so it is not
# asked of a FortiWeb.
_VERSION_OIDS = {
    "paloalto": (PAN_SW_VERSION_OID, r"(\d+\.\d+(?:\.\d+)?(?:-h\d+)?)", "PAN-OS"),
    "fortinet": (FORTI_SYS_VERSION_OID, r"v?(\d+\.\d+\.\d+)", "FortiOS"),
}


def identity_from_sys_descr(vendor: str, sys_descr: str) -> DeviceIdentity | None:
    """Parse an SNMP sysDescr for a device already known to be ``vendor``."""
    parser = _SYS_DESCR_PARSERS.get(vendor)
    return parser(sys_descr) if parser else None


def snmp_identity(snmp: SnmpClient, address: str, vendor: str) -> DeviceIdentity | None:
    """Read sysDescr, and the vendor's version object when sysDescr lacks the release."""
    try:
        identity = identity_from_sys_descr(vendor, snmp.get(address, SYS_DESCR_OID) or "")
        if identity is None or identity.os_version is not None or vendor not in _VERSION_OIDS:
            return identity
        oid, pattern, os_name = _VERSION_OIDS[vendor]
        if identity.os_name != os_name:
            return identity
        version = _first(pattern, snmp.get(address, oid) or "")
    except Exception:  # SNMP is optional; the host just stays without an identity
        return None
    if version is None:
        return identity
    return DeviceIdentity(
        vendor=identity.vendor,
        os_name=identity.os_name,
        os_version=version,
        model=identity.model,
        method=METHOD_SNMP_VENDOR_OID,
    )


def identity_from_ssh_banner(banner: str) -> DeviceIdentity | None:
    """An OpenSSH server's version, for a Linux host (``SSH-2.0-OpenSSH_9.2p1 Debian-2``)."""
    version = _first(r"OpenSSH[_-](\d+\.\d+(?:p\d+)?)", banner)
    if version is None:
        return None
    return DeviceIdentity(
        vendor="linux", os_name="OpenSSH", os_version=version, method=METHOD_SSH_BANNER
    )
