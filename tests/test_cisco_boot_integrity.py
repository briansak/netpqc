"""Cisco Secure Boot, trust anchor and boot measurements from the platform commands.

``VIRTUAL_*`` outputs were captured from a live Cisco DevNet sandbox switch (a virtual Catalyst
9000, C9KV-UADP-8P, IOS-XE 17.15.01) and ``PHYSICAL_*`` outputs from a physical Catalyst 9200CX
(IOS-XE 26.02.01) in the same sandbox, so both forms come from devices.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from netpqc.collectors import CiscoCollector, DeviceCredentials
from netpqc.collectors import _cisco_samples as samples
from netpqc.collectors.base import PlatformInfo
from netpqc.collectors.cisco import parse_hardware_authentication, parse_platform_integrity
from netpqc.core.allowlist import CommandNotAllowedError, ensure_read_only
from netpqc.db.models import PQCStatus
from netpqc.evaluators import GateResult, evaluate_platform

CREDS = DeviceCredentials(username="u", password="p")
GateFactory = Callable[..., GateResult]  # fixture from conftest.py

VIRTUAL_INTEGRITY = """\
Platform: C9KV-UADP-8P
Boot 0 version: failed to get boot 0 version
Boot 0 hash: failed to get boot 0 hash
Boot Loader Version: failed to get boot loader version
Boot Loader Hash: failed to get boot loader hash
OS Version: 17.15.01
OS Hashes: failed to get os measure
PCR: failed to get PCR data
"""
VIRTUAL_AUTH = """\
Switch 1: 
    Mainboard Authentication:     Not Available

"""
VIRTUAL_AUTHENTICITY = "The process for the command is not responding or is otherwise unavailable\n"

# A physical Catalyst 9200CX (C9200CX-12P-2X2G, IOS-XE 26.02.01) on the same sandbox, trimmed.
PHYSICAL_INTEGRITY = """\
Platform: C9200CX-12P-2X2G
Boot 0 Version: ML.v0
Boot 0 Hash: 5F336AA8E411C443FBC0953453D342280D73B5B7973763630D1A6B67F8007D40
Boot Loader Version: System Bootstrap, Version 26.1.2r [FC1], RELEASE SOFTWARE (P) 
Boot Loader Hash: 90071CD6DCB93739F1BA3AA55AB95D8221CE4D36C6CDD5E0685A01EA6F1DC6A2
OS Version: 26.02.01
OS Hashes:
cat9k_lite-rpboot.26.02.01.SPA.pkg: A55068E63E96DEBDBE6B0C2C59DBE20C27F68E94B6EA72D049B30E3AB027204C
PCR0: 900CEDD2B09035C90B5EAA29E405E1F76833921FC4E5B6D3855F42AA2B95EF2B
PCR8: 5ED9A53E51E700C3AE93292D6E842423AA64C7B6E9B82DBB79AA9F2FE6827FC6
"""
PHYSICAL_AUTH = "Switch 1: \n    Mainboard Authentication:     Passed\n\n"
PHYSICAL_AUTHENTICITY = """\
PACKAGE cat9k_lite-rpbase.26.02.01.SPA.pkg
--------------------------------------------
Image type                    : Production
    Signer Information
        Common Name           : CiscoSystems
        Organization Unit     : IOS-XE
        Organization Name     : CiscoSystems
    Certificate Serial Number : 6AB2DF05
    Hash Algorithm            : SHA512
    Signature Algorithm       : 2048-bit RSA
    Key Version               : A
"""

INFO = PlatformInfo(vendor="cisco", os_name="IOS-XE", os_version="17.15.01", model="C9KV-UADP-8P")


def _collector(monkeypatch: pytest.MonkeyPatch, outputs: dict[str, str]) -> CiscoCollector:
    for command, text in outputs.items():
        monkeypatch.setitem(samples.MOCK_OUTPUTS, command, text)
    return CiscoCollector("192.0.2.1", CREDS, mock=True)


def test_parse_platform_integrity() -> None:
    assert parse_platform_integrity(VIRTUAL_INTEGRITY) is False
    assert parse_platform_integrity(PHYSICAL_INTEGRITY) is True
    assert parse_platform_integrity("") is None
    assert parse_platform_integrity("something else entirely") is None


def _stack(*values: str) -> str:
    return "".join(
        f"Switch {i}:\n    Mainboard Authentication:     {v}\n" for i, v in enumerate(values, 1)
    )


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        (VIRTUAL_AUTH, False),
        (PHYSICAL_AUTH, True),
        (_stack("Passed", "Passed"), True),
        (_stack("Passed", "Not Available"), False),
        (_stack("Passed", "Failed"), None),
        ("Mainboard Authentication: Something New", None),
        ("", None),
    ],
)
def test_parse_hardware_authentication(output: str, expected: bool | None) -> None:
    assert parse_hardware_authentication(output) is expected


def test_virtual_platform_has_no_secure_boot_or_trust_anchor(
    monkeypatch: pytest.MonkeyPatch, gate_for: GateFactory
) -> None:
    collector = _collector(
        monkeypatch,
        {
            "show platform integrity": VIRTUAL_INTEGRITY,
            "show platform hardware authentication status": VIRTUAL_AUTH,
            "show software authenticity running": VIRTUAL_AUTHENTICITY,
        },
    )
    with collector:
        boot = collector.get_boot_integrity()
    assert boot.trust_anchor_present is False
    assert boot.secure_boot_enabled is False
    # The device could not say anything about the image, so that stays unknown.
    assert boot.image_signed is None and boot.image_signature_valid is None
    text = " ".join(boot.notes)
    assert "'Not Available'" in text and "no boot measurements" in text
    assert "reported 'show software authenticity running' unavailable" in text

    result = evaluate_platform(boot, INFO, gate_for(model="C9KV-UADP-8P"))
    status = {f.protocol: f.pqc_status for f in result.findings}
    assert status == {
        "secure_boot": PQCStatus.VULNERABLE,
        "trust_anchor": PQCStatus.VULNERABLE,
        "image_signing": PQCStatus.UNKNOWN,
    }


def test_passed_anchor_and_measurements_read_as_secure_boot_present(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    collector = _collector(
        monkeypatch,
        {
            "show platform integrity": PHYSICAL_INTEGRITY,
            "show platform hardware authentication status": PHYSICAL_AUTH,
        },
    )
    with collector:
        boot = collector.get_boot_integrity()
    assert boot.trust_anchor_present is True
    assert boot.secure_boot_enabled is True
    assert boot.image_signed is True  # from the existing authenticity sample
    assert any("Secure Boot is read as present" in n for n in boot.notes)


def test_measurements_without_a_passed_anchor_stay_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    collector = _collector(
        monkeypatch,
        {
            "show platform integrity": PHYSICAL_INTEGRITY,
            "show platform hardware authentication status": VIRTUAL_AUTH,
        },
    )
    with collector:
        boot = collector.get_boot_integrity()
    assert boot.trust_anchor_present is False
    assert boot.secure_boot_enabled is None
    assert any("trust anchor did not pass" in n for n in boot.notes)


def test_physical_catalyst_9200cx_output(monkeypatch: pytest.MonkeyPatch) -> None:
    collector = _collector(
        monkeypatch,
        {
            "show platform integrity": PHYSICAL_INTEGRITY,
            "show platform hardware authentication status": PHYSICAL_AUTH,
            "show software authenticity running": PHYSICAL_AUTHENTICITY,
        },
    )
    with collector:
        boot = collector.get_boot_integrity()
    assert boot.trust_anchor_present is True
    assert boot.secure_boot_enabled is True
    assert (boot.image_signed, boot.signature_algorithm, boot.hash_algorithm) == (
        True,
        "2048-bit RSA",
        "SHA512",
    )
    assert boot.signer == "CiscoSystems"
    assert boot.image_signature_valid is None


def test_measurements_missing_alone_do_not_prove_secure_boot_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    collector = _collector(
        monkeypatch,
        {
            "show platform integrity": VIRTUAL_INTEGRITY,
            "show platform hardware authentication status": PHYSICAL_AUTH,
        },
    )
    with collector:
        boot = collector.get_boot_integrity()
    assert boot.trust_anchor_present is True
    assert boot.secure_boot_enabled is None


def test_commands_the_device_rejects_are_noted_not_fatal() -> None:
    with CiscoCollector("192.0.2.1", CREDS, mock=True) as collector:
        boot = collector.get_boot_integrity()  # the mock does not know the new commands
    assert boot.trust_anchor_present is None and boot.secure_boot_enabled is None
    text = " ".join(boot.notes)
    assert "'show platform integrity' is not supported" in text
    assert "'show platform hardware authentication status' is not supported" in text


def test_the_new_commands_are_allowlisted_exactly() -> None:
    ensure_read_only("show platform integrity")
    ensure_read_only("show platform hardware authentication status")
    for command in ("show platform integrity detail", "show platform", "reload"):
        with pytest.raises(CommandNotAllowedError):
            ensure_read_only(command)
