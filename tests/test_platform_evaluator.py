from collections.abc import Callable
from pathlib import Path

from netpqc.collectors import CiscoCollector, DeviceCredentials
from netpqc.collectors.base import BootIntegrity, PlatformInfo
from netpqc.db.models import PQCStatus, Severity
from netpqc.evaluators import GateResult, apply_gates, evaluate_platform
from netpqc.rules import RulesLoader

INFO = PlatformInfo(vendor="cisco", os_name="IOS-XE", os_version="17.15.01", model="C9300-48P")
ALL_GOOD = BootIntegrity(
    secure_boot_enabled=True, trust_anchor_present=True, image_signature_valid=True
)

GateFactory = Callable[..., GateResult]  # fixture from conftest.py


def test_all_required_facts_true_is_ready(gate_for: GateFactory) -> None:
    result = evaluate_platform(ALL_GOOD, INFO, gate_for())
    assert result.status is PQCStatus.READY
    assert {f.protocol for f in result.findings} == {"secure_boot", "trust_anchor", "image_signing"}
    assert all(f.severity is Severity.INFO for f in result.findings)


def test_cisco_mock_boot_is_unknown_not_ready(gate_for: GateFactory) -> None:
    creds = DeviceCredentials(username="u", password="p")
    with CiscoCollector("192.0.2.1", creds, mock=True) as collector:
        boot = collector.get_boot_integrity()
    assert boot.image_signed is True  # signature present, but validity unknown

    result = evaluate_platform(boot, INFO, gate_for())
    assert result.status is PQCStatus.UNKNOWN
    assert len(result.findings) == 3
    for finding in result.findings:
        assert finding.pqc_status is PQCStatus.UNKNOWN
        assert finding.severity is Severity.MEDIUM
        assert "needs real device sample" in finding.description
        assert finding.description.startswith("Could not determine")


def test_required_fact_false_is_vulnerable(gate_for: GateFactory) -> None:
    boot = ALL_GOOD.model_copy(update={"secure_boot_enabled": False})
    result = evaluate_platform(boot, INFO, gate_for())
    assert result.status is PQCStatus.VULNERABLE
    secure_boot = next(f for f in result.findings if f.protocol == "secure_boot")
    assert secure_boot.severity is Severity.HIGH
    assert secure_boot.recommendation == "Enable Secure Boot."


def test_one_unknown_fact_prevents_ready(gate_for: GateFactory) -> None:
    boot = ALL_GOOD.model_copy(update={"trust_anchor_present": None})
    assert evaluate_platform(boot, INFO, gate_for()).status is PQCStatus.UNKNOWN


def test_boot_not_collected_is_unknown(gate_for: GateFactory) -> None:
    result = evaluate_platform(None, INFO, gate_for())
    assert result.status is PQCStatus.UNKNOWN
    assert all(f.pqc_status is PQCStatus.UNKNOWN for f in result.findings)


def test_gated_platform_is_skipped(gate_for: GateFactory) -> None:
    old = evaluate_platform(ALL_GOOD, INFO, gate_for(version="17.03.04"))
    assert (old.status, old.findings) == (PQCStatus.UNKNOWN, [])

    refresh = evaluate_platform(ALL_GOOD, INFO, gate_for(model="ISR4321"))
    assert (refresh.status, refresh.findings) == (PQCStatus.VULNERABLE, [])


def test_missing_version_message_comes_from_gate(gate_for: GateFactory) -> None:
    gate = gate_for(version=None)
    platform_gate = next(f for f in gate.findings if f.protocol == "platform")
    assert "OS version is unknown" in platform_gate.description
    assert evaluate_platform(ALL_GOOD, INFO, gate).findings == []


def test_no_requirements_is_unknown(tmp_path: Path) -> None:
    (tmp_path / "cisco.yaml").write_text(
        "schema_version: 1\n"
        "platforms:\n"
        "  - name: X\n"
        "    os_family: x\n"
        "    match: {os_regex: 'IOS-XE'}\n"
        "    platform: {min_version_for_pqc: '1.0'}\n"
        "    transport: {ssh: {min_version_for_pqc: '1.0'}}\n"
    )
    gate = apply_gates(INFO, RulesLoader(tmp_path).load_all())
    result = evaluate_platform(ALL_GOOD, INFO, gate)
    assert result.status is PQCStatus.UNKNOWN
    assert result.findings[0].title == "No platform requirements defined"
