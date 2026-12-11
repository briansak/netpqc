"""End-to-end evaluation of mock devices through evaluate_host."""

from netpqc.collectors import CiscoCollector, DeviceCredentials
from netpqc.collectors.base import PlatformInfo
from netpqc.db.models import PQCStatus
from netpqc.evaluators import SEVERITY_BY_STATUS, FindingDraft, HostSnapshot, evaluate_host
from netpqc.rules import RulesRegistry

CREDS = DeviceCredentials(username="u", password="p")


def _mock_snapshot(**platform_overrides: str) -> HostSnapshot:
    with CiscoCollector("192.0.2.1", CREDS, mock=True) as collector:
        info = collector.get_platform_info().model_copy(update=platform_overrides)
        return HostSnapshot(
            platform=info,
            crypto=collector.get_crypto_config(),
            boot=collector.get_boot_integrity(),
        )


def _assert_severity_derived(findings: list[FindingDraft]) -> None:
    for finding in findings:
        assert finding.severity is SEVERITY_BY_STATUS[finding.pqc_status]


def test_mock_cisco_old_release(registry: RulesRegistry) -> None:
    # 17.03.04 is below both PQC floors: SSH and platform are gated to unknown.
    findings = evaluate_host(_mock_snapshot(), registry)
    by_protocol = {f.protocol: f for f in findings}
    assert set(by_protocol) == {"platform", "ssh", "tls", "ipsec"}
    assert all(f.pqc_status is PQCStatus.UNKNOWN for f in findings)
    assert by_protocol["tls"].title == "No TLS endpoints collected"
    _assert_severity_derived(findings)


def test_mock_cisco_current_release(registry: RulesRegistry) -> None:
    findings = evaluate_host(_mock_snapshot(os_version="17.15.01"), registry)
    ssh = [f for f in findings if f.protocol == "ssh"]
    # Only diffie-hellman-group14-sha1 is offered: summary plus per-algorithm finding.
    assert [f.pqc_status for f in ssh] == [PQCStatus.VULNERABLE, PQCStatus.VULNERABLE]
    # The collector now reads a 2048-bit host key, so there is no host key finding.
    assert not any("host key" in f.title for f in ssh)
    platform = [f for f in findings if f.category.value == "platform"]
    assert {f.protocol for f in platform} == {"secure_boot", "trust_anchor", "image_signing"}
    assert all(f.pqc_status is PQCStatus.UNKNOWN for f in platform)
    assert not any(f.pqc_status is PQCStatus.READY for f in findings)
    _assert_severity_derived(findings)


def test_no_rules_returns_only_gate_findings(registry: RulesRegistry) -> None:
    snapshot = HostSnapshot(platform=PlatformInfo(vendor="hpe", os_name="Comware"))
    findings = evaluate_host(snapshot, registry)
    assert [f.title for f in findings] == ["No rules matched", "No rules matched"]


def test_hardware_refresh_returns_only_gate_findings(registry: RulesRegistry) -> None:
    findings = evaluate_host(_mock_snapshot(model="ISR4321/K9", os_version="17.15.01"), registry)
    assert len(findings) == 2
    assert all(f.recommendation == "hardware refresh required" for f in findings)


def test_nothing_collected_is_all_unknown(registry: RulesRegistry) -> None:
    info = PlatformInfo(vendor="cisco", os_name="IOS-XE", os_version="17.15.01", model="C9300")
    findings = evaluate_host(HostSnapshot(platform=info), registry)
    assert findings
    assert all(f.pqc_status is PQCStatus.UNKNOWN for f in findings)


def test_default_registry_is_packaged_rules() -> None:
    findings = evaluate_host(_mock_snapshot())
    assert findings
