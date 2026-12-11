"""Gate behavior and the status -> severity mapping."""

import pytest

from netpqc.collectors.base import PlatformInfo
from netpqc.db.models import FindingCategory, PQCStatus, Severity
from netpqc.evaluators import SEVERITY_BY_STATUS, FindingDraft, apply_gates, severity_for
from netpqc.evaluators import gates as gates_module
from netpqc.rules import RulesLoader

REGISTRY = RulesLoader().load_all()


def _info(
    os_name: str | None, version: str | None, model: str | None = "C9300-48P"
) -> PlatformInfo:
    return PlatformInfo(vendor="cisco", os_name=os_name, os_version=version, model=model)


def test_severity_mapping_is_exact() -> None:
    assert SEVERITY_BY_STATUS == {
        PQCStatus.READY: Severity.INFO,
        PQCStatus.HYBRID: Severity.LOW,
        PQCStatus.UPGRADABLE: Severity.MEDIUM,
        PQCStatus.VULNERABLE: Severity.HIGH,
        PQCStatus.UNKNOWN: Severity.MEDIUM,
    }
    assert severity_for(PQCStatus.VULNERABLE) is Severity.HIGH


def test_draft_severity_is_derived_not_chosen() -> None:
    draft = FindingDraft(
        category=FindingCategory.TRANSPORT,
        protocol="ssh",
        pqc_status=PQCStatus.HYBRID,
        title="t",
    )
    assert draft.severity is Severity.LOW
    assert draft.model_dump()["severity"] == Severity.LOW
    with pytest.raises(ValueError):
        FindingDraft(  # type: ignore[call-arg]
            category=FindingCategory.TRANSPORT,
            protocol="ssh",
            pqc_status=PQCStatus.HYBRID,
            title="t",
            severity="high",
        )


def test_no_rules_matched_gives_unknown_for_both_pillars() -> None:
    result = apply_gates(PlatformInfo(vendor="hpe", os_name="Comware"), REGISTRY)
    assert result.rules is None
    assert result.decided == {"transport": PQCStatus.UNKNOWN, "platform": PQCStatus.UNKNOWN}
    assert {f.category for f in result.findings} == set(FindingCategory)
    for finding in result.findings:
        assert finding.pqc_status is PQCStatus.UNKNOWN
        assert finding.severity is Severity.MEDIUM
        assert "no rules matched" in finding.description.lower()


def test_hardware_refresh_forces_vulnerable_high() -> None:
    result = apply_gates(_info("IOS-XE", "17.15.01", model="ISR4321/K9"), REGISTRY)
    assert result.decided == {"transport": PQCStatus.VULNERABLE, "platform": PQCStatus.VULNERABLE}
    assert len(result.findings) == 2
    for finding in result.findings:
        assert finding.pqc_status is PQCStatus.VULNERABLE
        assert finding.severity is Severity.HIGH
        assert finding.recommendation == "hardware refresh required"


def test_hardware_refresh_overrides_version_gates() -> None:
    # Old version would normally only be "unknown"; refresh model wins.
    result = apply_gates(_info("IOS-XE", "16.1.1", model="ISR4321"), REGISTRY)
    assert result.decided["platform"] is PQCStatus.VULNERABLE
    assert "ssh" not in result.decided


def test_old_version_is_unknown_for_platform_and_ssh() -> None:
    result = apply_gates(_info("IOS-XE", "17.03.04"), REGISTRY)
    assert result.decided == {"platform": PQCStatus.UNKNOWN, "ssh": PQCStatus.UNKNOWN}
    assert all(f.severity is Severity.MEDIUM for f in result.findings)


def test_version_at_floor_passes_gates() -> None:
    result = apply_gates(_info("IOS-XE", "17.15.01"), REGISTRY)
    assert result.rules is not None
    assert result.decided == {}
    assert result.findings == []


def test_unknown_version_is_not_a_pass() -> None:
    result = apply_gates(_info("IOS-XE", None), REGISTRY)
    assert result.rules is not None  # platform still matches
    assert result.decided == {"platform": PQCStatus.UNKNOWN, "ssh": PQCStatus.UNKNOWN}
    assert all("version is unknown" in f.description for f in result.findings)


def test_2960x_is_refresh_on_classic_ios() -> None:
    result = apply_gates(_info("IOS", "15.2(4)E10", model="WS-C2960X-48FPD-L"), REGISTRY)
    assert result.decided == {"transport": PQCStatus.VULNERABLE, "platform": PQCStatus.VULNERABLE}


def test_null_min_version_never_ready() -> None:
    # Classic IOS: platform.min_version_for_pqc is null -> no PQC path.
    result = apply_gates(_info("IOS", "15.2(4)E10"), REGISTRY)
    assert result.rules is not None and result.rules.os_family == "ios"
    assert result.decided["platform"] is gates_module.NO_PQC_PATH_STATUS
    assert result.decided["platform"] is not PQCStatus.READY
    platform_finding = next(f for f in result.findings if f.protocol == "platform")
    assert "No PQC path" in platform_finding.description


def test_null_min_version_can_be_made_stricter(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gates_module, "NO_PQC_PATH_STATUS", PQCStatus.VULNERABLE)
    result = apply_gates(_info("IOS", "15.9.3"), REGISTRY)
    assert result.decided["platform"] is PQCStatus.VULNERABLE
    finding = next(f for f in result.findings if f.protocol == "platform")
    assert finding.severity is Severity.HIGH


def test_an_observed_ssh_server_is_not_gated_on_its_version() -> None:
    old = _info("IOS-XE", "17.03.04")  # below the 17.15.01 SSH floor
    assert "ssh" in apply_gates(old, REGISTRY).decided
    observed = apply_gates(old, REGISTRY, ssh_observed=True)
    assert "ssh" not in observed.decided  # the probe's algorithm list decides instead
    assert "platform" in observed.decided  # firmware floors still apply
