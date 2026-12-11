from netpqc.collectors.base import PlatformInfo, SSHConfig
from netpqc.db.models import PQCStatus, Severity
from netpqc.evaluators import apply_gates, evaluate_ssh
from netpqc.rules import RulesLoader

REGISTRY = RulesLoader().load_all()

XE_READY_KEX = "mlkem768x25519-sha256"
XE_UPGRADABLE_KEX = "diffie-hellman-group16-sha512"
XE_VULNERABLE_KEX = "diffie-hellman-group14-sha1"


def _gate(version: str = "17.15.01", os_name: str = "IOS-XE", model: str = "C9300-48P"):  # type: ignore[no-untyped-def]
    info = PlatformInfo(vendor="cisco", os_name=os_name, os_version=version, model=model)
    return apply_gates(info, REGISTRY)


def _ssh(kex: list[str], **kwargs: object) -> SSHConfig:
    return SSHConfig(enabled=True, kex_algorithms=kex, **kwargs)


def test_all_ready_is_ready_info() -> None:
    result = evaluate_ssh(_ssh([XE_READY_KEX]), _gate())
    assert result.status is PQCStatus.READY
    assert [f.severity for f in result.findings] == [Severity.INFO]


def test_ready_plus_classical_is_hybrid_low() -> None:
    result = evaluate_ssh(_ssh([XE_READY_KEX, XE_UPGRADABLE_KEX]), _gate())
    assert result.status is PQCStatus.HYBRID
    assert result.findings[0].severity is Severity.LOW


def test_upgradable_only_is_upgradable_medium() -> None:
    result = evaluate_ssh(_ssh([XE_UPGRADABLE_KEX]), _gate())
    assert result.status is PQCStatus.UPGRADABLE
    assert result.findings[0].severity is Severity.MEDIUM
    assert XE_READY_KEX in (result.findings[0].recommendation or "")


def test_vulnerable_gets_summary_and_per_algorithm_finding() -> None:
    result = evaluate_ssh(_ssh([XE_VULNERABLE_KEX]), _gate())
    assert result.status is PQCStatus.VULNERABLE
    assert [f.severity for f in result.findings] == [Severity.HIGH, Severity.HIGH]
    assert result.findings[1].algorithm == XE_VULNERABLE_KEX


def test_mixed_upgradable_and_vulnerable_is_upgradable_but_flags_vulnerable() -> None:
    result = evaluate_ssh(_ssh([XE_UPGRADABLE_KEX, XE_VULNERABLE_KEX]), _gate())
    assert result.status is PQCStatus.UPGRADABLE
    vulnerable = [f for f in result.findings if f.pqc_status is PQCStatus.VULNERABLE]
    assert [f.algorithm for f in vulnerable] == [XE_VULNERABLE_KEX]


def test_kex_match_is_case_insensitive() -> None:
    assert evaluate_ssh(_ssh([XE_READY_KEX.upper()]), _gate()).status is PQCStatus.READY


def test_missing_data_is_unknown_never_a_pass() -> None:
    gate = _gate()
    assert evaluate_ssh(None, gate).status is PQCStatus.UNKNOWN
    empty = evaluate_ssh(_ssh([]), gate)
    assert empty.status is PQCStatus.UNKNOWN
    assert empty.findings[0].severity is Severity.MEDIUM


def test_ssh_disabled() -> None:
    result = evaluate_ssh(SSHConfig(enabled=False), _gate())
    assert result.status is PQCStatus.READY
    assert result.findings[0].title == "SSH is disabled"


def test_gated_device_is_skipped_with_gate_status() -> None:
    # Old version: SSH gate decided "unknown"; the evaluator adds no findings.
    result = evaluate_ssh(_ssh([XE_READY_KEX]), _gate(version="17.03.04"))
    assert result.status is PQCStatus.UNKNOWN
    assert result.findings == []

    # Refresh hardware: transport decided "vulnerable", which overrides.
    refresh = evaluate_ssh(_ssh([XE_READY_KEX]), _gate(model="ISR4321/K9"))
    assert refresh.status is PQCStatus.VULNERABLE
    assert refresh.findings == []


def test_classic_ios_old_version_is_gated() -> None:
    gate = _gate(version="15.2(4)E10", os_name="IOS")
    result = evaluate_ssh(_ssh(["diffie-hellman-group14-sha1"]), gate)
    assert result.status is PQCStatus.UNKNOWN


def test_classic_ios_at_floor_is_upgradable() -> None:
    gate = _gate(version="15.9.03", os_name="IOS")
    # Platform gate (null floor) decides "platform", but SSH itself is evaluable.
    assert "ssh" not in gate.decided
    result = evaluate_ssh(_ssh(["diffie-hellman-group14-sha1"]), gate)
    assert result.status is PQCStatus.UPGRADABLE


def test_rsa_host_key_floor() -> None:
    gate = _gate()
    unknown = evaluate_ssh(_ssh([XE_READY_KEX], host_key_algorithms=["ssh-rsa"]), gate)
    assert any(f.title == "RSA host key size not collected" for f in unknown.findings)

    small = evaluate_ssh(
        _ssh([XE_READY_KEX], host_key_algorithms=["ssh-rsa"], host_key_bits=1024), gate
    )
    assert any(
        f.pqc_status is PQCStatus.VULNERABLE and "minimum size" in f.title for f in small.findings
    )

    ok = evaluate_ssh(
        _ssh([XE_READY_KEX], host_key_algorithms=["ssh-rsa"], host_key_bits=3072), gate
    )
    assert len(ok.findings) == 1  # only the KEX summary

    # No RSA host key offered: the floor does not apply.
    ed = evaluate_ssh(_ssh([XE_READY_KEX], host_key_algorithms=["ssh-ed25519"]), gate)
    assert len(ed.findings) == 1
