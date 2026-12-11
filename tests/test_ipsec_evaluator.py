from collections.abc import Callable

import pytest

from netpqc.collectors.base import IPsecPolicy
from netpqc.db.models import PQCStatus, Severity
from netpqc.evaluators import GateResult, evaluate_ipsec

GateFactory = Callable[..., GateResult]  # fixture from conftest.py


def _policy(
    ike: int | None = 2,
    dh: str | None = "group19",
    addke: list[str] | None = None,
    name: str = "p1",
) -> IPsecPolicy:
    return IPsecPolicy(
        name=name, ike_version=ike, dh_group=dh, additional_key_exchanges=addke or []
    )


@pytest.mark.parametrize(
    ("policy", "status", "severity"),
    [
        (_policy(dh="mlkem768"), PQCStatus.READY, Severity.INFO),
        (_policy(dh="group19", addke=["mlkem768"]), PQCStatus.HYBRID, Severity.LOW),
        (_policy(dh="group20"), PQCStatus.UPGRADABLE, Severity.MEDIUM),
        (_policy(dh="group14"), PQCStatus.VULNERABLE, Severity.HIGH),
        (_policy(ike=1, dh="group19"), PQCStatus.VULNERABLE, Severity.HIGH),
    ],
)
def test_status_levels(
    gate_for: GateFactory, policy: IPsecPolicy, status: PQCStatus, severity: Severity
) -> None:
    result = evaluate_ipsec([policy], gate_for())
    assert result.status is status
    assert result.findings[0].severity is severity


def test_ikev1_is_vulnerable_even_with_pqc_groups(gate_for: GateFactory) -> None:
    result = evaluate_ipsec([_policy(ike=1, dh="mlkem768")], gate_for())
    assert result.status is PQCStatus.VULNERABLE
    assert "IKEv2" in (result.findings[0].recommendation or "")


def test_missing_ike_version_is_unknown_not_pass(gate_for: GateFactory) -> None:
    assert evaluate_ipsec([_policy(ike=None, dh="mlkem768")], gate_for()).status is (
        PQCStatus.UNKNOWN
    )


def test_missing_groups_is_unknown(gate_for: GateFactory) -> None:
    assert evaluate_ipsec([_policy(dh=None)], gate_for()).status is PQCStatus.UNKNOWN


@pytest.mark.parametrize("name", ["19", "Group 19", "GROUP19"])
def test_group_names_are_normalized(gate_for: GateFactory, name: str) -> None:
    assert evaluate_ipsec([_policy(dh=name)], gate_for()).status is PQCStatus.UPGRADABLE


def test_pqc_names_are_normalized(gate_for: GateFactory) -> None:
    assert evaluate_ipsec([_policy(dh="ML-KEM-768")], gate_for()).status is PQCStatus.READY


@pytest.mark.parametrize("ipsec", [None, []])
def test_not_collected_is_unknown(gate_for: GateFactory, ipsec: list[IPsecPolicy] | None) -> None:
    result = evaluate_ipsec(ipsec, gate_for())
    assert result.status is PQCStatus.UNKNOWN
    assert result.findings[0].title == "No IPsec policies collected"


def test_one_finding_per_policy(gate_for: GateFactory) -> None:
    policies = [_policy(name="a", dh="mlkem768"), _policy(name="b", dh="group20")]
    result = evaluate_ipsec(policies, gate_for())
    assert [f.title for f in result.findings] == [
        "IPsec policy a: ready",
        "IPsec policy b: upgradable",
    ]
    assert result.status is PQCStatus.UPGRADABLE


def test_classic_ios_has_no_ready_or_upgradable_groups(gate_for: GateFactory) -> None:
    gate = gate_for(version="15.9.03", os_name="IOS", model="ISR4331")
    result = evaluate_ipsec([_policy(dh="group19")], gate)
    assert result.status is PQCStatus.VULNERABLE
    assert "No PQC key exchange is defined" in (result.findings[0].recommendation or "")


def test_gated_transport_is_skipped(gate_for: GateFactory) -> None:
    result = evaluate_ipsec([_policy()], gate_for(model="ISR4321/K9"))
    assert result.status is PQCStatus.VULNERABLE
    assert result.findings == []
