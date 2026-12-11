from collections.abc import Callable

import pytest

from netpqc.collectors import CiscoCollector, CollectorCommandError, DeviceCredentials
from netpqc.collectors.base import BootIntegrity, CryptoConfig, PlatformInfo, TLSEndpoint
from netpqc.db.models import PQCStatus
from netpqc.evaluators import (
    GateResult,
    build_host_snapshot,
    collect_host_snapshot,
    evaluate_ipsec,
    evaluate_tls,
)

GateFactory = Callable[..., GateResult]  # fixture from conftest.py

CREDS = DeviceCredentials(username="u", password="p")
INFO = PlatformInfo(vendor="cisco", os_name="IOS-XE", os_version="17.15.01")


def test_mock_cisco_snapshot_marks_tls_and_ipsec_not_collected() -> None:
    with CiscoCollector("192.0.2.1", CREDS, mock=True) as collector:
        snapshot = collect_host_snapshot(collector)
    assert snapshot.platform.hostname == "core-sw1"
    assert snapshot.crypto is not None and snapshot.boot is not None
    assert (snapshot.tls_collected, snapshot.ipsec_collected) == (False, False)
    assert snapshot.notes == []


def test_flags_follow_collector_and_data() -> None:
    attempted = build_host_snapshot(INFO, CryptoConfig(tls_collected=True))
    assert (attempted.tls_collected, attempted.ipsec_collected) == (True, False)

    # Data present means it was collected, even if the collector forgot the flag.
    with_data = build_host_snapshot(INFO, CryptoConfig(tls=[TLSEndpoint(name="https")]))
    assert with_data.tls_collected is True

    nothing = build_host_snapshot(INFO, None)
    assert (nothing.tls_collected, nothing.ipsec_collected) == (False, False)


def test_collector_errors_become_notes(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail() -> BootIntegrity:
        raise CollectorCommandError("boot command rejected")

    with CiscoCollector("192.0.2.1", CREDS, mock=True) as collector:
        monkeypatch.setattr(collector, "get_boot_integrity", fail)
        snapshot = collect_host_snapshot(collector)
    assert snapshot.boot is None
    assert snapshot.crypto is not None
    assert snapshot.notes == ["Could not collect boot integrity: boot command rejected"]


def test_platform_errors_propagate(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail() -> PlatformInfo:
        raise CollectorCommandError("show version failed")

    with CiscoCollector("192.0.2.1", CREDS, mock=True) as collector:
        monkeypatch.setattr(collector, "get_platform_info", fail)
        with pytest.raises(CollectorCommandError):
            collect_host_snapshot(collector)


def test_empty_but_collected_vs_not_collected(gate_for: GateFactory) -> None:
    gate = gate_for()
    collected_tls = evaluate_tls([], gate, collected=True)
    assert collected_tls.status is PQCStatus.READY
    assert collected_tls.findings[0].title == "No TLS endpoints configured"
    assert evaluate_tls([], gate, collected=False).status is PQCStatus.UNKNOWN
    # None means the collector produced no list at all, whatever the flag says.
    assert evaluate_tls(None, gate, collected=True).status is PQCStatus.UNKNOWN

    collected_ipsec = evaluate_ipsec([], gate, collected=True)
    assert collected_ipsec.status is PQCStatus.READY
    assert collected_ipsec.findings[0].title == "No IPsec policies configured"
    assert evaluate_ipsec([], gate).status is PQCStatus.UNKNOWN
