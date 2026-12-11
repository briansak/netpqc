"""POST /scan -> background evaluation -> GET /scans, on a temporary SQLite database.

TestClient runs BackgroundTasks before the request call returns, so results
are in the database by the time the test looks.
"""

from typing import Any

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import func, select

from netpqc import runner
from netpqc.api.schemas import MAX_HOSTS_PER_SCAN, ScanRequest
from netpqc.collectors.base import CryptoConfig
from netpqc.db import session as db_session
from netpqc.db.models import Base, Finding, Host, Scan, ScanHost
from netpqc.evaluators import SEVERITY_BY_STATUS, HostSnapshot, build_host_snapshot
from netpqc.runner import MockSnapshotSource


def _post(client: TestClient, **body: Any) -> dict[str, Any]:
    response = client.post("/scan", json=body)
    assert response.status_code == 202, response.text
    result: dict[str, Any] = response.json()
    return result


def _get(client: TestClient, scan_id: int) -> dict[str, Any]:
    response = client.get(f"/scans/{scan_id}")
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


def test_post_creates_scan_and_host_rows(client: TestClient) -> None:
    # /30 has two usable hosts; 192.0.2.1 repeats one of them and is deduplicated.
    body = _post(client, targets=["192.0.2.0/30", "192.0.2.1", "198.51.100.7"])
    assert body["status"] == "pending"
    assert body["host_count"] == 3

    with db_session.new_session() as db:
        assert db.scalar(select(func.count()).select_from(Host)) == 3
        scan = db.get(Scan, body["scan_id"])
        assert scan is not None
        assert [sh.host.address for sh in scan.scan_hosts] == [
            "192.0.2.1",
            "192.0.2.2",
            "198.51.100.7",
        ]


def test_background_task_completes_and_populates_findings(client: TestClient) -> None:
    scan_id = _post(client, targets=["192.0.2.10"])["scan_id"]
    detail = _get(client, scan_id)

    assert detail["status"] == "completed"
    assert detail["started_at"] and detail["finished_at"]
    (host,) = detail["hosts"]
    # Host row updated from the mock collector's show version.
    assert (host["hostname"], host["model"], host["os_version"]) == (
        "core-sw1",
        "C9300-48P",
        "17.03.04",
    )
    # 17.03.04 is below the PQC floors and TLS/IPsec are not collected: all unknown.
    assert host["transport_status"] == "unknown"
    assert host["platform_status"] == "unknown"
    assert {f["protocol"] for f in host["findings"]} == {"ssh", "platform", "tls", "ipsec"}
    assert host["error"] is None


def test_stored_findings_have_derived_severity(client: TestClient) -> None:
    scan_id = _post(client, targets=["192.0.2.10", "192.0.2.11"])["scan_id"]
    with db_session.new_session() as db:
        findings = db.scalars(select(Finding).where(Finding.scan_id == scan_id)).all()
        assert findings
        for finding in findings:
            assert finding.severity is SEVERITY_BY_STATUS[finding.pqc_status]
            assert finding.scan_host.scan_id == scan_id


def test_snapshot_json_is_stored_and_round_trips(client: TestClient) -> None:
    scan_id = _post(client, targets=["192.0.2.10"])["scan_id"]
    with db_session.new_session() as db:
        scan_host = db.scalars(select(ScanHost).where(ScanHost.scan_id == scan_id)).one()
        assert scan_host.snapshot is not None
        snapshot = HostSnapshot.model_validate(scan_host.snapshot)
    assert snapshot.platform.hostname == "core-sw1"
    assert snapshot.tls_collected is False
    assert snapshot.crypto is not None and snapshot.crypto.ssh is not None
    assert snapshot.crypto.ssh.host_key_bits == 2048


class _FlakySource:
    """Fails for one address, mock output for the rest."""

    def __init__(self, bad_address: str) -> None:
        self.bad_address = bad_address
        self._mock = MockSnapshotSource()

    def collect(self, address: str, vendor: str | None) -> HostSnapshot:
        if address == self.bad_address:
            raise RuntimeError("simulated collector crash")
        return self._mock.collect(address, vendor)


def test_host_failure_becomes_unknown_findings_not_scan_failure(client: TestClient) -> None:
    client.app.state.snapshot_source = _FlakySource("192.0.2.2")  # type: ignore[attr-defined]
    scan_id = _post(client, targets=["192.0.2.1", "192.0.2.2"])["scan_id"]
    detail = _get(client, scan_id)

    assert detail["status"] == "completed"
    good, bad = detail["hosts"]
    assert good["error"] is None and good["findings"]
    assert "RuntimeError: simulated collector crash" in bad["error"]
    assert [f["title"] for f in bad["findings"]] == ["Host could not be evaluated"] * 2
    assert {f["category"] for f in bad["findings"]} == {"transport", "platform"}
    assert all(f["pqc_status"] == "unknown" and f["severity"] == "medium" for f in bad["findings"])
    assert (bad["transport_status"], bad["platform_status"]) == ("unknown", "unknown")


def test_unexpected_error_marks_scan_failed(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("database went away")

    monkeypatch.setattr(runner, "_process_host", boom)
    detail = _get(client, _post(client, targets=["192.0.2.1"])["scan_id"])
    assert detail["status"] == "failed"
    assert "database went away" in detail["error"]
    assert detail["finished_at"] is not None


def test_collected_but_empty_tls_is_reported_as_none_configured(client: TestClient) -> None:
    class CollectedSource:
        def collect(self, address: str, vendor: str | None) -> HostSnapshot:
            base = MockSnapshotSource().collect(address, vendor)
            assert base.crypto is not None
            crypto = CryptoConfig(ssh=base.crypto.ssh, tls_collected=True, ipsec_collected=True)
            platform = base.platform.model_copy(update={"os_version": "17.15.01"})
            return build_host_snapshot(platform, crypto, base.boot)

    client.app.state.snapshot_source = CollectedSource()  # type: ignore[attr-defined]
    (host,) = _get(client, _post(client, targets=["192.0.2.1"])["scan_id"])["hosts"]
    titles = {f["protocol"]: f["title"] for f in host["findings"] if f["protocol"] != "ssh"}
    assert titles["tls"] == "No TLS endpoints configured"
    assert titles["ipsec"] == "No IPsec policies configured"


def test_list_scans_newest_first_with_paging(client: TestClient) -> None:
    first = _post(client, targets=["192.0.2.1"])["scan_id"]
    second = _post(client, targets=["192.0.2.2", "192.0.2.3"])["scan_id"]

    scans = client.get("/scans").json()
    assert [s["id"] for s in scans] == [second, first]
    assert [s["host_count"] for s in scans] == [2, 1]
    assert all(s["status"] == "completed" for s in scans)

    page = client.get("/scans", params={"limit": 1, "offset": 1}).json()
    assert [s["id"] for s in page] == [first]
    assert client.get("/scans", params={"limit": 0}).status_code == 422


def test_get_missing_scan_is_404(client: TestClient) -> None:
    assert client.get("/scans/9999").status_code == 404


def test_hosts_are_reused_across_scans(client: TestClient) -> None:
    first = _post(client, targets=["192.0.2.1"])["scan_id"]
    second = _post(client, targets=["192.0.2.1"])["scan_id"]
    with db_session.new_session() as db:
        assert db.scalar(select(func.count()).select_from(Host)) == 1
        assert db.scalar(select(func.count()).select_from(ScanHost)) == 2
    assert _get(client, first)["hosts"][0]["findings"]
    assert _get(client, second)["hosts"][0]["findings"]


def test_vendor_hints(client: TestClient) -> None:
    body = _post(
        client,
        targets=["192.0.2.1", "198.51.100.1"],
        vendor_hints={"192.0.2.0/24": "Cisco"},
    )
    hosts = _get(client, body["scan_id"])["hosts"]
    assert [h["vendor_hint"] for h in hosts] == ["cisco", None]

    bad_vendor = {"targets": ["192.0.2.1"], "vendor_hints": {"192.0.2.1": "juniper"}}
    assert client.post("/scan", json=bad_vendor).status_code == 422
    bad_key = {"targets": ["192.0.2.1"], "vendor_hints": {"nope": "cisco"}}
    assert client.post("/scan", json=bad_key).status_code == 422


def test_most_specific_vendor_hint_wins() -> None:
    request = ScanRequest(
        targets=["10.0.0.5"],
        vendor_hints={"10.0.0.0/8": "cisco", "10.0.0.5": "cisco"},
    )
    assert request.vendor_hints == {"10.0.0.0/8": "cisco", "10.0.0.5/32": "cisco"}
    assert request.vendor_hint_for("10.0.0.5") == "cisco"
    assert request.vendor_hint_for("192.0.2.1") is None


def test_host_limit(client: TestClient) -> None:
    assert len(ScanRequest(targets=["10.0.0.0/22"]).addresses()) == 1022 <= MAX_HOSTS_PER_SCAN
    with pytest.raises(ValidationError, match="more than"):
        ScanRequest(targets=["10.0.0.0/21"])
    response = client.post("/scan", json={"targets": ["10.0.0.0/8"]})
    assert response.status_code == 422


def test_migrations_match_models(client: TestClient) -> None:
    # The client fixture ran "alembic upgrade head" on startup.
    with db_session.get_engine().connect() as connection:
        diff = compare_metadata(MigrationContext.configure(connection), Base.metadata)
    assert diff == []


def test_run_scan_on_missing_scan_is_a_no_op(client: TestClient) -> None:
    runner.run_scan(
        424242,
        session_factory=db_session.new_session,
        registry=client.app.state.rules,  # type: ignore[attr-defined]
        source=MockSnapshotSource(),
    )
    with db_session.new_session() as db:
        assert db.scalar(select(func.count()).select_from(Scan)) == 0
