"""GET /scans/{id}/report: fleet summary and per-host findings, JSON and CSV."""

import csv
import io
import json
from typing import Any

import pytest
from fastapi.testclient import TestClient

from netpqc.api.report import CSV_COLUMNS
from netpqc.api.schemas import NOT_EVALUATED
from netpqc.db import session as db_session
from netpqc.db.models import Host, PQCStatus, Scan, ScanHost, ScanStatus, Severity
from netpqc.evaluators import SEVERITY_BY_STATUS, HostSnapshot
from netpqc.runner import MockSnapshotSource

FORMULA_HOSTNAME = '=HYPERLINK("http://example.invalid")'


class ReportSource(MockSnapshotSource):
    """Mock data; 192.0.2.2 fails, 192.0.2.3 reports a hostile hostname."""

    def collect(self, address: str, vendor: str | None) -> HostSnapshot:
        if address == "192.0.2.2":
            raise ConnectionError("unreachable")
        snapshot = super().collect(address, vendor)
        if address == "192.0.2.3":
            platform = snapshot.platform.model_copy(update={"hostname": FORMULA_HOSTNAME})
            snapshot = snapshot.model_copy(update={"platform": platform})
        return snapshot


@pytest.fixture()
def scan_id(client: TestClient) -> int:
    client.app.state.snapshot_source = ReportSource()  # type: ignore[attr-defined]
    response = client.post("/scan", json={"targets": ["192.0.2.1", "192.0.2.2", "192.0.2.3"]})
    result: int = response.json()["scan_id"]
    return result


def _report(client: TestClient, scan_id: int) -> dict[str, Any]:
    response = client.get(f"/scans/{scan_id}/report")
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def test_json_summary_matches_stored_findings(client: TestClient, scan_id: int) -> None:
    report = _report(client, scan_id)
    detail = client.get(f"/scans/{scan_id}").json()
    assert report["scan"]["status"] == "completed"
    summary = report["summary"]
    assert (summary["host_count"], summary["hosts_evaluated"], summary["hosts_failed"]) == (3, 3, 1)

    for pillar in ("transport", "platform"):
        counts = summary["pillars"][pillar]
        findings = [f for h in detail["hosts"] for f in h["findings"] if f["category"] == pillar]
        assert sum(counts["findings_by_status"].values()) == len(findings)
        assert sum(counts["findings_by_severity"].values()) == len(findings)
        # Severity counts follow from status counts via the fixed mapping.
        for severity in Severity:
            from_status = sum(
                counts["findings_by_status"][status.value]
                for status in PQCStatus
                if SEVERITY_BY_STATUS[status] is severity
            )
            assert counts["findings_by_severity"][severity.value] == from_status
        assert set(counts["hosts_by_status"]) == {*(s.value for s in PQCStatus), NOT_EVALUATED}
        statuses = [h[f"{pillar}_status"] for h in detail["hosts"]]
        assert counts["hosts_by_status"]["unknown"] == statuses.count("unknown") >= 1
        assert sum(counts["hosts_by_status"].values()) == 3
    assert set(summary["pillars"]["transport"]["findings_by_severity"]) == {
        s.value for s in Severity
    }


def test_json_hosts_carry_evidence_and_remediation(client: TestClient, scan_id: int) -> None:
    report = _report(client, scan_id)
    detail = client.get(f"/scans/{scan_id}").json()
    for report_host, detail_host in zip(report["hosts"], detail["hosts"], strict=True):
        assert report_host["address"] == detail_host["address"]
        assert [f["remediation"] for f in report_host["findings"]] == [
            f["recommendation"] for f in detail_host["findings"]
        ]
        assert [f["evidence"] for f in report_host["findings"]] == [
            f["evidence"] for f in detail_host["findings"]
        ]
    failed = report["hosts"][1]
    assert "ConnectionError: unreachable" in failed["error"]
    assert all(f["remediation"] and f["pqc_status"] == "unknown" for f in failed["findings"])


def test_csv_has_one_row_per_finding(client: TestClient, scan_id: int) -> None:
    response = client.get(f"/scans/{scan_id}/report", params={"format": "csv"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    disposition = response.headers["content-disposition"]
    assert disposition == f'attachment; filename="netpqc-scan-{scan_id}.csv"'

    rows = list(csv.DictReader(io.StringIO(response.text)))
    assert list(rows[0]) == CSV_COLUMNS
    finding_count = sum(len(h["findings"]) for h in _report(client, scan_id)["hosts"])
    assert len(rows) == finding_count
    for row in rows:
        assert row["severity"] == SEVERITY_BY_STATUS[PQCStatus(row["pqc_status"])].value
        assert row["evidence"] == "" or isinstance(json.loads(row["evidence"]), dict)
    assert any(row["evidence"] for row in rows)
    assert any(row["remediation"] for row in rows)


def test_csv_neutralizes_spreadsheet_formulas(client: TestClient, scan_id: int) -> None:
    text = client.get(f"/scans/{scan_id}/report?format=csv").text
    hostnames = {row["hostname"] for row in csv.DictReader(io.StringIO(text))}
    assert "'" + FORMULA_HOSTNAME in hostnames
    assert FORMULA_HOSTNAME not in hostnames


def test_unevaluated_hosts_are_reported(client: TestClient) -> None:
    with db_session.new_session() as db:
        scan = Scan(targets=["198.51.100.9"], status=ScanStatus.PENDING)
        scan.scan_hosts = [ScanHost(host=Host(address="198.51.100.9"))]
        db.add(scan)
        db.commit()
        scan_id = scan.id

    report = _report(client, scan_id)
    assert report["summary"]["hosts_evaluated"] == 0
    assert report["summary"]["pillars"]["platform"]["hosts_by_status"][NOT_EVALUATED] == 1
    rows = list(csv.DictReader(io.StringIO(client.get(f"/scans/{scan_id}/report?format=csv").text)))
    assert len(rows) == 1
    assert rows[0]["address"] == "198.51.100.9"
    assert rows[0]["category"] == rows[0]["title"] == ""


def test_report_errors(client: TestClient, scan_id: int) -> None:
    assert client.get("/scans/9999/report").status_code == 404
    assert client.get(f"/scans/{scan_id}/report?format=xml").status_code == 422
