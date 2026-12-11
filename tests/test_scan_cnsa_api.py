"""POST /scan with discovery methods, LLDP crawl, eval_standard; report fields; CLI."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from fastapi.testclient import TestClient
from sqlalchemy import inspect

from netpqc.cli import main
from netpqc.collectors.base import Neighbor
from netpqc.core.observations import SshProbeResult
from netpqc.db import session as db_session
from netpqc.discovery.methods import HostTarget
from netpqc.evaluators import HostSnapshot
from netpqc.runner import HostResult, MockSnapshotSource

CRAWL = ["ssh", "lldp_crawl"]
# Neighbors each fake device reports: a chain 10.0.0.1 -> .2 -> .3 -> .4, plus noise.
TOPOLOGY = {
    "10.0.0.1": ["10.0.0.2", "10.0.5.5", "10.99.0.1"],
    "10.0.0.2": ["10.0.0.3", "10.0.0.1"],
    "10.0.0.3": ["10.0.0.4"],
}


class TopologySource:
    """Mock Cisco output with the neighbors from TOPOLOGY; records each wave."""

    mode = "test"

    def __init__(self) -> None:
        self.waves: list[list[HostTarget]] = []
        self.mock = MockSnapshotSource()

    def collect(self, address: str, vendor: str | None) -> HostSnapshot:
        snapshot = self.mock.collect(address, vendor)
        neighbors = [
            Neighbor(protocol="lldp", device_id=f"sw-{n}", address=n, platform="cisco C9300")
            for n in TOPOLOGY.get(address, [])
        ]
        probe = SshProbeResult(banner="SSH-2.0-Cisco-1.25", kex_algorithms=["ecdh-sha2-nistp384"])
        return snapshot.model_copy(update={"neighbors": neighbors, "ssh_probe": probe})

    def collect_targets(self, targets: Sequence[HostTarget]) -> dict[str, HostResult]:
        self.waves.append(list(targets))
        return {t.address: self.collect(t.address, t.vendor) for t in targets}


def _post(client: TestClient, **body: Any) -> dict[str, Any]:
    response = client.post("/scan", json=body)
    assert response.status_code == 202, response.text
    result: dict[str, Any] = response.json()
    return result


def _scan(client: TestClient, scan_id: int) -> dict[str, Any]:
    result: dict[str, Any] = client.get(f"/scans/{scan_id}").json()
    return result


@pytest.mark.parametrize(
    "body",
    [
        {"targets": ["10.0.0.1"], "discovery_methods": ["telnet"]},
        {"targets": ["10.0.0.1"], "discovery_methods": []},
        {"targets": ["10.0.0.1"], "lldp_max_depth": 1},  # no lldp_crawl
        {"targets": ["10.0.0.1"], "discovery_methods": ["ssh", "lldp_crawl"]},  # unbounded
        {"targets": ["10.0.0.0/24"], "discovery_methods": ["tls_probe", "lldp_crawl"]},
        {"targets": ["10.0.0.0/24"], "discovery_methods": CRAWL, "lldp_max_depth": 4},
        {"targets": ["10.0.0.0/24"], "discovery_methods": CRAWL, "lldp_max_depth": 0},
        {"targets": ["10.0.0.1"], "discovery_methods": ["ssh", "lldp_crawl"],
         "crawl_allowlist": ["10.0.0.0/8"]},  # too large
        {"targets": ["10.0.0.1"], "eval_standard": "FIPS_140"},
        {"targets": ["single-label"]},
        {"targets": [{"target": "10.0.0.1", "vendor": "juniper"}]},
        {"targets": [{"target": "10.0.0.1", "extra": True}]},
    ],
)  # fmt: skip
def test_invalid_requests(client: TestClient, body: dict[str, Any]) -> None:
    assert client.post("/scan", json=body).status_code == 422


def test_per_target_plans_and_hostnames(client: TestClient) -> None:
    body = _post(
        client,
        targets=[
            "10.0.0.1",
            "Example.Internal",
            {"target": "10.0.0.8/31", "vendor": "cisco", "discovery_methods": ["tls_probe"]},
        ],
        discovery_methods=["ssh", "ssh_probe"],
        eval_standard="CNSA_2_0",
    )
    assert body["targets"] == ["10.0.0.1/32", "example.internal", "10.0.0.8/31"]
    assert body["host_count"] == 4
    scan = _scan(client, body["scan_id"])
    assert scan["discovery_methods"] == ["ssh", "ssh_probe"]
    assert scan["eval_standard"] == "CNSA_2_0"
    plans = {h["address"]: (h["vendor_hint"], h["discovery_methods"]) for h in scan["hosts"]}
    assert plans == {
        "10.0.0.1": (None, None),  # scan default
        "example.internal": (None, None),
        "10.0.0.8": ("cisco", ["tls_probe"]),
        "10.0.0.9": ("cisco", ["tls_probe"]),
    }


def test_matrix_findings_only_with_eval_standard(client: TestClient) -> None:
    default = _scan(client, _post(client, targets=["192.0.2.1"])["scan_id"])
    (host,) = default["hosts"]
    assert host["cnsa_status"] == "EXPOSED_NON_APPROVED"  # always stored
    assert host["matrix"]["standard"] == "CNSA_2_0"
    assert all(f["matrix_pillar"] is None for f in host["findings"])

    scan = _scan(client, _post(client, targets=["192.0.2.1"], eval_standard="NIST_PQC")["scan_id"])
    (host,) = scan["hosts"]
    by_pillar = {f["matrix_pillar"]: f for f in host["findings"] if f["matrix_pillar"]}
    assert set(by_pillar) == {"cnsa_approval", "ssh_kex", "https_kex", "host_key", "cert_key"}
    assert "(NIST PQC)" in by_pillar["ssh_kex"]["title"]
    assert by_pillar["ssh_kex"]["source"] == "mock"
    # Gated pillars are computed from the rules-based findings only.
    assert host["transport_status"] == default["hosts"][0]["transport_status"]
    rules = [f for f in host["findings"] if not f["matrix_pillar"]]
    assert rules and all(f["source"] == "mock" for f in rules)


def test_lldp_crawl_follows_allowlisted_neighbors(client: TestClient) -> None:
    source = TopologySource()
    client.app.state.snapshot_source = source  # type: ignore[attr-defined]
    body = _post(
        client,
        targets=["10.0.0.1"],
        discovery_methods=["ssh", "lldp_crawl"],
        crawl_allowlist=["10.0.0.0/24"],
        lldp_max_depth=2,
        eval_standard="CNSA_2_0",
    )
    assert body["host_count"] == 1
    scan = _scan(client, body["scan_id"])
    assert scan["status"] == "completed"
    hosts = {h["address"]: h for h in scan["hosts"]}
    # .4 is three hops away; 10.0.5.5 and 10.99.0.1 are outside the allowlist.
    assert set(hosts) == {"10.0.0.1", "10.0.0.2", "10.0.0.3"}
    assert (hosts["10.0.0.1"]["discovered_via"], hosts["10.0.0.1"]["depth"]) == ("seed", 0)
    assert (hosts["10.0.0.2"]["discovered_via"], hosts["10.0.0.2"]["depth"]) == ("lldp:10.0.0.1", 1)
    assert (hosts["10.0.0.3"]["discovered_via"], hosts["10.0.0.3"]["depth"]) == ("lldp:10.0.0.2", 2)
    assert hosts["10.0.0.2"]["vendor_hint"] == "cisco"
    assert hosts["10.0.0.2"]["discovery_methods"] == hosts["10.0.0.1"]["discovery_methods"]
    assert [[t.address for t in wave] for wave in source.waves] == [
        ["10.0.0.1"],
        ["10.0.0.2"],
        ["10.0.0.3"],
    ]
    assert all(h["evaluated_at"] for h in hosts.values())
    assert scan["host_count"] == 3


def test_lldp_crawl_defaults_to_cidr_targets_and_depth_one(client: TestClient) -> None:
    source = TopologySource()
    client.app.state.snapshot_source = source  # type: ignore[attr-defined]
    body = _post(client, targets=["10.0.0.0/30"], discovery_methods=["ssh", "lldp_crawl"])
    hosts = {h["address"] for h in _scan(client, body["scan_id"])["hosts"]}
    # Seeds .1 and .2; .3 (neighbor of .2) is in 10.0.0.0/30 and one hop away;
    # .4 would be two hops away and is outside the /30 anyway.
    assert hosts == {"10.0.0.1", "10.0.0.2", "10.0.0.3"}
    assert len(source.waves) == 2


def test_report_carries_matrix_fields(client: TestClient) -> None:
    client.app.state.snapshot_source = TopologySource()  # type: ignore[attr-defined]
    scan_id = _post(client, targets=["10.0.0.1"], eval_standard="CNSA_2_0")["scan_id"]

    report = client.get(f"/scans/{scan_id}/report").json()
    (host,) = report["hosts"]
    assert host["cnsa_approval_status"] == "EXPOSED_NON_APPROVED"
    assert host["matrix_pillars"]["ssh_kex"] == "LEGACY_CNSA1"  # probe wins over CLI
    assert host["ssh_kex_algorithms"] == ["ecdh-sha2-nistp384"]
    assert host["host_key_details"]
    assert host["sources"]["ssh"] == "mock"
    assert host["discovered_via"] == "seed"
    sources = {f["matrix_pillar"]: f["source"] for f in host["findings"] if f["matrix_pillar"]}
    assert sources["ssh_kex"] == "ssh_probe"
    matrix_summary = report["summary"]["matrix"]
    assert matrix_summary["cnsa_approval"]["EXPOSED_NON_APPROVED"] == 1
    assert matrix_summary["https_kex"]["UNKNOWN"] == 1

    text = client.get(f"/scans/{scan_id}/report", params={"format": "csv"}).text
    rows = list(csv.DictReader(io.StringIO(text)))
    assert {"cnsa_approval_status", "ssh_kex_status", "tls_probed_groups", "source"} <= set(rows[0])
    assert {r["cnsa_approval_status"] for r in rows} == {"EXPOSED_NON_APPROVED"}
    assert {r["ssh_kex_algorithms"] for r in rows} == {"ecdh-sha2-nistp384"}
    assert "ssh_probe" in {r["source"] for r in rows}
    assert any(r["matrix_pillar"] == "cert_key" for r in rows)


def test_migration_0003_round_trip(client: TestClient) -> None:
    config = db_session.alembic_config()
    with db_session.get_engine().begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0002")
        assert "cnsa_status" not in {
            c["name"] for c in inspect(connection).get_columns("scan_hosts")
        }
        command.upgrade(config, "head")
        assert "cnsa_status" in {c["name"] for c in inspect(connection).get_columns("scan_hosts")}


# -- CLI -----------------------------------------------------------------------------------


@pytest.fixture()
def cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv("NETPQC_DATABASE_URL", f"sqlite:///{tmp_path / 'cli.db'}")
    monkeypatch.setenv("NETPQC_USE_MOCK", "true")
    db_session.get_engine.cache_clear()
    db_session._session_factory.cache_clear()
    yield tmp_path
    db_session.get_engine.cache_clear()
    db_session._session_factory.cache_clear()


def test_cli_scan_json(cli_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["scan", "192.0.2.1", "-m", "ssh", "--eval-standard", "CNSA_2_0"])
    out, err = capsys.readouterr()
    assert code == 0
    assert "authorized" in err  # the warning is always printed
    report = json.loads(out)
    assert report["scan"]["eval_standard"] == "CNSA_2_0"
    assert report["hosts"][0]["cnsa_approval_status"] == "EXPOSED_NON_APPROVED"


def test_cli_scan_csv_from_request_file(cli_env: Path) -> None:
    request = cli_env / "scan.json"
    request.write_text(
        json.dumps({"targets": ["192.0.2.1"], "vendor_hints": {"192.0.2.0/24": "cisco"}})
    )
    output = cli_env / "report.csv"
    code = main(
        ["scan", "--request", str(request), "192.0.2.2", "--format", "csv", "-o", str(output)],
        source=TopologySource(),
    )
    assert code == 0
    rows = list(csv.DictReader(io.StringIO(output.read_text())))
    assert {r["address"] for r in rows} == {"192.0.2.1", "192.0.2.2"}


def test_cli_rejects_invalid_requests(cli_env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", "not-an-ip"]) == 2
    assert "invalid request" in capsys.readouterr().err
    assert main(["scan", "192.0.2.1", "--vendor-hint", "cisco"]) == 2
    with pytest.raises(SystemExit):
        main(["scan", "192.0.2.1", "-m", "telnet"])
