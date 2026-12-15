"""Environments: merging the scans of one network into one picture.

Merge rules are tested on snapshots directly; the routes and the combined report are tested
through the API on a temporary SQLite database, with the mock collector.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from netpqc.collectors.base import Neighbor, PlatformInfo
from netpqc.db import session as db_session
from netpqc.db.models import Environment, Scan
from netpqc.environment import Observation, merge_snapshots
from netpqc.evaluators import HostSnapshot
from netpqc.runner import MockSnapshotSource

T0 = datetime(2026, 12, 1, tzinfo=UTC)


def _obs(snapshot: HostSnapshot, scan_id: int, days: int) -> Observation:
    return Observation(snapshot, scan_id, T0 + timedelta(days=days))


def _platform(vendor: str, version: str = "17.15.01") -> HostSnapshot:
    return HostSnapshot(platform=PlatformInfo(vendor=vendor, os_name="IOS-XE", os_version=version))


# -- merge rules ---------------------------------------------------------------


def test_newest_observation_wins_a_single_part() -> None:
    newer = _platform("cisco", "17.15.01")
    older = _platform("cisco", "17.03.04")
    merged = merge_snapshots([_obs(newer, 2, 5), _obs(older, 1, 1)])
    assert merged.snapshot.platform.os_version == "17.15.01"
    assert [(p.component, p.scan_id) for p in merged.parts] == [("platform", 2)]


def test_older_observation_fills_a_part_the_newest_lacks() -> None:
    newer = HostSnapshot(platform=PlatformInfo(vendor="cisco"))
    older = HostSnapshot(
        platform=PlatformInfo(vendor="cisco"),
        neighbors=[Neighbor(device_id="sw2", local_interface="Gi1/0/1")],
    )
    merged = merge_snapshots([_obs(newer, 2, 5), _obs(older, 1, 1)])
    assert [n.device_id for n in merged.snapshot.neighbors] == ["sw2"]
    assert ("neighbors", 1) in [(p.component, p.scan_id) for p in merged.parts]


def test_platform_prefers_a_scan_that_identified_the_vendor() -> None:
    unknown = HostSnapshot(platform=PlatformInfo(vendor="unknown", os_version="?"))
    identified = _platform("cisco", "17.03.04")
    merged = merge_snapshots([_obs(unknown, 2, 5), _obs(identified, 1, 1)])
    assert merged.snapshot.platform.vendor == "cisco"
    assert ("platform", 1) in [(p.component, p.scan_id) for p in merged.parts]


def test_platform_keeps_the_newest_identity_when_nobody_named_the_vendor() -> None:
    newer = HostSnapshot(platform=PlatformInfo(vendor="unknown", hostname="new"))
    older = HostSnapshot(platform=PlatformInfo(vendor="unknown", hostname="old"))
    merged = merge_snapshots([_obs(newer, 2, 5), _obs(older, 1, 1)])
    assert merged.snapshot.platform.hostname == "new"


def test_neighbors_are_the_union_with_the_newest_entry_per_key() -> None:
    newer = HostSnapshot(
        platform=PlatformInfo(vendor="cisco"),
        neighbors=[Neighbor(device_id="sw2", local_interface="Gi1/0/1", platform="new")],
    )
    older = HostSnapshot(
        platform=PlatformInfo(vendor="cisco"),
        neighbors=[
            Neighbor(device_id="sw2", local_interface="Gi1/0/1", platform="old"),
            Neighbor(device_id="ap3", local_interface="Gi1/0/2"),
        ],
    )
    merged = merge_snapshots([_obs(newer, 2, 5), _obs(older, 1, 1)])
    by_id = {n.device_id: n for n in merged.snapshot.neighbors}
    assert set(by_id) == {"sw2", "ap3"}
    assert by_id["sw2"].platform == "new"


def test_crypto_flags_travel_with_the_crypto_they_describe() -> None:
    newer = HostSnapshot(platform=PlatformInfo(vendor="cisco"), tls_collected=False)
    older = HostSnapshot(platform=PlatformInfo(vendor="cisco"), tls_collected=True)
    merged = merge_snapshots([_obs(newer, 2, 5), _obs(older, 1, 1)])
    # No scan collected crypto, so no TLS flag is carried over from the older scan either.
    assert merged.snapshot.crypto is None
    assert merged.snapshot.tls_collected is True  # any scan that queried TLS keeps it


def test_sources_keep_the_newest_provenance() -> None:
    newer = HostSnapshot(platform=PlatformInfo(vendor="cisco"), sources={"ssh": "ssh_cli"})
    older = HostSnapshot(
        platform=PlatformInfo(vendor="cisco"), sources={"ssh": "mock", "tls": "tls_probe"}
    )
    merged = merge_snapshots([_obs(newer, 2, 5), _obs(older, 1, 1)])
    assert merged.snapshot.sources == {"ssh": "ssh_cli", "tls": "tls_probe"}


def test_merge_needs_an_observation() -> None:
    with pytest.raises(ValueError):
        merge_snapshots([])


# -- routes and combined report ------------------------------------------------


class _FailingHost(MockSnapshotSource):
    """192.0.2.2 is unreachable; every other host answers like the mock."""

    def collect(self, address: str, vendor: str | None) -> Any:
        if address == "192.0.2.2":
            raise ConnectionError("unreachable")
        return super().collect(address, vendor)


def _scan(client: TestClient, targets: list[str]) -> int:
    response = client.post("/scan", json={"targets": targets})
    assert response.status_code == 202, response.text
    result: int = response.json()["scan_id"]
    return result


def _create(client: TestClient, name: str) -> int:
    response = client.post("/environments", json={"name": name})
    assert response.status_code == 201, response.text
    result: int = response.json()["id"]
    return result


def _report(client: TestClient, environment_id: int) -> dict[str, Any]:
    response = client.get(f"/environments/{environment_id}/report")
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def test_create_list_and_get(client: TestClient) -> None:
    env_id = _create(client, "Lab A")
    listed = client.get("/environments").json()
    assert [e["name"] for e in listed] == ["Lab A"]
    body = client.get(f"/environments/{env_id}").json()
    assert body["scan_ids"] == [] and body["host_count"] == 0


def test_names_are_unique_ignoring_case(client: TestClient) -> None:
    _create(client, "Campus")
    response = client.post("/environments", json={"name": "campus"})
    assert response.status_code == 409


def test_name_is_required(client: TestClient) -> None:
    assert client.post("/environments", json={"name": "   "}).status_code == 422


def test_missing_environment_is_404(client: TestClient) -> None:
    assert client.get("/environments/999").status_code == 404
    assert client.get("/environments/999/report").status_code == 404
    assert client.delete("/environments/999").status_code == 404
    assert client.put("/environments/999/scans/1").status_code == 404


def test_scans_aggregate_into_one_host_list(client: TestClient) -> None:
    client.app.state.snapshot_source = MockSnapshotSource()  # type: ignore[attr-defined]
    env_id = _create(client, "Core")
    first = _scan(client, ["192.0.2.1"])
    second = _scan(client, ["192.0.2.1", "192.0.2.3"])
    assert client.put(f"/environments/{env_id}/scans/{first}").status_code == 200
    assert client.put(f"/environments/{env_id}/scans/{second}").status_code == 200

    body = _report(client, env_id)
    assert body["scan"]["id"] == env_id
    assert body["scan"]["environment_id"] == env_id
    assert body["environment"]["scan_ids"] == [second, first]
    assert body["environment"]["host_count"] == 2
    assert body["summary"]["host_count"] == 2
    assert [s["id"] for s in body["scans"]] == [second, first]

    by_address = {h["address"]: h for h in body["hosts"]}
    shared = by_address["192.0.2.1"]
    assert shared["scan_ids"] == [second, first]
    assert shared["provenance"], "every host lists where its data came from"
    assert {p["scan_id"] for p in shared["provenance"]} == {second}
    assert all(p["age_days"] == 0 for p in shared["provenance"])
    assert by_address["192.0.2.3"]["scan_ids"] == [second]


def test_a_scan_belongs_to_one_environment(client: TestClient) -> None:
    client.app.state.snapshot_source = MockSnapshotSource()  # type: ignore[attr-defined]
    one = _create(client, "One")
    two = _create(client, "Two")
    scan_id = _scan(client, ["192.0.2.1"])
    client.put(f"/environments/{one}/scans/{scan_id}")
    client.put(f"/environments/{two}/scans/{scan_id}")
    assert client.get(f"/environments/{one}").json()["scan_ids"] == []
    assert client.get(f"/environments/{two}").json()["scan_ids"] == [scan_id]


def test_remove_scan(client: TestClient) -> None:
    client.app.state.snapshot_source = MockSnapshotSource()  # type: ignore[attr-defined]
    env_id = _create(client, "Edge")
    scan_id = _scan(client, ["192.0.2.1"])
    client.put(f"/environments/{env_id}/scans/{scan_id}")
    assert client.delete(f"/environments/{env_id}/scans/{scan_id}").status_code == 204
    assert client.delete(f"/environments/{env_id}/scans/{scan_id}").status_code == 404
    assert client.get(f"/scans/{scan_id}").json()["environment_id"] is None


def test_delete_environment_keeps_its_scans(client: TestClient) -> None:
    client.app.state.snapshot_source = MockSnapshotSource()  # type: ignore[attr-defined]
    env_id = _create(client, "Temp")
    scan_id = _scan(client, ["192.0.2.1"])
    client.put(f"/environments/{env_id}/scans/{scan_id}")
    assert client.delete(f"/environments/{env_id}").status_code == 204
    assert client.get(f"/environments/{env_id}").status_code == 404
    scan = client.get(f"/scans/{scan_id}").json()
    assert scan["environment_id"] is None
    with db_session.new_session() as db:
        assert db.scalar(select(Environment).where(Environment.id == env_id)) is None
        assert db.get(Scan, scan_id) is not None


def test_scan_can_be_started_inside_an_environment(client: TestClient) -> None:
    client.app.state.snapshot_source = MockSnapshotSource()  # type: ignore[attr-defined]
    env_id = _create(client, "Launch")
    response = client.post("/scan", json={"targets": ["192.0.2.1"], "environment_id": env_id})
    assert response.status_code == 202, response.text
    assert client.get(f"/scans/{response.json()['scan_id']}").json()["environment_id"] == env_id
    assert client.get(f"/environments/{env_id}").json()["scan_ids"] == [response.json()["scan_id"]]


def test_scan_into_missing_environment_is_404(client: TestClient) -> None:
    response = client.post("/scan", json={"targets": ["192.0.2.1"], "environment_id": 999})
    assert response.status_code == 404
    assert client.get("/scans").json() == []


def test_failed_newest_scan_falls_back_to_older_data(client: TestClient) -> None:
    client.app.state.snapshot_source = MockSnapshotSource()  # type: ignore[attr-defined]
    env_id = _create(client, "Flaky")
    good = _scan(client, ["192.0.2.2"])
    client.app.state.snapshot_source = _FailingHost()  # type: ignore[attr-defined]
    bad = _scan(client, ["192.0.2.2"])
    client.put(f"/environments/{env_id}/scans/{good}")
    client.put(f"/environments/{env_id}/scans/{bad}")

    (host,) = _report(client, env_id)["hosts"]
    assert host["scan_ids"] == [bad, good]
    # The newest scan failed, so its error is shown, and the identity and data come from
    # the older scan that reached the host.
    assert host["latest_error"] == "ConnectionError: unreachable"
    assert host["error"] is None
    assert host["model"] == "C9300-48P"
    assert {p["scan_id"] for p in host["provenance"]} == {good}


def test_empty_environment_reports_no_hosts(client: TestClient) -> None:
    env_id = _create(client, "Empty")
    body = _report(client, env_id)
    assert body["hosts"] == []
    assert body["summary"]["host_count"] == 0
    assert body["environment"]["scan_ids"] == []


# -- scan descriptions -----------------------------------------------------------


def test_scan_description_is_stored_and_listed(client: TestClient) -> None:
    client.app.state.snapshot_source = MockSnapshotSource()  # type: ignore[attr-defined]
    response = client.post(
        "/scan", json={"targets": ["192.0.2.1"], "description": "  Building 2 closets  "}
    )
    assert response.status_code == 202, response.text
    scan_id = response.json()["scan_id"]
    assert client.get(f"/scans/{scan_id}").json()["description"] == "Building 2 closets"
    assert client.get("/scans").json()[0]["description"] == "Building 2 closets"
    assert client.get(f"/scans/{scan_id}/report").json()["scan"]["description"] == (
        "Building 2 closets"
    )


def test_scan_description_defaults_to_empty(client: TestClient) -> None:
    scan_id = _scan(client, ["192.0.2.1"])
    assert client.get(f"/scans/{scan_id}").json()["description"] == ""


def test_scan_description_can_be_changed_and_cleared(client: TestClient) -> None:
    scan_id = _scan(client, ["192.0.2.1"])
    response = client.patch(f"/scans/{scan_id}", json={"description": "After the upgrade"})
    assert response.status_code == 200, response.text
    assert response.json()["description"] == "After the upgrade"
    assert client.get(f"/scans/{scan_id}").json()["description"] == "After the upgrade"
    cleared = client.patch(f"/scans/{scan_id}", json={"description": ""})
    assert cleared.json()["description"] == ""


@pytest.mark.parametrize(
    "body", [{"description": "x" * 501}, {"description": "bad\nline"}, {"other": "field"}, {}]
)
def test_scan_description_is_validated(client: TestClient, body: dict[str, Any]) -> None:
    scan_id = _scan(client, ["192.0.2.1"])
    assert client.patch(f"/scans/{scan_id}", json=body).status_code == 422


def test_scan_description_on_a_missing_scan_is_404(client: TestClient) -> None:
    assert client.patch("/scans/999", json={"description": "x"}).status_code == 404


def test_scan_request_rejects_a_bad_description(client: TestClient) -> None:
    response = client.post("/scan", json={"targets": ["192.0.2.1"], "description": "a\tb"})
    assert response.status_code == 422
    assert client.get("/scans").json() == []


def test_description_shows_in_the_scan_report_page(client: TestClient) -> None:
    client.app.state.snapshot_source = MockSnapshotSource()  # type: ignore[attr-defined]
    response = client.post(
        "/scan", json={"targets": ["192.0.2.1"], "description": "<b>Edge</b> closets"}
    )
    scan_id = response.json()["scan_id"]
    html = client.get(f"/ui/scans/{scan_id}/panel").text
    assert "&lt;b&gt;Edge&lt;/b&gt; closets" in html
    assert "<b>Edge</b>" not in html


# -- editing an environment ------------------------------------------------------


def test_environment_can_be_renamed_and_described(client: TestClient) -> None:
    env_id = _create(client, "Old name")
    response = client.patch(
        f"/environments/{env_id}", json={"name": " New name ", "description": "Notes"}
    )
    assert response.status_code == 200, response.text
    assert (response.json()["name"], response.json()["description"]) == ("New name", "Notes")
    only_description = client.patch(f"/environments/{env_id}", json={"description": ""})
    assert only_description.json()["name"] == "New name"
    assert only_description.json()["description"] == ""


def test_environment_rename_keeps_names_unique(client: TestClient) -> None:
    _create(client, "Taken")
    env_id = _create(client, "Mine")
    assert client.patch(f"/environments/{env_id}", json={"name": "taken"}).status_code == 409
    # Saving its own name again, in another case, is not a clash.
    assert client.patch(f"/environments/{env_id}", json={"name": "MINE"}).status_code == 200


def test_environment_update_is_validated(client: TestClient) -> None:
    env_id = _create(client, "Valid")
    for body in ({}, {"name": "   "}, {"name": ""}, {"description": "x" * 501}):
        assert client.patch(f"/environments/{env_id}", json=body).status_code == 422, body
    assert client.patch("/environments/999", json={"name": "x"}).status_code == 404


# -- dashboard fragments ---------------------------------------------------------


def _panel(client: TestClient, environment_id: int) -> str:
    response = client.get(f"/ui/environments/{environment_id}/panel")
    assert response.status_code == 200, response.text
    return response.text


def _manage(client: TestClient, environment_id: int) -> str:
    response = client.get(f"/ui/environments/{environment_id}/manage")
    assert response.status_code == 200, response.text
    return response.text


def test_report_view_is_only_the_report_with_a_manage_button(client: TestClient) -> None:
    client.app.state.snapshot_source = MockSnapshotSource()  # type: ignore[attr-defined]
    env_id = _create(client, "Panel")
    scan_id = _scan(client, ["192.0.2.1"])
    client.put(f"/environments/{env_id}/scans/{scan_id}")
    html = _panel(client, env_id)

    assert f'data-env-manage="{env_id}"' in html
    assert f'data-environment-id="{env_id}"' in html
    assert 'data-scan-id="' not in html, "an environment is not one scan"
    assert "data-rescan=" not in html, "hosts of an environment are read-only"
    assert f'id="e{env_id}-host-0"' in html
    assert "Where each part came from" in html
    # The list of scans lives on the management screen, not above the report.
    assert "data-env-remove" not in html and "Scans in this environment" not in html


def test_manage_screen_lists_members_and_other_scans(client: TestClient) -> None:
    client.app.state.snapshot_source = MockSnapshotSource()  # type: ignore[attr-defined]
    first = _create(client, "First")
    second = _create(client, "Second")
    member = _scan(client, ["192.0.2.1"])
    other = _scan(client, ["192.0.2.2"])
    client.put(f"/environments/{first}/scans/{member}")
    client.patch(f"/scans/{other}", json={"description": "Roof <APs>"})

    html = _manage(client, first)
    assert f'data-env-remove="{member}"' in html
    assert f'data-env-add="{first}" data-scan="{other}"' in html
    assert f'data-env-delete="{first}"' in html and f'data-env-back="{first}"' in html
    assert f'data-env-edit="{first}"' in html
    assert 'value="Roof &lt;APs&gt;"' in html, "descriptions are editable and escaped"
    assert f'data-scan-describe="{other}"' in html

    # The other environment's view says where a scan is now, and offers it for moving.
    moved = _manage(client, second)
    assert f'data-env-add="{second}" data-scan="{member}"' in moved
    assert "First" in moved and "No scans yet" in moved


def test_manage_screen_for_missing_environment_is_404(client: TestClient) -> None:
    assert client.get("/ui/environments/999/manage").status_code == 404
    assert client.get("/ui/environments/999/panel").status_code == 404


# -- exports ---------------------------------------------------------------------


def _environment_with_two_scans(client: TestClient) -> int:
    client.app.state.snapshot_source = MockSnapshotSource()  # type: ignore[attr-defined]
    env_id = _create(client, "Campus core")
    for targets in (["192.0.2.1"], ["192.0.2.2", "192.0.2.3"]):
        client.put(f"/environments/{env_id}/scans/{_scan(client, targets)}")
    return env_id


def test_environment_exports_in_every_scan_format(client: TestClient) -> None:
    env_id = _environment_with_two_scans(client)
    base = f"/environments/{env_id}/report"

    csv_response = client.get(base, params={"format": "csv"})
    assert csv_response.status_code == 200
    assert csv_response.headers["content-type"].startswith("text/csv")
    assert (
        csv_response.headers["content-disposition"]
        == f'attachment; filename="netpqc-environment-{env_id}.csv"'
    )
    lines = csv_response.text.splitlines()
    assert lines[0].split(",")[0] == "environment_id"
    assert {line.split(",")[0] for line in lines[1:]} <= {str(env_id), ""}
    assert any(line.startswith(f"{env_id},") for line in lines[1:])

    cbom = client.get(base, params={"format": "cbom"})
    assert cbom.status_code == 200
    assert cbom.headers["content-disposition"].endswith(f'netpqc-environment-{env_id}.cdx.json"')
    document = cbom.json()
    assert document["bomFormat"] == "CycloneDX"
    names = {p["name"]: p["value"] for p in document["metadata"]["properties"]}
    assert names["environment_id"] == str(env_id)
    assert "scan_id" not in names and "scan_status" not in names
    assert len(document["components"]) > 0

    html = client.get(base, params={"format": "html"})
    assert html.status_code == 200
    assert html.headers["content-type"].startswith("text/html")
    assert "Content-Security-Policy" in html.headers
    assert "<title>NetPQC — environment Campus core report</title>" in html.text
    assert "data-env-manage" not in html.text, "the offline file has no dashboard controls"
    assert "data-rescan=" not in html.text

    assert client.get(base, params={"format": "json"}).json()["environment"]["id"] == env_id


def test_environment_export_formats_are_checked(client: TestClient) -> None:
    env_id = _create(client, "Formats")
    assert client.get(f"/environments/{env_id}/report", params={"format": "xml"}).status_code == 422


def test_empty_environment_exports(client: TestClient) -> None:
    env_id = _create(client, "Empty")
    csv_text = client.get(f"/environments/{env_id}/report", params={"format": "csv"}).text
    assert csv_text.splitlines()[0].split(",")[0] == "environment_id"
    assert (
        client.get(f"/environments/{env_id}/report", params={"format": "cbom"}).status_code == 200
    )


def test_export_of_a_missing_environment_is_404(client: TestClient) -> None:
    assert client.get("/environments/999/report", params={"format": "csv"}).status_code == 404


def test_fragments_need_the_api_key(make_client: Any) -> None:
    client = make_client(NETPQC_API_KEYS="test-key-0123456789")
    assert client.get("/ui/environments/1/panel").status_code == 401
    assert client.get("/environments/1/report", params={"format": "csv"}).status_code == 401
    assert client.get("/ui/environments/1/manage").status_code == 401
    assert client.patch("/scans/1", json={"description": "x"}).status_code == 401
    assert client.patch("/environments/1", json={"name": "x"}).status_code == 401
