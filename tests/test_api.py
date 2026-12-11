from fastapi.testclient import TestClient
from sqlalchemy import select

from netpqc.db import session as db_session


def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_rules_loaded_at_startup(client: TestClient) -> None:
    assert "cisco" in client.app.state.rules.vendors  # type: ignore[attr-defined]


def test_scan_placeholder_records_pending_scan(client: TestClient) -> None:
    response = client.post("/scan", json={"targets": ["10.0.0.0/24", "192.0.2.5"]})
    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "pending"
    assert body["targets"] == ["10.0.0.0/24", "192.0.2.5/32"]

    from netpqc.db.models import Scan

    with db_session._session_factory()() as session:
        assert session.scalars(select(Scan)).one().id == body["scan_id"]


def test_scan_rejects_bad_target(client: TestClient) -> None:
    assert client.post("/scan", json={"targets": ["not-an-ip"]}).status_code == 422
    assert client.post("/scan", json={"targets": []}).status_code == 422
