"""API key authentication (X-API-Key against NETPQC_API_KEYS)."""

from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from netpqc.api.auth import key_is_valid, load_api_keys

ClientFactory = Callable[..., TestClient]

KEY_A = "lab-key-aaaaaaaaaaaaaaaa"
KEY_B = "lab-key-bbbbbbbbbbbbbbbb"
SCAN = {"targets": ["192.0.2.10"]}


@pytest.fixture()
def secured(make_client: ClientFactory) -> TestClient:
    return make_client(NETPQC_API_KEYS=f" {KEY_A} , ,{KEY_B}")


def test_load_api_keys_parses_and_validates() -> None:
    assert load_api_keys({"NETPQC_API_KEYS": f"{KEY_A}, {KEY_B},"}) == {KEY_A, KEY_B}
    assert load_api_keys({}) == frozenset()
    assert load_api_keys({"NETPQC_API_KEYS": " , "}) == frozenset()
    with pytest.raises(ValueError, match="at least 16"):
        load_api_keys({"NETPQC_API_KEYS": f"{KEY_A},short"})


def test_key_comparison() -> None:
    keys = frozenset({KEY_A, KEY_B})
    assert key_is_valid(KEY_B, keys)
    assert not key_is_valid(None, keys)
    assert not key_is_valid(KEY_A[:-1], keys)
    assert not key_is_valid(KEY_A + "x", keys)


def test_every_scan_route_requires_a_key(secured: TestClient) -> None:
    for method, path in [
        ("POST", "/scan"),
        ("GET", "/scans"),
        ("GET", "/scans/1"),
        ("GET", "/scans/1/report"),
        ("GET", "/scans/1/report?format=csv"),
    ]:
        for headers in ({}, {"X-API-Key": "wrong-key-wrong-key"}):
            response = secured.request(method, path, json=SCAN, headers=headers)
            assert response.status_code == 401, (method, path, headers)
            assert response.headers["WWW-Authenticate"] == "X-API-Key"
            assert response.json() == {"detail": "Missing or invalid X-API-Key header"}


def test_valid_keys_are_accepted(secured: TestClient) -> None:
    created = secured.post("/scan", json=SCAN, headers={"X-API-Key": KEY_A})
    assert created.status_code == 202
    scan_id = created.json()["scan_id"]
    # Any configured key works for any route.
    for path in ["/scans", f"/scans/{scan_id}", f"/scans/{scan_id}/report"]:
        assert secured.get(path, headers={"X-API-Key": KEY_B}).status_code == 200, path


def test_health_stays_open(secured: TestClient) -> None:
    assert secured.get("/health").status_code == 200


def test_auth_disabled_without_keys(client: TestClient) -> None:
    assert client.post("/scan", json=SCAN).status_code == 202
    assert client.get("/scans").status_code == 200


def test_short_key_stops_startup(make_client: ClientFactory) -> None:
    with pytest.raises(ValueError, match="at least 16"):
        make_client(NETPQC_API_KEYS="tooshort")


def test_openapi_documents_the_scheme(secured: TestClient) -> None:
    spec = secured.get("/openapi.json").json()
    assert spec["components"]["securitySchemes"]["APIKeyHeader"] == {
        "type": "apiKey",
        "in": "header",
        "name": "X-API-Key",
    }
    assert "security" not in spec["paths"]["/health"]["get"]
    assert "security" in spec["paths"]["/scan"]["post"]
