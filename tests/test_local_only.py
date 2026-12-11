"""Loopback-only guard used by ``netpqc serve --no-auth``."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from conftest import ClientFactory
from netpqc.api.local_only import (
    LOCAL_ONLY_ENV,
    hostname,
    is_loopback_name,
    local_only_enabled,
    origin_matches_host,
)

LOCAL = {"host": "127.0.0.1:8000"}


@pytest.fixture()
def guarded(make_client: ClientFactory) -> TestClient:
    return make_client(**{LOCAL_ONLY_ENV: "1"})


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("127.0.0.1:8000", "127.0.0.1"),
        ("localhost", "localhost"),
        ("LocalHost:9", "localhost"),
        ("[::1]:8000", "::1"),
        ("[::1]", "::1"),
        ("::1", "::1"),
        ("evil.example:8000", "evil.example"),
        ("", ""),
    ],
)
def test_hostname(value: str, expected: str) -> None:
    assert hostname(value) == expected


@pytest.mark.parametrize(
    ("name", "loopback"),
    [
        ("localhost", True),
        ("127.0.0.1", True),
        ("127.5.5.5", True),
        ("::1", True),
        ("0.0.0.0", False),
        ("192.0.2.1", False),
        ("localhost.evil.example", False),
        ("evil.example", False),
        ("", False),
    ],
)
def test_is_loopback_name(name: str, loopback: bool) -> None:
    assert is_loopback_name(name) is loopback


@pytest.mark.parametrize(
    ("origin", "host", "same"),
    [
        ("http://127.0.0.1:8000", "127.0.0.1:8000", True),
        ("http://LOCALHOST:8000", "localhost:8000", True),
        ("http://127.0.0.1:8001", "127.0.0.1:8000", False),
        ("http://localhost:8000", "127.0.0.1:8000", False),
        ("https://evil.example", "127.0.0.1:8000", False),
        ("null", "127.0.0.1:8000", False),
        ("", "127.0.0.1:8000", False),
        ("ftp://127.0.0.1:8000", "127.0.0.1:8000", False),
    ],
)
def test_origin_matches_host(origin: str, host: str, same: bool) -> None:
    assert origin_matches_host(origin, host) is same


@pytest.mark.parametrize("raw", ["1", "true", "YES", " on "])
def test_enabled_values(raw: str) -> None:
    assert local_only_enabled({LOCAL_ONLY_ENV: raw}) is True


@pytest.mark.parametrize("raw", [None, "", "0", "false", "no"])
def test_disabled_values(raw: str | None) -> None:
    assert local_only_enabled({} if raw is None else {LOCAL_ONLY_ENV: raw}) is False


def test_loopback_requests_work_without_a_key(guarded: TestClient) -> None:
    for path in ("/", "/health", "/scans"):
        assert guarded.get(path, headers=LOCAL).status_code == 200, path
    for host in ("localhost:8000", "[::1]:8000", "127.0.0.1"):
        assert guarded.get("/scans", headers={"host": host}).status_code == 200, host


def test_same_origin_browser_requests_work(guarded: TestClient) -> None:
    headers = {**LOCAL, "origin": "http://127.0.0.1:8000"}
    assert guarded.get("/scans", headers=headers).status_code == 200
    started = guarded.post("/scan", json={"targets": ["192.0.2.1"]}, headers=headers)
    assert started.status_code == 202


@pytest.mark.parametrize("host", ["testserver", "evil.example:8000", "192.0.2.5:8000", ""])
def test_other_hosts_are_refused_dns_rebinding(guarded: TestClient, host: str) -> None:
    for path in ("/", "/health", "/scans"):
        response = guarded.get(path, headers={"host": host})
        assert response.status_code == 403, (host, path)
        assert "loopback" in response.json()["detail"]


@pytest.mark.parametrize("origin", ["https://evil.example", "null", "http://127.0.0.1:9999"])
def test_cross_origin_requests_are_refused_and_start_no_scan(
    guarded: TestClient, origin: str
) -> None:
    headers = {**LOCAL, "origin": origin}
    response = guarded.post("/scan", json={"targets": ["192.0.2.1"]}, headers=headers)
    assert response.status_code == 403 and "Cross-origin" in response.json()["detail"]
    assert guarded.get("/scans", headers=headers).status_code == 403
    assert guarded.get("/scans", headers=LOCAL).json() == []  # nothing was started


def test_the_guard_is_off_by_default(client: TestClient) -> None:
    # Authentication-free lab mode keeps working from any host and origin.
    response = client.get(
        "/scans", headers={"host": "lab.example:8000", "origin": "https://x.test"}
    )
    assert response.status_code == 200


def test_an_api_key_is_still_enforced_in_local_only_mode(make_client: ClientFactory) -> None:
    key = "k" * 24
    client = make_client(**{LOCAL_ONLY_ENV: "1", "NETPQC_API_KEYS": key})
    assert client.get("/scans", headers=LOCAL).status_code == 401
    assert client.get("/scans", headers={**LOCAL, "X-API-Key": key}).status_code == 200
    assert (
        client.get("/scans", headers={"host": "evil.example", "X-API-Key": key}).status_code == 403
    )


def test_no_unauthenticated_warning_in_local_only_mode(
    make_client: ClientFactory, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("INFO")
    make_client(**{LOCAL_ONLY_ENV: "1"})
    messages = " ".join(r.getMessage() for r in caplog.records)
    assert "unauthenticated" not in messages and "Local-only mode" in messages
