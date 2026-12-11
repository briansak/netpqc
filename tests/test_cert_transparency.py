"""crt.sh client: opt-in, retries, audit flags, certificate details. No network."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime

import pytest

from certgen import make_certificate
from netpqc.discovery.cert_transparency import CrtShClient, CtLookupError, ct_lookups_allowed

NOW = datetime(2026, 12, 8, tzinfo=UTC)
ENTRIES = [
    {
        "id": 101,
        "issuer_name": "C=US, O=Example CA",
        "common_name": "*.example.internal",
        "name_value": "*.example.internal\nexample.internal",
        "serial_number": "01",
        "not_before": "2026-06-01T00:00:00",
        "not_after": "2026-12-20T00:00:00",  # within 30 days
    },
    {  # same certificate logged twice (precertificate + certificate)
        "id": 102,
        "issuer_name": "C=US, O=Example CA",
        "common_name": "*.example.internal",
        "name_value": "*.example.internal",
        "serial_number": "01",
        "not_before": "2026-06-01T00:00:00",
        "not_after": "2026-12-20T00:00:00",
    },
    {
        "id": 103,
        "issuer_name": "C=US, O=Example CA",
        "common_name": "vpn.example.internal",
        "name_value": "vpn.example.internal",
        "serial_number": "02",
        "not_before": "2025-01-01T00:00:00",
        "not_after": "2025-06-01T00:00:00",  # expired
    },
]


class FakeCrtSh:
    def __init__(self, statuses: list[int] | None = None) -> None:
        self.statuses = list(statuses or [])
        self.urls: list[str] = []

    def __call__(self, url: str, headers: Mapping[str, str], timeout: float) -> tuple[int, bytes]:
        self.urls.append(url)
        assert "User-Agent" in headers
        if self.statuses:
            return self.statuses.pop(0), b""
        if "?d=" in url:
            return 200, make_certificate("rsa2048", names=("*.example.internal",), pem=True)
        return 200, json.dumps(ENTRIES).encode()


def _client(fake: FakeCrtSh, **kwargs: object) -> tuple[CrtShClient, list[float]]:
    sleeps: list[float] = []
    client = CrtShClient(
        http_get=fake,
        sleep=sleeps.append,
        now=lambda: NOW,
        **kwargs,  # type: ignore[arg-type]
    )
    return client, sleeps


def test_audit_flags_and_details() -> None:
    fake = FakeCrtSh()
    audit = _client(fake)[0].audit("Example.Internal.")
    assert audit.domain == "example.internal"
    assert "q=%25.example.internal" in fake.urls[0] and "output=json" in fake.urls[0]
    assert audit.names == ["*.example.internal", "example.internal", "vpn.example.internal"]
    wildcard, expired = audit.certificates  # deduplicated by serial + issuer, newest first
    assert (wildcard.is_wildcard, wildcard.expiring_soon, wildcard.expired) == (True, True, False)
    assert (expired.is_wildcard, expired.expired) == (False, True)
    # Details fetched for live certificates only.
    assert wildcard.details is not None and wildcard.details.key_bits == 2048
    assert expired.details is None
    assert fake.urls[1:] == ["https://crt.sh/?d=101"]


def test_retries_with_backoff_then_succeeds() -> None:
    fake = FakeCrtSh([503, 429])
    client, sleeps = _client(fake, fetch_details=False)
    assert len(client.audit("example.internal").certificates) == 2
    assert sleeps == [2.0, 4.0]


def test_gives_up_after_retries_and_on_client_errors() -> None:
    client, sleeps = _client(FakeCrtSh([502] * 10), retries=2, fetch_details=False)
    with pytest.raises(CtLookupError, match="HTTP 502"):
        client.audit("example.internal")
    assert len(sleeps) == 2
    client, sleeps = _client(FakeCrtSh([404]), fetch_details=False)
    with pytest.raises(CtLookupError, match="HTTP 404"):
        client.audit("example.internal")
    assert sleeps == []  # 4xx other than 429 is not retried


def test_truncates_to_the_newest_certificates() -> None:
    audit = _client(FakeCrtSh(), max_certificates=1, fetch_details=False)[0].audit(
        "example.internal"
    )
    assert audit.truncated and len(audit.certificates) == 1
    assert audit.certificates[0].log_id == 101


@pytest.mark.parametrize("domain", ["10.0.0.1", "-bad.example", "nodot", "a..b", "x" * 300])
def test_rejects_non_dns_names(domain: str) -> None:
    with pytest.raises(CtLookupError):
        _client(FakeCrtSh())[0].audit(domain)


def test_opt_in() -> None:
    assert not ct_lookups_allowed({})
    assert not ct_lookups_allowed({"NETPQC_ALLOW_CT_LOOKUPS": "no"})
    assert ct_lookups_allowed({"NETPQC_ALLOW_CT_LOOKUPS": "true"})
