"""Certificate Transparency (CT) discovery and audit through crt.sh.

For a domain, lists the names and certificates logged in public CT logs and
flags wildcard, expired and soon-expiring certificates. For the most recent
certificates the certificate itself is fetched, so its key and signature
algorithm can be rated like any other certificate (cert_key pillar).

This is the only discovery method that talks to a third party: the domain
being audited is sent to crt.sh. It is therefore off unless
NETPQC_ALLOW_CT_LOOKUPS=true. Names found in CT logs are recorded, never
added to the scan.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta

from netpqc.collectors.base import CollectorError
from netpqc.core.observations import CtAudit, CtCertificate
from netpqc.discovery.certs import parse_certificate
from netpqc.discovery.model_driven import HttpGet, https_get

CRT_SH_URL = "https://crt.sh/"
ALLOW_ENV = "NETPQC_ALLOW_CT_LOOKUPS"
EXPIRY_WARNING = timedelta(days=30)
USER_AGENT = "netpqc (PQC readiness scanner; CT audit)"
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
_RETRY_STATUSES = {429, 500, 502, 503, 504}


class CtLookupError(CollectorError):
    """CT lookup disabled, refused, or failed after retries."""


def ct_lookups_allowed(environ: Mapping[str, str] | None = None) -> bool:
    env = os.environ if environ is None else environ
    return env.get(ALLOW_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


class CrtShClient:
    def __init__(
        self,
        *,
        http_get: HttpGet | None = None,
        timeout: float = 20.0,
        retries: int = 3,
        backoff: float = 2.0,
        max_certificates: int = 10,
        fetch_details: bool = True,
        sleep: Callable[[float], None] = time.sleep,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.http_get = http_get or https_get(verify=True)
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff
        self.max_certificates = max_certificates
        self.fetch_details = fetch_details
        self.sleep = sleep
        self.now = now

    def _get(self, url: str) -> bytes:
        last = "no response"
        for attempt in range(self.retries + 1):
            if attempt:
                self.sleep(self.backoff * 2 ** (attempt - 1))
            try:
                status, body = self.http_get(url, {"User-Agent": USER_AGENT}, self.timeout)
            except (OSError, ValueError) as exc:
                last = type(exc).__name__
                continue
            if status == 200:
                return body
            last = f"HTTP {status}"
            if status not in _RETRY_STATUSES:
                break
        raise CtLookupError(f"crt.sh request failed: {last}")

    def audit(self, domain: str) -> CtAudit:
        domain = domain.strip().lower().rstrip(".")
        if not _DOMAIN.match(domain) or domain.rsplit(".", 1)[-1].isdigit():
            raise CtLookupError(f"Not a DNS name: {domain!r}")
        query = urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
        try:
            entries = json.loads(self._get(f"{CRT_SH_URL}?{query}") or b"[]")
        except ValueError as exc:
            raise CtLookupError("crt.sh returned invalid JSON") from exc
        if not isinstance(entries, list):
            raise CtLookupError("crt.sh returned an unexpected document")

        now = self.now()
        names: dict[str, None] = {}
        certificates: dict[tuple[str, str], CtCertificate] = {}
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            cert_names = [
                n.strip().lower()
                for n in str(entry.get("name_value", "")).splitlines()
                if n.strip()
            ]
            for name in cert_names:
                names.setdefault(name, None)
            key = (str(entry.get("serial_number", "")), str(entry.get("issuer_name", "")))
            if key in certificates:
                continue
            not_after = _parse_time(entry.get("not_after"))
            log_id = entry.get("id")
            certificates[key] = CtCertificate(
                log_id=log_id if isinstance(log_id, int) else None,
                common_name=entry.get("common_name") or None,
                names=cert_names,
                issuer=entry.get("issuer_name") or None,
                not_before=_parse_time(entry.get("not_before")),
                not_after=not_after,
                is_wildcard=any(n.startswith("*.") for n in cert_names),
                expired=bool(not_after and not_after < now),
                expiring_soon=bool(not_after and now <= not_after < now + EXPIRY_WARNING),
            )

        ordered = sorted(
            certificates.values(),
            key=lambda c: c.not_before or datetime.min.replace(tzinfo=UTC),
            reverse=True,
        )
        audit = CtAudit(
            domain=domain,
            names=sorted(names),
            certificates=ordered[: self.max_certificates],
            truncated=len(ordered) > self.max_certificates,
        )
        if audit.truncated:
            audit.notes.append(
                f"{len(ordered)} certificates logged; the {self.max_certificates} newest are kept."
            )
        if self.fetch_details:
            for cert in audit.certificates:
                if cert.log_id is None or cert.expired:
                    continue
                try:
                    cert.details = parse_certificate(self._get(f"{CRT_SH_URL}?d={cert.log_id}"))
                except (CtLookupError, ValueError) as exc:
                    audit.notes.append(f"Certificate {cert.log_id} not fetched: {exc}")
        return audit
