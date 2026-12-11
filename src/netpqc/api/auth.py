"""API key authentication.

Set NETPQC_API_KEYS to one or more comma-separated keys (at least 16
characters each; generate with ``python -c "import secrets; print(secrets.token_urlsafe(32))"``).
When set, POST /scan and every GET /scans* route require a matching
``X-API-Key`` header. /health stays open. When unset, authentication is
disabled and a warning is logged at startup: isolated lab use only.

Keys are compared in constant time and are never logged.

TODO(security): OIDC (or another identity provider) with per-user
authorization for scans, so results are not shared between all key holders.
"""

from __future__ import annotations

import hmac
import logging
import os
from collections.abc import Mapping
from typing import Annotated

from fastapi import HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader

logger = logging.getLogger(__name__)

API_KEYS_ENV = "NETPQC_API_KEYS"
API_KEY_HEADER = "X-API-Key"
MIN_API_KEY_LENGTH = 16

# auto_error=False so a missing header gets the same 401 as a wrong key.
_api_key_header = APIKeyHeader(name=API_KEY_HEADER, auto_error=False)


def load_api_keys(environ: Mapping[str, str] | None = None, *, warn: bool = True) -> frozenset[str]:
    """Configured keys; empty means authentication is disabled.

    Args:
        warn: log the "unauthenticated" warning when no key is set. ``False`` is for
            loopback-only mode, which announces itself instead.

    Raises:
        ValueError: if a key is shorter than ``MIN_API_KEY_LENGTH``.
    """
    env = os.environ if environ is None else environ
    keys = frozenset(k.strip() for k in env.get(API_KEYS_ENV, "").split(",") if k.strip())
    if any(len(key) < MIN_API_KEY_LENGTH for key in keys):
        raise ValueError(f"Every {API_KEYS_ENV} entry must be at least {MIN_API_KEY_LENGTH} chars")
    if not keys and warn:
        logger.warning(
            "%s is not set: the API is unauthenticated. Use only on an isolated lab network.",
            API_KEYS_ENV,
        )
    return keys


def key_is_valid(presented: str | None, keys: frozenset[str]) -> bool:
    if presented is None:
        return False
    candidate = presented.encode()
    # Check every key so the response time does not reveal which one was close.
    matches = [hmac.compare_digest(candidate, key.encode()) for key in keys]
    return any(matches)


def require_api_key(
    request: Request, presented: Annotated[str | None, Security(_api_key_header)]
) -> None:
    """FastAPI dependency: 401 unless the key matches (or auth is disabled)."""
    keys: frozenset[str] = getattr(request.app.state, "api_keys", frozenset())
    if not keys:
        return
    if not key_is_valid(presented, keys):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Missing or invalid {API_KEY_HEADER} header",
            headers={"WWW-Authenticate": API_KEY_HEADER},
        )
