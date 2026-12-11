"""Loopback-only guard for running without an API key (``netpqc serve --no-auth``).

Without a key the only thing between a web page and the scan API is the network
address, and a browser can be tricked into reaching ``127.0.0.1``:

* **DNS rebinding**: an attacker's hostname is re-pointed at 127.0.0.1, so the
  page is "same-origin" with the API and may read every response. The request
  still carries the attacker's hostname in ``Host``.
* **Cross-site requests**: any page you visit can make your browser send a
  request to ``http://127.0.0.1:8000``; the browser adds ``Origin`` naming that page.

When ``NETPQC_LOCAL_ONLY`` is set the app therefore rejects (403) every request
whose ``Host`` is not a loopback name, and every request whose ``Origin`` is not
the server's own address. Direct tools such as curl send no ``Origin`` and are
unaffected.

This protects against other web pages only. Other local users and processes on the
same machine can still use an unauthenticated API: set ``NETPQC_API_KEYS`` on a
shared machine.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

LOCAL_ONLY_ENV = "NETPQC_LOCAL_ONLY"
_TRUE = {"1", "true", "yes", "on"}


def local_only_enabled(environ: Mapping[str, str] | None = None) -> bool:
    env = os.environ if environ is None else environ
    return env.get(LOCAL_ONLY_ENV, "").strip().lower() in _TRUE


def hostname(authority: str) -> str:
    """The host part of a ``Host`` header value (``host``, ``host:port`` or ``[v6]:port``)."""
    authority = authority.strip().lower()
    if authority.startswith("["):
        return authority[1:].split("]", 1)[0]
    return authority.rsplit(":", 1)[0] if authority.count(":") == 1 else authority


def is_loopback_name(name: str) -> bool:
    if name == "localhost":
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def origin_matches_host(origin: str, host: str) -> bool:
    """Is ``origin`` (``http://host:port``) this server, as named in the ``Host`` header?"""
    scheme, separator, authority = origin.strip().lower().partition("://")
    return separator == "://" and scheme in {"http", "https"} and authority == host.strip().lower()


class LocalOnlyMiddleware:
    """Enforce the loopback ``Host`` and same-origin rules while ``app.state.local_only`` is set."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in {"http", "websocket"} or not getattr(
            scope["app"].state, "local_only", False
        ):
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
        host = headers.get("host", "")
        origin = headers.get("origin")
        reason = None
        if not is_loopback_name(hostname(host)):
            reason = "Host is not a loopback address (netpqc is running in local-only mode)"
        elif origin is not None and not origin_matches_host(origin, host):
            reason = "Cross-origin requests are refused (netpqc is running in local-only mode)"
        if reason is None:
            await self.app(scope, receive, send)
        elif scope["type"] == "http":
            await JSONResponse({"detail": reason}, status_code=403)(scope, receive, send)
        else:  # pragma: no cover - the API has no websocket routes
            await send({"type": "websocket.close", "code": 1008})
