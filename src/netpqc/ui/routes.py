"""Dashboard routes.

``/``, the browser view of ``/scans/{id}`` and ``/ui/static/*`` are public:
they contain no scan data (the page fetches everything with the X-API-Key
header, see ``static/dashboard.js``). The report panel and the progress stream
require a key like every API route.

``/scans/{id}`` is also the JSON API route. ``ScanPageMiddleware`` serves the
dashboard page there only to clients that prefer ``text/html`` (browser
navigation); API clients (``*/*``, ``application/json``) reach the
authenticated JSON route unchanged. Both responses carry ``Vary: Accept``.
"""

from __future__ import annotations

import re
from functools import partial
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, Response, StreamingResponse
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from netpqc.api.auth import require_api_key
from netpqc.api.environments import candidate_scans, environment_out, environment_report
from netpqc.api.report import build_report
from netpqc.api.schemas import ScanSummary
from netpqc.api.service import (
    EnvironmentNotFoundError,
    ScanNotFoundError,
    load_environment,
    load_environment_scans,
    load_scan,
    summary_fields,
)
from netpqc.db.session import get_session, new_session
from netpqc.reports.html import render_environment_manage, render_report_fragment
from netpqc.ui.events import (
    HEARTBEAT_SECONDS,
    MAX_STREAM_SECONDS,
    POLL_SECONDS,
    load_progress,
    scan_events,
)
from netpqc.ui.pages import render_dashboard
from netpqc.ui.templating import static_bytes

router = APIRouter()
AUTH = [Depends(require_api_key)]
SessionDep = Annotated[Session, Depends(get_session)]

STATIC_FILES = {
    "netpqc.css": "text/css; charset=utf-8",
    "report.js": "text/javascript; charset=utf-8",
    "dashboard.js": "text/javascript; charset=utf-8",
    "logo.png": "image/png",
}
DASHBOARD_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
    "form-action 'self'"
)
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
_SCAN_PAGE = re.compile(r"/scans/([0-9]{1,18})/?")
_HTML_TYPES = {"text/html", "application/xhtml+xml"}


def dashboard_response(scan_id: int | None = None) -> HTMLResponse:
    return HTMLResponse(
        render_dashboard(scan_id),
        headers={
            **SECURITY_HEADERS,
            "Content-Security-Policy": DASHBOARD_CSP,
            "Cache-Control": "no-store",
        },
    )


def prefers_html(accept: str) -> bool:
    """True if the Accept header ranks HTML above JSON (``*/*`` alone does not count)."""
    html = json = 0.0
    for part in accept.split(","):
        media, _, params = part.partition(";")
        quality = 1.0
        for param in params.split(";"):
            key, _, value = param.strip().partition("=")
            if key.strip().lower() == "q":
                try:
                    quality = float(value)
                except ValueError:
                    quality = 0.0
        media = media.strip().lower()
        if media in _HTML_TYPES:
            html = max(html, quality)
        elif media == "application/json":
            json = max(json, quality)
    return html > 0 and html > json


class ScanPageMiddleware:
    """Serve the dashboard for browser navigation to ``/scans/{id}``."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        match = _SCAN_PAGE.fullmatch(scope["path"]) if scope["type"] == "http" else None
        if match is None or scope["method"] not in ("GET", "HEAD"):
            await self.app(scope, receive, send)
            return
        if prefers_html(Headers(scope=scope).get("accept", "")):
            response = dashboard_response(int(match.group(1)))
            response.headers["Vary"] = "Accept"
            await response(scope, receive, send)
            return

        async def send_with_vary(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message).append("Vary", "Accept")
            await send(message)

        await self.app(scope, receive, send_with_vary)


@router.get("/", response_class=HTMLResponse, include_in_schema=False)
def dashboard() -> HTMLResponse:
    """The dashboard (a static shell; data needs an API key)."""
    return dashboard_response()


@router.get("/ui/static/{name}", include_in_schema=False)
def static_file(name: str) -> Response:
    media_type = STATIC_FILES.get(name)
    if media_type is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Not found")
    return Response(
        static_bytes(name),
        media_type=media_type,
        headers={**SECURITY_HEADERS, "Cache-Control": "no-cache"},
    )


@router.get(
    "/ui/scans/{scan_id}/panel",
    response_class=HTMLResponse,
    dependencies=AUTH,
    responses={200: {"content": {"text/html": {}}}},
)
def report_panel(scan_id: int, db: SessionDep) -> HTMLResponse:
    """Posture cards and the risk matrix as an HTML fragment for the dashboard."""
    try:
        scan = load_scan(db, scan_id)
    except ScanNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Scan not found") from None
    report = build_report(scan, ScanSummary.model_validate(summary_fields(scan)))
    return HTMLResponse(
        render_report_fragment(report),
        headers={**SECURITY_HEADERS, "Cache-Control": "no-store"},
    )


@router.get(
    "/ui/environments/{environment_id}/panel",
    response_class=HTMLResponse,
    dependencies=AUTH,
    responses={200: {"content": {"text/html": {}}}},
)
def environment_panel(environment_id: int, request: Request, db: SessionDep) -> HTMLResponse:
    """An environment's combined report as an HTML fragment."""
    try:
        environment = load_environment(db, environment_id)
    except EnvironmentNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Environment not found") from None
    report = environment_report(db, environment, request.app.state.rules)
    return HTMLResponse(
        render_report_fragment(report),
        headers={**SECURITY_HEADERS, "Cache-Control": "no-store"},
    )


@router.get(
    "/ui/environments/{environment_id}/manage",
    response_class=HTMLResponse,
    dependencies=AUTH,
    responses={200: {"content": {"text/html": {}}}},
)
def environment_manage(environment_id: int, db: SessionDep) -> HTMLResponse:
    """The screen to manage an environment: details, member scans, and scans to add."""
    try:
        environment = load_environment(db, environment_id)
    except EnvironmentNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Environment not found") from None
    scans = [
        ScanSummary.model_validate(summary_fields(scan))
        for scan in load_environment_scans(db, environment.id)
    ]
    return HTMLResponse(
        render_environment_manage(
            environment_out(db, environment), scans, candidate_scans(db, environment)
        ),
        headers={**SECURITY_HEADERS, "Cache-Control": "no-store"},
    )


@router.get(
    "/scans/{scan_id}/events",
    dependencies=AUTH,
    response_class=StreamingResponse,
    responses={200: {"content": {"text/event-stream": {}}}},
)
async def scan_progress_events(scan_id: int, request: Request) -> StreamingResponse:
    """Live progress as Server-Sent Events: ``progress``, ``host``, then ``done``."""
    load = partial(load_progress, new_session, scan_id)
    if await run_in_threadpool(load) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Scan not found")
    state = request.app.state
    stream = scan_events(
        load,
        poll_seconds=getattr(state, "sse_poll_seconds", POLL_SECONDS),
        max_seconds=getattr(state, "sse_max_seconds", MAX_STREAM_SECONDS),
        heartbeat_seconds=getattr(state, "sse_heartbeat_seconds", HEARTBEAT_SECONDS),
    )
    return StreamingResponse(
        stream,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "X-Content-Type-Options": "nosniff",
        },
    )
