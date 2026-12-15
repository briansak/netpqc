"""FastAPI application.

Run with:  uvicorn netpqc.api.main:app --reload

Set NETPQC_API_KEYS to require an X-API-Key header on every route except
/health and the dashboard's data-free page shell and static files (see
``api.auth`` and ``ui.routes``). Without it the API is unauthenticated: run it
only on a trusted, isolated network, for authorized lab use. ``netpqc serve
--no-auth`` runs without a key on loopback only and sets NETPQC_LOCAL_ONLY, which
makes the app refuse non-loopback Host and cross-origin requests (``api.local_only``).

Scans run as in-process BackgroundTasks, which die with the process. Startup
marks scans left pending or running as failed ("interrupted by restart"). A job
queue (ARQ or Celery) will replace BackgroundTasks later. Until then run a
single worker process: a second worker's startup would fail the first one's
running scans.

TODO(security): OIDC with per-user authorization for scans.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any, Literal

from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from netpqc import __version__
from netpqc.api.auth import load_api_keys, require_api_key
from netpqc.api.environments import router as environments_router
from netpqc.api.ipam_connections import IpamConnections
from netpqc.api.local_only import LocalOnlyMiddleware, local_only_enabled
from netpqc.api.report import build_report, report_to_csv
from netpqc.api.schemas import (
    FindingOut,
    HealthResponse,
    IpamConnectionOut,
    IpamConnectRequest,
    IpamSyncRequest,
    IpamSyncResponse,
    ScanDetail,
    ScanHostOut,
    ScanReport,
    ScanRequest,
    ScanResponse,
    ScanSummary,
    ScanUpdate,
)
from netpqc.api.service import (
    EnvironmentNotFoundError,
    ScanNotFoundError,
    load_scan,
    record_ipam_scan,
    record_scan,
    summary_fields,
    sync_ipam,
)
from netpqc.api.update import router as update_router
from netpqc.collectors import DeviceCredentials
from netpqc.db.models import Scan, ScanHost, ScanStatus
from netpqc.db.session import get_session, init_db, new_session
from netpqc.discovery.ipam import (
    IpamError,
    IpamKind,
    IpamSettings,
    IpamSource,
    normalize_ipam_url,
)
from netpqc.discovery.snmp import SnmpSettings, pysnmp_available
from netpqc.reports import CBOM_MEDIA_TYPE, build_cbom, render_report_html
from netpqc.rules import RulesLoader
from netpqc.runner import run_scan
from netpqc.ui.routes import ScanPageMiddleware
from netpqc.ui.routes import router as ui_router
from netpqc.updates import UpdateService

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    # Read keys first so a bad NETPQC_API_KEYS stops startup before anything else.
    app.state.local_only = local_only_enabled()
    app.state.api_keys = load_api_keys(warn=not app.state.local_only)
    if app.state.local_only and not app.state.api_keys:
        logger.info("Local-only mode: no API key; only loopback hosts and same-origin pages.")
    init_db()  # migrations, then fail scans interrupted by a restart
    # Load every rules file once. An invalid file stops startup.
    app.state.rules = RulesLoader().load_all()
    # None: each scan picks live discovery or mock data (see runner.select_snapshot_source).
    # Tests may set a custom source here.
    app.state.snapshot_source = None
    # Dashboard ("session") connections over the NETPQC_*_URL environment settings.
    app.state.ipam_connections = IpamConnections()
    # (kind or None) -> IpamSource, or None when no IPAM is connected or configured.
    app.state.ipam_client_factory = app.state.ipam_connections.client
    # Release check and git-checkout update (see netpqc.updates). Updating from the dashboard
    # needs a key or loopback-only mode, so an open API cannot replace the code it runs.
    app.state.updates = UpdateService.from_environment(
        secured=bool(app.state.api_keys) or app.state.local_only
    )
    yield


app = FastAPI(title="netpqc", version=__version__, lifespan=lifespan)
# Dashboard at / (and /scans/{id} for browsers), report panel, SSE progress.
app.include_router(ui_router)
app.include_router(update_router)
app.include_router(environments_router)
app.add_middleware(ScanPageMiddleware)
# Outermost: refuses non-loopback Host / cross-origin requests when NETPQC_LOCAL_ONLY is set.
app.add_middleware(LocalOnlyMiddleware)


@app.exception_handler(RequestValidationError)
async def _validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    """FastAPI's 422, but errors that could carry a submitted secret do not echo the input.

    That is anything under ``login``, ``host_logins`` or ``snmp``, and errors on the request
    as a whole (their input is the entire body, secrets included).
    """

    def sensitive(loc: tuple[Any, ...]) -> bool:
        return bool({"login", "host_logins", "snmp"} & set(loc)) or len(loc) <= 1

    errors = [
        {k: v for k, v in error.items() if k not in ("input", "ctx")}
        if sensitive(tuple(error.get("loc", ())))
        else error
        for error in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": jsonable_encoder(errors)})


SessionDep = Annotated[Session, Depends(get_session)]
# Applied to every route except /health.
AUTH = [Depends(require_api_key)]


def _host_out(scan_host: ScanHost) -> ScanHostOut:
    host = scan_host.host
    return ScanHostOut(
        address=host.address,
        hostname=host.hostname,
        vendor=host.vendor,
        model=host.model,
        os_name=host.os_name,
        os_version=host.os_version,
        vendor_hint=scan_host.vendor_hint,
        transport_status=scan_host.transport_status,
        platform_status=scan_host.platform_status,
        cnsa_status=scan_host.cnsa_status,
        discovery_methods=scan_host.discovery_methods,
        discovered_via=scan_host.discovered_via,
        depth=scan_host.depth or 0,
        inventory=scan_host.inventory,
        matrix=scan_host.matrix,
        requires_isolation=bool(scan_host.requires_isolation),
        isolation_reasons=scan_host.isolation_reasons or [],
        error=scan_host.error,
        evaluated_at=scan_host.evaluated_at,
        findings=[FindingOut.model_validate(f) for f in scan_host.findings],
    )


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    """Liveness check."""
    return HealthResponse(status="ok", version=__version__)


# TODO(security): per-user authorization (OIDC) instead of shared API keys.
@app.post(
    "/scan",
    response_model=ScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=AUTH,
)
def create_scan(
    body: ScanRequest, request: Request, db: SessionDep, background_tasks: BackgroundTasks
) -> ScanResponse:
    """Record a scan and its hosts, then evaluate them in the background.

    Only scan inventory you are authorized to assess, with read-only credentials.
    """
    if body.snmp is not None and not pysnmp_available():
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            detail=(
                "SNMP needs the pysnmp library: ./netpqc setup --extras snmp "
                '(or pip install "netpqc[snmp]") and restart'
            ),
        )
    try:
        scan = record_scan(db, body)
    except EnvironmentNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Environment not found"
        ) from None
    credentials = body.login.credentials() if body.login else None
    snmp = body.snmp.settings() if body.snmp else None
    return _start(
        scan, request, background_tasks, credentials, snmp, host_credentials=body.host_credentials()
    )


def _start(
    scan: Scan,
    request: Request,
    background_tasks: BackgroundTasks,
    credentials: DeviceCredentials | None = None,
    snmp: SnmpSettings | None = None,
    host_credentials: list[tuple[str, DeviceCredentials]] | None = None,
) -> ScanResponse:
    background_tasks.add_task(
        run_scan,
        scan.id,
        session_factory=new_session,
        registry=request.app.state.rules,
        source=request.app.state.snapshot_source,
        credentials=credentials,
        host_credentials=host_credentials,
        snmp=snmp,
    )
    return ScanResponse(
        scan_id=scan.id,
        status=ScanStatus.PENDING,
        targets=scan.targets,
        host_count=len(scan.scan_hosts),
        message="Scan accepted; hosts are evaluated in the background.",
    )


@app.post(
    "/scans/ipam-sync",
    response_model=IpamSyncResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=AUTH,
    responses={200: {"description": "dry_run: the targets that would be scanned"}},
)
def ipam_sync(
    body: IpamSyncRequest,
    request: Request,
    response: Response,
    db: SessionDep,
    background_tasks: BackgroundTasks,
) -> IpamSyncResponse:
    """Stage NetBox / Nautobot devices matching the filters as targets, and scan them.

    Only scan inventory you are authorized to assess, with read-only credentials:
    every matching device in the IPAM is contacted. Use dry_run to review the
    targets first.
    """
    try:
        client: IpamSource | None = request.app.state.ipam_client_factory(body.source)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
    if client is None:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            detail="No IPAM connected: use Connect IPAM in the dashboard (PUT /ipam/{kind}), or "
            "set NETPQC_NETBOX_URL and NETPQC_NETBOX_TOKEN (or the NETPQC_NAUTOBOT_* pair)",
        )
    try:
        sync = sync_ipam(client, body)
    except IpamError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from None
    if body.dry_run:
        response.status_code = status.HTTP_200_OK
        return sync
    if not sync.targets:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, detail="No IPAM device with a usable address matched"
        )
    scan = record_ipam_scan(db, body, sync)
    return sync.model_copy(update={"scan": _start(scan, request, background_tasks)})


def _connection_out(
    settings: IpamSettings, origin: Literal["session", "environment"], device_count: int | None
) -> IpamConnectionOut:
    return IpamConnectionOut(
        kind=settings.kind,
        url=settings.base_url,
        origin=origin,
        verify_tls=settings.verify_tls,
        allow_http=settings.allow_http,
        device_count=device_count,
    )


@app.get("/ipam", response_model=list[IpamConnectionOut], dependencies=AUTH)
def list_ipam(request: Request) -> list[IpamConnectionOut]:
    """The connected NetBox / Nautobot servers (never their tokens)."""
    connections: IpamConnections = request.app.state.ipam_connections
    return [_connection_out(s, origin, None) for s, origin in connections.listing()]


@app.put("/ipam/{kind}", response_model=IpamConnectionOut, dependencies=AUTH)
def connect_ipam(kind: IpamKind, body: IpamConnectRequest, request: Request) -> IpamConnectionOut:
    """Connect to a NetBox / Nautobot with a read-only API token, after testing it.

    The token is kept in this server process's memory only. Only GET requests are
    made, to the address given (redirects are not followed).
    """
    connections: IpamConnections = request.app.state.ipam_connections
    try:
        settings = IpamSettings(
            kind=kind,
            url=normalize_ipam_url(body.url, "http" if body.allow_http else "https"),
            token=body.token,
            verify_tls=body.verify_tls,
            ca_file=os.environ.get("NETPQC_IPAM_CA_FILE") or None,
            allow_http=body.allow_http,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
    try:
        device_count = connections.build(settings).check()
    except IpamError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from None
    connections.connect(settings)
    return _connection_out(settings, "session", device_count)


@app.delete("/ipam/{kind}", status_code=status.HTTP_204_NO_CONTENT, dependencies=AUTH)
def disconnect_ipam(kind: IpamKind, request: Request) -> Response:
    """Forget a connection made in the dashboard (environment settings stay)."""
    connections: IpamConnections = request.app.state.ipam_connections
    if not connections.disconnect(kind):
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            detail=f"No dashboard connection for {kind} "
            "(environment settings cannot be removed here)",
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.get("/scans", response_model=list[ScanSummary], dependencies=AUTH)
def list_scans(
    db: SessionDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ScanSummary]:
    """Scans, newest first."""
    scans = db.scalars(
        select(Scan)
        .options(selectinload(Scan.scan_hosts))
        .order_by(Scan.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return [ScanSummary.model_validate(summary_fields(scan)) for scan in scans]


def _load_scan(db: Session, scan_id: int) -> Scan:
    try:
        return load_scan(db, scan_id)
    except ScanNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found"
        ) from None


@app.get("/scans/{scan_id}", response_model=ScanDetail, dependencies=AUTH)
def get_scan(scan_id: int, db: SessionDep) -> ScanDetail:
    """One scan with its hosts and findings."""
    scan = _load_scan(db, scan_id)
    return ScanDetail.model_validate(
        {**summary_fields(scan), "hosts": [_host_out(sh) for sh in scan.scan_hosts]}
    )


@app.patch("/scans/{scan_id}", response_model=ScanSummary, dependencies=AUTH)
def update_scan(scan_id: int, body: ScanUpdate, db: SessionDep) -> ScanSummary:
    """Change a scan's description. Nothing else about a scan can be edited."""
    scan = _load_scan(db, scan_id)
    scan.description = body.description
    db.commit()
    return ScanSummary.model_validate(summary_fields(scan))


@app.get(
    "/scans/{scan_id}/report",
    response_model=ScanReport,
    dependencies=AUTH,
    responses={200: {"content": {"text/csv": {}, CBOM_MEDIA_TYPE: {}, "text/html": {}}}},
)
def get_report(
    scan_id: int,
    db: SessionDep,
    report_format: Annotated[
        Literal["json", "csv", "cbom", "html"], Query(alias="format")
    ] = "json",
) -> ScanReport | Response:
    """Fleet summary (counts per pillar) and per-host findings with evidence and remediation.

    ``format=cbom`` returns a CycloneDX 1.6 Cryptography Bill of Materials;
    ``format=html`` a self-contained interactive report (charts and risk matrix).
    """
    scan = _load_scan(db, scan_id)
    if report_format == "cbom":
        return Response(
            content=json.dumps(build_cbom(scan), indent=2),
            media_type=CBOM_MEDIA_TYPE,
            headers={
                "Content-Disposition": f'attachment; filename="netpqc-scan-{scan_id}.cdx.json"'
            },
        )
    report = build_report(scan, ScanSummary.model_validate(summary_fields(scan)))
    if report_format == "json":
        return report
    if report_format == "html":
        document = render_report_html(report)
        return Response(
            content=document.html,
            media_type="text/html; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="netpqc-scan-{scan_id}.html"',
                "Content-Security-Policy": document.content_security_policy,
                "X-Content-Type-Options": "nosniff",
            },
        )
    return Response(
        content=report_to_csv(report),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="netpqc-scan-{scan_id}.csv"'},
    )
