"""Environment routes: create and list environments, assign scans, and the combined report.

An environment is a named group of scans. Its report joins what the member scans saw of
each host (see ``netpqc.environment``). Every route needs the API key, like the scan routes.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import distinct, func, or_, select, update
from sqlalchemy.orm import Session, selectinload

from netpqc.api.auth import require_api_key
from netpqc.api.report import build_report, report_to_csv
from netpqc.api.schemas import (
    EnvironmentCreate,
    EnvironmentHost,
    EnvironmentOut,
    EnvironmentPart,
    EnvironmentReport,
    EnvironmentUpdate,
    ScanSummary,
)
from netpqc.api.service import (
    EnvironmentNotFoundError,
    ScanNotFoundError,
    load_environment,
    load_environment_scans,
    load_scan,
    summary_fields,
)
from netpqc.db.models import Environment, Scan, ScanHost
from netpqc.db.session import get_session
from netpqc.environment import assemble_environment, transient_scan
from netpqc.reports import CBOM_MEDIA_TYPE, build_cbom, render_report_html
from netpqc.rules import RulesRegistry

router = APIRouter(
    prefix="/environments", tags=["environments"], dependencies=[Depends(require_api_key)]
)
SessionDep = Annotated[Session, Depends(get_session)]


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _not_found(exc: LookupError) -> HTTPException:
    if isinstance(exc, EnvironmentNotFoundError):
        return HTTPException(status.HTTP_404_NOT_FOUND, detail="Environment not found")
    return HTTPException(status.HTTP_404_NOT_FOUND, detail="Scan not found")


def environment_out(db: Session, environment: Environment) -> EnvironmentOut:
    scan_ids = list(
        db.scalars(
            select(Scan.id)
            .where(Scan.environment_id == environment.id)
            .order_by(Scan.created_at.desc(), Scan.id.desc())
        )
    )
    host_count = db.scalar(
        select(func.count(distinct(ScanHost.host_id)))
        .join(Scan, ScanHost.scan_id == Scan.id)
        .where(Scan.environment_id == environment.id)
    )
    return EnvironmentOut(
        id=environment.id,
        name=environment.name,
        description=environment.description or "",
        created_at=environment.created_at,
        scan_ids=scan_ids,
        host_count=host_count or 0,
    )


def environment_report(
    db: Session, environment: Environment, registry: RulesRegistry
) -> EnvironmentReport:
    """The combined report of ``environment``, computed from its member scans."""
    return _environment_parts(db, environment, registry)[1]


def _environment_parts(
    db: Session, environment: Environment, registry: RulesRegistry
) -> tuple[Scan, EnvironmentReport]:
    """The transient scan that stands for the environment (for the CBOM) and its report."""
    now = datetime.now(UTC)
    scans = load_environment_scans(db, environment.id)
    view = assemble_environment(scans, registry)
    scan = transient_scan(
        view, environment_id=environment.id, created_at=_aware(environment.created_at)
    )
    report = build_report(scan, ScanSummary.model_validate(summary_fields(scan)))
    hosts = []
    for report_host, assembled in zip(report.hosts, view.hosts, strict=True):
        parts = [
            EnvironmentPart(
                component=part.component,
                scan_id=part.scan_id,
                observed_at=part.observed_at,
                age_days=max(0, (now - _aware(part.observed_at)).days),
            )
            for part in sorted(assembled.parts, key=lambda p: p.observed_at, reverse=True)
        ]
        hosts.append(
            EnvironmentHost.model_validate(
                {
                    **report_host.model_dump(),
                    "provenance": parts,
                    "scan_ids": assembled.scan_ids,
                    "latest_error": assembled.latest_error,
                }
            )
        )
    return scan, EnvironmentReport(
        scan=report.scan,
        generated_at=report.generated_at,
        summary=report.summary,
        hosts=hosts,
        environment=environment_out(db, environment),
        scans=[ScanSummary.model_validate(summary_fields(s)) for s in scans],
    )


@router.get("", response_model=list[EnvironmentOut])
def list_environments(db: SessionDep) -> list[EnvironmentOut]:
    environments = db.scalars(select(Environment).order_by(Environment.name))
    return [environment_out(db, environment) for environment in environments]


@router.post("", response_model=EnvironmentOut, status_code=status.HTTP_201_CREATED)
def create_environment(body: EnvironmentCreate, db: SessionDep) -> EnvironmentOut:
    taken = db.scalar(
        select(Environment.id).where(func.lower(Environment.name) == body.name.lower())
    )
    if taken is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, detail="An environment has that name")
    environment = Environment(name=body.name, description=body.description)
    db.add(environment)
    db.commit()
    return environment_out(db, environment)


@router.get("/{environment_id}", response_model=EnvironmentOut)
def get_environment(environment_id: int, db: SessionDep) -> EnvironmentOut:
    try:
        return environment_out(db, load_environment(db, environment_id))
    except EnvironmentNotFoundError as exc:
        raise _not_found(exc) from None


@router.patch("/{environment_id}", response_model=EnvironmentOut)
def update_environment(
    environment_id: int, body: EnvironmentUpdate, db: SessionDep
) -> EnvironmentOut:
    """Rename an environment or change its description."""
    try:
        environment = load_environment(db, environment_id)
    except EnvironmentNotFoundError as exc:
        raise _not_found(exc) from None
    if body.name is not None and body.name != environment.name:
        taken = db.scalar(
            select(Environment.id).where(
                func.lower(Environment.name) == body.name.lower(),
                Environment.id != environment.id,
            )
        )
        if taken is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, detail="An environment has that name")
        environment.name = body.name
    if body.description is not None:
        environment.description = body.description
    db.commit()
    return environment_out(db, environment)


@router.delete("/{environment_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_environment(environment_id: int, db: SessionDep) -> Response:
    """Delete the environment. Its scans are kept, and they belong to no environment."""
    try:
        environment = load_environment(db, environment_id)
    except EnvironmentNotFoundError as exc:
        raise _not_found(exc) from None
    db.execute(
        update(Scan).where(Scan.environment_id == environment.id).values(environment_id=None)
    )
    db.delete(environment)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.put("/{environment_id}/scans/{scan_id}", response_model=EnvironmentOut)
def add_scan(environment_id: int, scan_id: int, db: SessionDep) -> EnvironmentOut:
    """Put a scan in the environment. A scan that was in another environment moves."""
    try:
        environment = load_environment(db, environment_id)
        scan = load_scan(db, scan_id)
    except (EnvironmentNotFoundError, ScanNotFoundError) as exc:
        raise _not_found(exc) from None
    scan.environment_id = environment.id
    db.commit()
    return environment_out(db, environment)


@router.delete("/{environment_id}/scans/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_scan(environment_id: int, scan_id: int, db: SessionDep) -> Response:
    """Take a scan out of the environment. The scan itself is kept."""
    try:
        environment = load_environment(db, environment_id)
        scan = load_scan(db, scan_id)
    except (EnvironmentNotFoundError, ScanNotFoundError) as exc:
        raise _not_found(exc) from None
    if scan.environment_id != environment.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Scan is not in this environment")
    scan.environment_id = None
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/{environment_id}/report",
    response_model=EnvironmentReport,
    responses={200: {"content": {"text/csv": {}, CBOM_MEDIA_TYPE: {}, "text/html": {}}}},
)
def get_environment_report(
    environment_id: int,
    request: Request,
    db: SessionDep,
    report_format: Annotated[
        Literal["json", "csv", "cbom", "html"], Query(alias="format")
    ] = "json",
) -> EnvironmentReport | Response:
    """The combined report: every host of every member scan, rated once from the newest data.

    ``scan.id`` is the environment's id; ``hosts[].provenance`` says which scan each part of
    a host came from and how old it is. The same formats as a scan's report are available:
    ``csv`` (one row per finding, ``environment_id`` first), ``cbom`` (CycloneDX 1.6, the
    metadata names the environment) and ``html`` (the standalone interactive report).
    """
    try:
        environment = load_environment(db, environment_id)
    except EnvironmentNotFoundError as exc:
        raise _not_found(exc) from None
    registry: RulesRegistry = request.app.state.rules
    scan, report = _environment_parts(db, environment, registry)
    name = f"netpqc-environment-{environment.id}"
    if report_format == "cbom":
        return Response(
            content=json.dumps(build_cbom(scan, environment_id=environment.id), indent=2),
            media_type=CBOM_MEDIA_TYPE,
            headers={"Content-Disposition": f'attachment; filename="{name}.cdx.json"'},
        )
    if report_format == "json":
        return report
    if report_format == "html":
        document = render_report_html(report)
        return Response(
            content=document.html,
            media_type="text/html; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{name}.html"',
                "Content-Security-Policy": document.content_security_policy,
                "X-Content-Type-Options": "nosniff",
            },
        )
    return Response(
        content=report_to_csv(report),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{name}.csv"'},
    )


def candidate_scans(
    db: Session, environment: Environment, limit: int = 200
) -> list[dict[str, object]]:
    """Scans that could be added to ``environment``: the newest ones, with where they are now."""
    scans = db.scalars(
        select(Scan)
        .where(or_(Scan.environment_id.is_(None), Scan.environment_id != environment.id))
        .options(selectinload(Scan.scan_hosts))
        .order_by(Scan.id.desc())
        .limit(limit)
    )
    names = dict(db.execute(select(Environment.id, Environment.name)).all())
    return [
        {
            "id": scan.id,
            "status": scan.status.value,
            "host_count": len(scan.scan_hosts),
            "created_at": scan.created_at,
            "description": scan.description or "",
            "targets": scan.targets,
            "environment": names.get(scan.environment_id) if scan.environment_id else None,
        }
        for scan in scans
    ]
