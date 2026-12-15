"""Update routes: ``GET /update``, ``POST /update/check`` and ``POST /update/apply``.

All three need the API key (or run in local-only mode). See ``netpqc.updates`` for what a
check sends, what an update is allowed to do, and why the request names no version: the
server updates only to the release its own last check found.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from netpqc.api.auth import require_api_key
from netpqc.api.schemas import UpdateStatus
from netpqc.db.models import Scan, ScanStatus
from netpqc.db.session import get_session
from netpqc.updates import UpdateError, UpdateService

router = APIRouter(prefix="/update", tags=["update"], dependencies=[Depends(require_api_key)])
SessionDep = Annotated[Session, Depends(get_session)]

_STATUS_FOR = {
    "disabled": status.HTTP_403_FORBIDDEN,
    "conflict": status.HTTP_409_CONFLICT,
    "failed": status.HTTP_502_BAD_GATEWAY,
}


def _service(request: Request) -> UpdateService:
    service: UpdateService = request.app.state.updates
    return service


def _raise(exc: UpdateError) -> HTTPException:
    return HTTPException(_STATUS_FOR.get(exc.code, status.HTTP_502_BAD_GATEWAY), detail=str(exc))


@router.get("", response_model=UpdateStatus)
def update_status(request: Request) -> UpdateStatus:
    """The last known state. Contacts nobody."""
    return UpdateStatus.model_validate(_service(request).status())


@router.post("/check", response_model=UpdateStatus)
def check_for_update(request: Request) -> UpdateStatus:
    """Ask GitHub for the newest release (one request). A failure is reported in ``error``."""
    try:
        return UpdateStatus.model_validate(_service(request).check())
    except UpdateError as exc:
        raise _raise(exc) from None


@router.post("/apply", response_model=UpdateStatus)
def apply_update(request: Request, db: SessionDep) -> UpdateStatus:
    """Fast-forward this git checkout to the release the last check found.

    The server keeps running the old code until it is restarted.
    """
    busy = bool(
        db.scalar(
            select(func.count())
            .select_from(Scan)
            .where(Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING]))
        )
    )
    try:
        return UpdateStatus.model_validate(_service(request).apply(busy=busy))
    except UpdateError as exc:
        raise _raise(exc) from None
