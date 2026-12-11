"""Engine, session, and migration helpers.

The database is chosen with the NETPQC_DATABASE_URL environment variable.
Default is a local SQLite file. For Postgres install the ``postgres`` extra and
use a URL such as ``postgresql+psycopg://user:pass@host/netpqc``.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from datetime import UTC, datetime
from functools import lru_cache

from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, Engine, create_engine, inspect, select, update
from sqlalchemy.orm import Session, sessionmaker

from netpqc.db.models import Base, Scan, ScanHost, ScanStatus

logger = logging.getLogger(__name__)

DEFAULT_DATABASE_URL = "sqlite:///./netpqc.db"
# Package resource path, so migrations work from an installed wheel too.
MIGRATIONS_LOCATION = "netpqc.db:migrations"
INTERRUPTED_NOTE = "interrupted by restart"


def database_url() -> str:
    return os.environ.get("NETPQC_DATABASE_URL", DEFAULT_DATABASE_URL)


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    url = database_url()
    # FastAPI runs sync endpoints and background tasks in a thread pool, so
    # SQLite must allow connections to be used across threads.
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, connect_args=connect_args)


@lru_cache(maxsize=1)
def _session_factory() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), expire_on_commit=False)


def new_session() -> Session:
    """A session not tied to a request, for background work."""
    return _session_factory()()


def alembic_config() -> Config:
    config = Config()
    config.set_main_option("script_location", MIGRATIONS_LOCATION)
    return config


class LegacyDatabaseError(RuntimeError):
    """The database has netpqc tables but no Alembic history."""


def fail_interrupted_scans(connection: Connection) -> int:
    """Mark scans left pending or running by a previous process as failed.

    BackgroundTasks live in the API process, so after a restart nothing will
    ever finish these scans. Hosts that were not evaluated get the same note.
    Returns the number of scans changed.
    """
    stuck = (ScanStatus.PENDING, ScanStatus.RUNNING)
    scan_ids = list(connection.scalars(select(Scan.id).where(Scan.status.in_(stuck))))
    if not scan_ids:
        return 0
    connection.execute(
        update(Scan)
        .where(Scan.id.in_(scan_ids))
        .values(status=ScanStatus.FAILED, error=INTERRUPTED_NOTE, finished_at=datetime.now(UTC))
    )
    connection.execute(
        update(ScanHost)
        .where(ScanHost.scan_id.in_(scan_ids), ScanHost.evaluated_at.is_(None))
        .values(error=INTERRUPTED_NOTE)
    )
    logger.warning("Marked %d interrupted scan(s) as failed: %s", len(scan_ids), scan_ids)
    return len(scan_ids)


def init_db() -> None:
    """Apply pending Alembic migrations, then fail scans interrupted by a restart.

    Both happen in one transaction, before the API accepts requests. Run a
    single API process: another process starting up would fail this one's
    in-flight scans.

    Raises:
        LegacyDatabaseError: for a database created before migrations existed.
    """
    config = alembic_config()
    with get_engine().begin() as connection:
        tables = set(inspect(connection).get_table_names())
        if tables & set(Base.metadata.tables) and "alembic_version" not in tables:
            raise LegacyDatabaseError(
                "This database was created before netpqc used migrations. Delete it "
                "(for the SQLite default: rm netpqc.db) and restart to recreate it."
            )
        # env.py uses this connection instead of opening its own.
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
        fail_interrupted_scans(connection)


def get_session() -> Iterator[Session]:
    """FastAPI dependency that yields one session per request."""
    with _session_factory()() as session:
        yield session
