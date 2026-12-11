"""Alembic environment.

Uses the connection passed in by ``netpqc.db.session.init_db`` when present;
otherwise (the ``alembic`` CLI) connects to NETPQC_DATABASE_URL.
"""

from __future__ import annotations

from alembic import context
from sqlalchemy import Connection

from netpqc.db.models import Base
from netpqc.db.session import get_engine

target_metadata = Base.metadata


def _run(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        # SQLite cannot ALTER most things; batch mode rebuilds tables instead.
        render_as_batch=connection.dialect.name == "sqlite",
    )
    with context.begin_transaction():
        context.run_migrations()


connection = context.config.attributes.get("connection")
if connection is not None:
    _run(connection)
else:
    with get_engine().connect() as new_connection:
        _run(new_connection)
        new_connection.commit()
