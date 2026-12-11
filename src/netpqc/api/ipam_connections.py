"""IPAM connections for the running server: the dashboard's "Connect IPAM".

A connection is a NetBox or Nautobot address plus an API token. There are two
sources, and a connection made in the dashboard wins over the environment for
its kind:

- **session**: made with ``PUT /ipam/{kind}``. Held in this process's memory
  only: never written to disk or the database, never returned by the API and
  gone when the server stops. Reconnect after a restart, or use the environment.
- **environment**: ``NETPQC_NETBOX_URL`` / ``NETPQC_NETBOX_TOKEN`` (or the
  Nautobot pair); see ``discovery.ipam``.

The token is a ``SecretStr`` throughout, so logging or printing a connection
cannot reveal it. Use a read-only API token.
"""

from __future__ import annotations

import threading
from collections.abc import Mapping
from typing import Literal

from netpqc.discovery.ipam import IPAM_KINDS, IpamClient, IpamKind, IpamSettings
from netpqc.discovery.model_driven import HttpGet

Origin = Literal["session", "environment"]


class IpamConnections:
    """Session connections layered over the environment configuration."""

    def __init__(self, environ: Mapping[str, str] | None = None) -> None:
        self._environ = environ
        self._session: dict[IpamKind, IpamSettings] = {}
        self._lock = threading.Lock()
        # Tests replace this to avoid real HTTP.
        self.http_get: HttpGet | None = None

    def connect(self, settings: IpamSettings) -> None:
        with self._lock:
            self._session[settings.kind] = settings

    def disconnect(self, kind: IpamKind) -> bool:
        """Forget the session connection for ``kind``; False if there was none."""
        with self._lock:
            return self._session.pop(kind, None) is not None

    def _settings(self, kind: IpamKind) -> tuple[IpamSettings, Origin] | None:
        with self._lock:
            session = self._session.get(kind)
        if session is not None:
            return session, "session"
        configured = IpamSettings.from_env(self._environ, kind)  # may raise ValueError
        return (configured, "environment") if configured is not None else None

    def listing(self) -> list[tuple[IpamSettings, Origin]]:
        """Every usable connection, NetBox first. A broken environment entry is left out."""
        found: list[tuple[IpamSettings, Origin]] = []
        for kind in IPAM_KINDS:
            try:
                entry = self._settings(kind)
            except ValueError:
                continue
            if entry is not None:
                found.append(entry)
        return found

    def build(self, settings: IpamSettings) -> IpamClient:
        return IpamClient(settings, http_get=self.http_get)

    def client(self, kind: IpamKind | None = None) -> IpamClient | None:
        """A client for ``kind`` (default: NetBox if connected, else Nautobot); None if none.

        Raises:
            ValueError: if the environment configuration for it is invalid.
        """
        for candidate in (kind,) if kind else IPAM_KINDS:
            entry = self._settings(candidate)
            if entry is not None:
                return self.build(entry[0])
        return None
