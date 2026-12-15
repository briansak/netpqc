import socket
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from netpqc.collectors.base import PlatformInfo
from netpqc.core.loginguard import reset_default_guard
from netpqc.db import session as db_session
from netpqc.evaluators import GateResult, apply_gates
from netpqc.rules import RulesLoader, RulesRegistry

GateFactory = Callable[..., GateResult]

_real_create_connection = socket.create_connection
_real_connect = socket.socket.connect
_real_connect_ex = socket.socket.connect_ex
_real_sendto = socket.socket.sendto
_LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def _check(address: object) -> None:
    # AF_UNIX addresses are paths (str/bytes) and never leave the machine.
    if isinstance(address, tuple) and address[0] not in _LOOPBACK:
        raise AssertionError(f"Test attempted a network connection to {address[0]}")


@pytest.fixture(autouse=True)
def _no_outbound_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests must never contact real devices: only loopback connections are allowed.

    Covers TCP (create_connection, connect) and UDP (connect, sendto) sockets.
    """

    def guarded(address: tuple[str, int], *args: object, **kwargs: object) -> socket.socket:
        _check(address)
        return _real_create_connection(address, *args, **kwargs)  # type: ignore[arg-type]

    def connect(self: socket.socket, address: object) -> None:
        _check(address)
        _real_connect(self, address)  # type: ignore[arg-type]

    def connect_ex(self: socket.socket, address: object) -> int:
        _check(address)
        return _real_connect_ex(self, address)  # type: ignore[arg-type]

    def sendto(self: socket.socket, data: bytes, *args: object) -> int:
        _check(args[-1] if args else None)
        return _real_sendto(self, data, *args)  # type: ignore[call-overload,no-any-return]

    monkeypatch.setattr(socket, "create_connection", guarded)
    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket.socket, "sendto", sendto)


@pytest.fixture(autouse=True)
def _fresh_login_guard() -> Iterator[None]:
    """The login guard remembers refused logins for the whole process; tests start clean."""
    reset_default_guard()
    yield
    reset_default_guard()


@pytest.fixture(scope="session")
def registry() -> RulesRegistry:
    return RulesLoader().load_all()


@pytest.fixture()
def gate_for(registry: RulesRegistry) -> GateFactory:
    """Build a GateResult for a Cisco device. Defaults pass every gate."""

    def make(
        version: str | None = "17.15.01",
        os_name: str = "IOS-XE",
        model: str | None = "C9300-48P",
    ) -> GateResult:
        info = PlatformInfo(vendor="cisco", os_name=os_name, os_version=version, model=model)
        return apply_gates(info, registry)

    return make


ClientFactory = Callable[..., TestClient]


@pytest.fixture()
def make_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ClientFactory]:
    """Start the API on a fresh SQLite database with extra environment variables.

    Background tasks finish before each request call returns.
    """
    monkeypatch.setenv("NETPQC_DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    # Never probe the developer's real keychain or devices from API tests.
    monkeypatch.setenv("NETPQC_USE_MOCK", "true")
    for name in (
        "NETPQC_API_KEYS",
        "NETPQC_LOCAL_ONLY",
        "NETPQC_UPDATE_CHECK",
        "NETPQC_UPDATE_REPO",
        "NETPQC_SNMP_USERNAME",
        "NETPQC_SNMP_COMMUNITY",
        "NETPQC_NETBOX_URL",
        "NETPQC_NETBOX_TOKEN",
        "NETPQC_NAUTOBOT_URL",
        "NETPQC_NAUTOBOT_TOKEN",
    ):
        monkeypatch.delenv(name, raising=False)
    # Engine and session factory are cached, so reset them for this test's database.
    db_session.get_engine.cache_clear()
    db_session._session_factory.cache_clear()

    from netpqc.api.main import app

    with ExitStack() as stack:

        def make(**env: str) -> TestClient:
            for name, value in env.items():
                monkeypatch.setenv(name, value)
            return stack.enter_context(TestClient(app))

        yield make

    db_session.get_engine.cache_clear()
    db_session._session_factory.cache_clear()


@pytest.fixture()
def client(make_client: ClientFactory) -> TestClient:
    """API client with authentication disabled."""
    return make_client()
