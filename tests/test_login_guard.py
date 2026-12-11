"""Login lockout safeguards: one attempt per login, and no repeats against refusing devices.

A refused login counts toward a lockout on the device and, with a central directory, on the
account. These tests use a real local SSH server that counts authentication attempts, so
"tries once" is measured on the wire rather than assumed.
"""

from __future__ import annotations

import io
import socket
import threading
import time
from collections.abc import Iterator
from typing import Any

import paramiko
import pytest

from netpqc.collectors import DeviceCredentials, LinuxCollector
from netpqc.collectors.base import CollectorAuthenticationError, CollectorConnectionError
from netpqc.core.loginguard import (
    LOGIN_FAILED_NOTE,
    LoginGuard,
    LoginSkipped,
    default_guard,
    reset_default_guard,
)
from netpqc.core.observations import SshProbeResult
from netpqc.core.vault import EnvCredentialProvider
from netpqc.discovery import DiscoveryOrchestrator
from netpqc.discovery.methods import HostTarget, normalize_methods
from netpqc.discovery.model_driven import ModelDrivenResult, NetconfCollector, _paramiko_channel
from netpqc.discovery.orchestrator import HostCollectionError

PASSWORD = "not-a-real-password-123"
OTHER_PASSWORD = "a-different-fake-password-456"
CREDS = DeviceCredentials(username="audit", password=PASSWORD)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _refuse(guard: LoginGuard, address: str, creds: DeviceCredentials = CREDS) -> None:
    with pytest.raises(CollectorAuthenticationError):
        with guard.login(address, creds):
            raise CollectorAuthenticationError("refused")


# -- the guard ------------------------------------------------------------------------------


def test_a_refused_login_is_not_tried_again_on_that_host() -> None:
    guard = LoginGuard()
    _refuse(guard, "192.0.2.1")
    with pytest.raises(LoginSkipped, match="rejected by 192.0.2.1"):
        with guard.login("192.0.2.1", CREDS):
            pytest.fail("the login must not be attempted")


def test_the_skip_message_never_contains_the_secret() -> None:
    guard = LoginGuard()
    _refuse(guard, "192.0.2.1")
    with pytest.raises(LoginSkipped) as caught:
        with guard.login("192.0.2.1", CREDS):
            pass
    assert PASSWORD not in str(caught.value)


def test_a_changed_password_is_a_new_login_and_is_tried() -> None:
    guard = LoginGuard()
    _refuse(guard, "192.0.2.1")
    fixed = DeviceCredentials(username="audit", password=OTHER_PASSWORD)
    with guard.login("192.0.2.1", fixed):
        pass  # no LoginSkipped


def test_a_refusal_by_one_host_does_not_bar_the_login_on_another() -> None:
    guard = LoginGuard()
    _refuse(guard, "192.0.2.1")
    with guard.login("192.0.2.2", CREDS):
        pass


def test_the_hold_expires() -> None:
    clock = Clock()
    guard = LoginGuard(hold_minutes=10, clock=clock)
    _refuse(guard, "192.0.2.1")
    clock.now += 9 * 60
    with pytest.raises(LoginSkipped):
        with guard.login("192.0.2.1", CREDS):
            pass
    clock.now += 2 * 60
    with guard.login("192.0.2.1", CREDS):
        pass


def test_consecutive_refusals_trip_the_breaker_across_hosts() -> None:
    guard = LoginGuard(max_failures=3)
    for last in (1, 2, 3):
        _refuse(guard, f"192.0.2.{last}")
    with pytest.raises(LoginSkipped, match="3 times in a row"):
        with guard.login("192.0.2.99", CREDS):
            pytest.fail("a fourth host must not see the login")
    # A different account is unaffected.
    with guard.login("192.0.2.99", DeviceCredentials(username="other", password=PASSWORD)):
        pass


def test_the_breaker_resets_after_the_hold() -> None:
    clock = Clock()
    guard = LoginGuard(max_failures=2, hold_minutes=5, clock=clock)
    _refuse(guard, "192.0.2.1")
    _refuse(guard, "192.0.2.2")
    clock.now += 6 * 60
    with guard.login("192.0.2.3", CREDS):
        pass


def test_an_accepted_login_resets_the_failure_count() -> None:
    guard = LoginGuard(max_failures=2)
    _refuse(guard, "192.0.2.1")
    with guard.login("192.0.2.2", CREDS):
        pass
    _refuse(guard, "192.0.2.3")  # one in a row again, not two
    with guard.login("192.0.2.4", CREDS):
        pass


def test_inconclusive_outcomes_count_as_neither() -> None:
    guard = LoginGuard(max_failures=1)
    with pytest.raises(CollectorConnectionError):
        with guard.login("192.0.2.1", CREDS):
            raise CollectorConnectionError("timed out")  # never reached the password check
    with guard.login("192.0.2.1", CREDS) as attempt:  # tried again: nothing was refused
        attempt.inconclusive()
    with guard.login("192.0.2.2", CREDS):
        pass


def test_a_refusal_reported_without_raising_counts() -> None:
    guard = LoginGuard()
    with guard.login("192.0.2.1", CREDS) as attempt:
        attempt.rejected()  # Redfish reports a 401 as a result, not an exception
    with pytest.raises(LoginSkipped):
        with guard.login("192.0.2.1", CREDS):
            pass


def test_an_unproven_login_is_tried_on_one_host_at_a_time() -> None:
    guard = LoginGuard()
    inside = 0
    peak = 0
    lock = threading.Lock()

    def attempt(host: str) -> None:
        nonlocal inside, peak
        try:
            with guard.login(host, CREDS):
                with lock:
                    inside += 1
                    peak = max(peak, inside)
                time.sleep(0.02)
                with lock:
                    inside -= 1
                raise CollectorAuthenticationError("refused")
        except (CollectorAuthenticationError, LoginSkipped):
            pass

    threads = [threading.Thread(target=attempt, args=(f"192.0.2.{n}",)) for n in range(1, 9)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert peak == 1


def test_a_wrong_password_reaches_few_hosts_however_many_are_scanned() -> None:
    guard = LoginGuard(max_failures=3)
    reached: list[str] = []

    def attempt(host: str) -> None:
        try:
            with guard.login(host, CREDS):
                reached.append(host)
                raise CollectorAuthenticationError("refused")
        except (CollectorAuthenticationError, LoginSkipped):
            pass

    threads = [threading.Thread(target=attempt, args=(f"192.0.2.{n}",)) for n in range(1, 201)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(reached) == 3


def test_a_proven_login_runs_concurrently_but_within_the_cap() -> None:
    guard = LoginGuard(max_logins=2)
    with guard.login("192.0.2.1", CREDS):
        pass  # accepted once: no longer serialized
    inside = 0
    peak = 0
    lock = threading.Lock()

    def attempt(host: str) -> None:
        nonlocal inside, peak
        with guard.login(host, CREDS):
            with lock:
                inside += 1
                peak = max(peak, inside)
            time.sleep(0.03)
            with lock:
                inside -= 1

    threads = [threading.Thread(target=attempt, args=(f"192.0.2.{n}",)) for n in range(2, 12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert 1 < peak <= 2


def test_the_limits_come_from_the_environment() -> None:
    guard = LoginGuard.from_env(
        {"NETPQC_AUTH_MAX_FAILURES": "1", "NETPQC_AUTH_FAILURE_HOLD": "1", "NETPQC_MAX_LOGINS": "2"}
    )
    _refuse(guard, "192.0.2.1")
    with pytest.raises(LoginSkipped, match="1 times in a row"):
        with guard.login("192.0.2.2", CREDS):
            pass


def test_nonsense_limits_are_refused() -> None:
    with pytest.raises(ValueError):
        LoginGuard(max_failures=0)
    with pytest.raises(ValueError):
        LoginGuard(hold_minutes=0)


def test_the_default_guard_is_shared_until_reset() -> None:
    first = default_guard()
    assert default_guard() is first
    reset_default_guard()
    assert default_guard() is not first


# -- a real SSH server that counts authentication attempts ------------------------------------


class _CountingServer(paramiko.ServerInterface):
    def __init__(self, counts: dict[str, int], accept_password: str | None) -> None:
        self.counts = counts
        self.accept_password = accept_password

    def get_allowed_auths(self, username: str) -> str:
        return "password,publickey"

    def check_auth_none(self, username: str) -> int:
        self.counts["none"] += 1
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username: str, password: str) -> int:
        self.counts["password"] += 1
        if self.accept_password is not None and password == self.accept_password:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        self.counts["publickey"] += 1
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind: str, chanid: int) -> int:
        return paramiko.OPEN_SUCCEEDED


class _Sshd:
    def __init__(self, accept_password: str | None = None) -> None:
        self.counts = {"none": 0, "password": 0, "publickey": 0}
        self.accept_password = accept_password
        self.host_key = paramiko.RSAKey.generate(2048)
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self.port: int = self._sock.getsockname()[1]
        self._transports: list[paramiko.Transport] = []
        threading.Thread(target=self._serve, daemon=True).start()

    @property
    def attempts(self) -> int:
        """Password and key submissions: the ones a lockout counter counts."""
        return self.counts["password"] + self.counts["publickey"]

    def _serve(self) -> None:
        while True:
            try:
                client, _ = self._sock.accept()
            except OSError:
                return
            transport = paramiko.Transport(client)
            transport.add_server_key(self.host_key)
            self._transports.append(transport)
            try:
                transport.start_server(server=_CountingServer(self.counts, self.accept_password))
            except (paramiko.SSHException, EOFError, OSError):
                pass

    def close(self) -> None:
        self._sock.close()
        for transport in self._transports:
            transport.close()


@pytest.fixture
def sshd() -> Iterator[_Sshd]:
    server = _Sshd()
    yield server
    server.close()


def _pem() -> str:
    out = io.StringIO()
    paramiko.RSAKey.generate(2048).write_private_key(out)
    return out.getvalue()


def test_a_refused_password_is_submitted_once_by_the_linux_collector(sshd: _Sshd) -> None:
    collector = LinuxCollector("127.0.0.1", CREDS, port=sshd.port, connect_timeout=5)
    with pytest.raises(CollectorAuthenticationError) as caught:
        collector.connect()
    time.sleep(0.2)
    assert sshd.attempts == 1
    assert sshd.counts["publickey"] == 0
    assert "not retried" in str(caught.value)
    assert PASSWORD not in str(caught.value)


def test_a_key_login_offers_only_the_key_even_with_a_password_configured(
    sshd: _Sshd,
) -> None:
    both = DeviceCredentials.model_validate(
        {"username": "audit", "password": PASSWORD, "private_key": _pem()}
    )
    collector = LinuxCollector("127.0.0.1", both, port=sshd.port, connect_timeout=5)
    with pytest.raises(CollectorAuthenticationError):
        collector.connect()
    time.sleep(0.2)
    assert sshd.counts["publickey"] == 1
    assert sshd.counts["password"] == 0  # no fallback: a second failure on the device


def test_a_refused_netconf_login_is_submitted_once(sshd: _Sshd) -> None:
    with pytest.raises(CollectorAuthenticationError, match="not retried"):
        _paramiko_channel("127.0.0.1", sshd.port, CREDS, 5)
    time.sleep(0.2)
    assert sshd.attempts == 1


def test_an_accepted_password_is_submitted_once() -> None:
    server = _Sshd(accept_password=PASSWORD)
    try:
        collector = LinuxCollector("127.0.0.1", CREDS, port=server.port, connect_timeout=5)
        collector.connect()
        collector.disconnect()
        time.sleep(0.2)
        assert server.attempts == 1
    finally:
        server.close()


def test_an_unreachable_host_is_a_connection_error_not_a_refusal() -> None:
    free = socket.socket()
    free.bind(("127.0.0.1", 0))
    port = free.getsockname()[1]
    free.close()
    guard = LoginGuard(max_failures=1)
    with pytest.raises(CollectorConnectionError) as caught:
        with guard.login("127.0.0.1", CREDS):
            LinuxCollector("127.0.0.1", CREDS, port=port, connect_timeout=2).connect()
    assert not isinstance(caught.value, CollectorAuthenticationError)
    with guard.login("127.0.0.1", CREDS):  # not barred: nothing was refused
        pass


# -- through the orchestrator ------------------------------------------------------------------


class _RefusingCollector(LinuxCollector):
    connects = 0

    def connect(self) -> None:
        type(self).connects += 1
        raise CollectorAuthenticationError(
            f"Authentication to {self.host} failed for user 'audit'; the login is not retried"
        )


class _CountingNetconf(NetconfCollector):
    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    def collect(
        self, address: str, credentials: DeviceCredentials, vendor: str | None = None
    ) -> ModelDrivenResult:
        self.calls += 1
        return ModelDrivenResult(source="netconf")


def _provider() -> EnvCredentialProvider:
    return EnvCredentialProvider(
        {"NETPQC_DEVICE_USERNAME": "audit", "NETPQC_DEVICE_PASSWORD": PASSWORD}
    )


def _refusing_factory(
    address: str, creds: DeviceCredentials, vendor: str, settings: Any
) -> _RefusingCollector:
    return _RefusingCollector(address, creds)


class _BannerOnly:
    """An SSH prober that sees a banner and nothing else, so the host has data to report."""

    def probe(self, address: str, port: int = 22) -> SshProbeResult:
        return SshProbeResult(banner="SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3")


def _orchestrator(**kwargs: Any) -> DiscoveryOrchestrator:
    return DiscoveryOrchestrator(
        _provider(), collector_factory=_refusing_factory, ssh_prober=_BannerOnly(), **kwargs
    )


def test_a_refused_ssh_login_stops_netconf_with_the_same_login() -> None:
    _RefusingCollector.connects = 0
    netconf = _CountingNetconf()
    target = HostTarget("192.0.2.10", "linux", normalize_methods(["ssh_probe", "ssh", "netconf"]))
    snapshot = _orchestrator(netconf=netconf).collect_target(target)
    assert _RefusingCollector.connects == 1
    assert netconf.calls == 0  # the same account would be refused a second time
    failures = [n for n in snapshot.notes if n.startswith(f"{LOGIN_FAILED_NOTE}: ")]
    assert len(failures) == 2
    assert any("netconf" in n for n in failures)
    assert all(PASSWORD not in n for n in snapshot.notes)


def test_a_rescan_does_not_retry_a_refused_login() -> None:
    _RefusingCollector.connects = 0
    target = HostTarget("192.0.2.10", "linux", normalize_methods(["ssh_probe", "ssh"]))
    _orchestrator().collect_target(target)
    snapshot = _orchestrator().collect_target(target)  # a new scan, same process
    assert _RefusingCollector.connects == 1
    assert any("not attempted" in n for n in snapshot.notes)


def test_a_login_only_plan_fails_the_host_without_a_second_attempt() -> None:
    _RefusingCollector.connects = 0
    orchestrator = DiscoveryOrchestrator(
        _provider(), collector_factory=_refusing_factory, netconf=_CountingNetconf()
    )
    target = HostTarget("192.0.2.10", "linux", normalize_methods(["ssh", "netconf"]))
    with pytest.raises(HostCollectionError, match="not retried"):
        orchestrator.collect_target(target)
    assert _RefusingCollector.connects == 1


def test_the_cli_path_reports_a_refusal_as_a_login_failure() -> None:
    orchestrator = DiscoveryOrchestrator(_provider(), collector_factory=_refusing_factory)
    result = orchestrator.collect_many([("192.0.2.10", "linux")])["192.0.2.10"]
    assert isinstance(result, HostCollectionError)
    assert result.login_failed
    assert PASSWORD not in str(result)


# -- coverage wording --------------------------------------------------------------------------


def test_coverage_says_the_login_was_refused_not_that_none_was_used() -> None:
    from netpqc.evaluators.coverage import host_coverage

    coverage = host_coverage(
        vendor="linux",
        sources={"ssh": "ssh_probe"},
        rules_matched=1,
        error=None,
        rules_vendors={"linux"},
        collector_vendors={"linux", "cisco"},
        login_failures=["ssh: Authentication to 192.0.2.10 failed; the login is not retried"],
    )
    text = " ".join(coverage.gaps)
    assert "refused" in text and "not retried" in text
    assert "No device login was used" not in text
