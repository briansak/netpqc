"""Limits on device login attempts, so a scan cannot lock accounts out.

A refused login counts toward a lockout on the device and, with TACACS+, RADIUS or a
directory, on the account everywhere at once. A wrong shared password sent to 200 devices
is 200 failures on one account. The guard enforces, for every authenticated method
(CLI, NETCONF, RESTCONF, Redfish):

* **One failure per host and login.** After a rejection, the same login is not tried again
  on that host, by any method or scan, until ``hold`` has passed. A changed password, key or
  username is a different login and is tried. The guard keeps this in the server process
  only; a fingerprint of the login (salted, never stored) is all it remembers.
* **A stop when a login keeps failing.** After ``max_failures`` rejections in a row, across
  hosts, the login is not tried on any other host until ``hold`` has passed: if it fails on
  three devices, it will fail on the rest, and the account is better left alone.
* **A proof first.** Until a login has been accepted once, attempts with it run one at a
  time, so a wrong password cannot be sent to a dozen hosts before the first answer is in.
* **A cap on concurrent logins** (``max_logins``), so a large scan does not burst the AAA
  server.

Only a refusal counts (``CollectorAuthenticationError``). A timeout or a refused connection
says nothing about the account, so it is neither a failure nor a success.
"""

from __future__ import annotations

import hashlib
import os
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field

from netpqc.collectors.base import (
    CollectorAuthenticationError,
    CollectorError,
    DeviceCredentials,
)

# Prefix of the snapshot note for a refused (or barred) login; coverage reports key on it.
LOGIN_FAILED_NOTE = "Login failed"
DEFAULT_MAX_FAILURES = 3
DEFAULT_HOLD_MINUTES = 30.0
DEFAULT_MAX_LOGINS = 4

__all__ = [
    "LOGIN_FAILED_NOTE",
    "Attempt",
    "LoginGuard",
    "LoginSkipped",
    "default_guard",
    "reset_default_guard",
]


class LoginSkipped(CollectorError):
    """A login was not attempted because an earlier attempt already failed.

    The message is safe to store and show: it names the host and timing, never a secret.
    """


@dataclass
class _Login:
    gate: threading.Lock = field(default_factory=threading.Lock)
    proven: bool = False  # accepted at least once
    failures: int = 0  # rejections in a row, across hosts
    tripped_at: float | None = None
    last_host: str = ""


class Attempt:
    """The outcome of one login attempt. Left unset, it counts as accepted on a clean exit.

    ``CollectorAuthenticationError`` raised inside the block counts as a rejection; any other
    exception is inconclusive. Code that reports a refusal without raising (Redfish) calls
    ``rejected()``; code that never reached the login calls ``inconclusive()``.
    """

    def __init__(self) -> None:
        self.outcome: str | None = None

    def accepted(self) -> None:
        self.outcome = "accepted"

    def rejected(self) -> None:
        self.outcome = "rejected"

    def inconclusive(self) -> None:
        self.outcome = "inconclusive"


def _minutes(seconds: float) -> str:
    minutes = seconds / 60
    return f"{minutes:.0f} min" if minutes >= 1 else f"{seconds:.0f} s"


class LoginGuard:
    """See the module docstring. Thread safe; one instance covers a server process."""

    def __init__(
        self,
        *,
        max_failures: int = DEFAULT_MAX_FAILURES,
        hold_minutes: float = DEFAULT_HOLD_MINUTES,
        max_logins: int = DEFAULT_MAX_LOGINS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_failures < 1 or max_logins < 1 or hold_minutes <= 0:
            raise ValueError("max_failures and max_logins must be at least 1, and hold positive")
        self._max_failures = max_failures
        self._hold = hold_minutes * 60
        self._clock = clock
        self._salt = os.urandom(16)  # fingerprints cannot be compared across processes
        self._lock = threading.Lock()
        self._logins: dict[str, _Login] = {}
        self._rejected: dict[tuple[str, str], float] = {}  # (address, fingerprint) -> when
        self._slots = threading.BoundedSemaphore(max_logins)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> LoginGuard:
        env = os.environ if environ is None else environ
        return cls(
            max_failures=int(env.get("NETPQC_AUTH_MAX_FAILURES", DEFAULT_MAX_FAILURES)),
            hold_minutes=float(env.get("NETPQC_AUTH_FAILURE_HOLD", DEFAULT_HOLD_MINUTES)),
            max_logins=int(env.get("NETPQC_MAX_LOGINS", DEFAULT_MAX_LOGINS)),
        )

    def _fingerprint(self, credentials: DeviceCredentials) -> str:
        digest = hashlib.sha256(self._salt)
        secrets = (
            credentials.password,
            credentials.enable_secret,
            credentials.private_key,
            credentials.key_passphrase,
            credentials.certificate,
        )
        for part in (credentials.username, *(s.get_secret_value() if s else "" for s in secrets)):
            digest.update(part.encode())
            digest.update(b"\0")
        return digest.hexdigest()[:24]

    def _blocked(self, address: str, fingerprint: str, login: _Login) -> str | None:
        """Why this attempt must not be made, or None. Call with ``self._lock`` held."""
        now = self._clock()
        key = (address, fingerprint)
        rejected_at = self._rejected.get(key)
        if rejected_at is not None:
            if now - rejected_at < self._hold:
                return (
                    f"this login was rejected by {address} {_minutes(now - rejected_at)} ago "
                    f"and is not tried again for {_minutes(self._hold)}"
                )
            del self._rejected[key]
        if login.tripped_at is not None:
            if now - login.tripped_at < self._hold:
                return (
                    f"this login was rejected {login.failures} times in a row (last by "
                    f"{login.last_host}); no more hosts are tried with it for "
                    f"{_minutes(self._hold)}"
                )
            login.tripped_at, login.failures = None, 0
        return None

    def _record(self, address: str, fingerprint: str, login: _Login, outcome: str | None) -> None:
        with self._lock:
            if outcome == "accepted":
                login.proven, login.failures, login.tripped_at = True, 0, None
                self._rejected.pop((address, fingerprint), None)
            elif outcome == "rejected":
                now = self._clock()
                self._rejected[(address, fingerprint)] = now
                login.failures += 1
                login.last_host = address
                if login.failures >= self._max_failures:
                    login.tripped_at = now

    @contextmanager
    def login(self, address: str, credentials: DeviceCredentials) -> Iterator[Attempt]:
        """Wrap one login attempt. Raises ``LoginSkipped`` instead of yielding when barred."""
        fingerprint = self._fingerprint(credentials)
        with self._lock:
            login = self._logins.setdefault(fingerprint, _Login())
        serialize = not login.proven
        if serialize:
            login.gate.acquire()  # until one host accepts this login, one attempt at a time
        try:
            with self._lock:
                reason = self._blocked(address, fingerprint, login)
            if reason is not None:
                raise LoginSkipped(f"login to {address} not attempted: {reason}")
            with self._slots:
                attempt = Attempt()
                try:
                    yield attempt
                except CollectorAuthenticationError:
                    attempt.rejected()
                    raise
                except BaseException:
                    if attempt.outcome is None:
                        attempt.inconclusive()
                    raise
                else:
                    if attempt.outcome is None:
                        attempt.accepted()
                finally:
                    self._record(address, fingerprint, login, attempt.outcome)
        finally:
            if serialize:
                login.gate.release()


_default: LoginGuard | None = None
_default_lock = threading.Lock()


def default_guard() -> LoginGuard:
    """The guard shared by every scan in this process, so a rescan sees earlier failures."""
    global _default
    with _default_lock:
        if _default is None:
            _default = LoginGuard.from_env()
        return _default


def reset_default_guard() -> None:
    """Forget every recorded outcome (tests, or after an operator fixes an account)."""
    global _default
    with _default_lock:
        _default = None
