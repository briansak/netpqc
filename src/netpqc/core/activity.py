"""Live "what is the scan doing right now": host and service steps for the dashboard.

The runner binds an ``ActivityBoard`` for the scan to a context variable. Code that
contacts a host wraps each step in ``with activity(address, "TLS probe", "tcp/443")``:
the board lists the steps in progress, and keeps the last few finished ones with
their duration and outcome. Without a bound board ``activity`` does nothing, so
collectors, tests and the CLI are unaffected.

The context variable is copied into worker threads by ``asyncio.to_thread``, so a
step started on a collection thread lands on the right scan's board even when
several scans run in one process. Boards are in memory and per process: the
dashboard reads them through the progress stream (``ui.events``). Only
addresses and fixed service labels are recorded, never credentials or responses.
"""

from __future__ import annotations

import contextvars
import threading
import time
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field

MAX_ACTIVE = 24  # steps returned by ``snapshot`` (the rest are only counted)
MAX_RECENT = 12  # finished steps kept


@dataclass
class Step:
    address: str
    service: str  # "TLS probe"
    detail: str  # "tcp/443"
    started: float  # epoch seconds
    outcome: str = "done"  # "done" or "failed"; set before the step ends
    seconds: float = 0.0  # duration, set when it ends


@dataclass(frozen=True)
class ActivitySnapshot:
    active: list[Step]
    active_count: int
    recent: list[Step]  # newest first


@dataclass
class ActivityBoard:
    """Thread-safe record of the steps in progress and the last finished ones."""

    _lock: threading.Lock = field(default_factory=threading.Lock)
    _active: dict[int, Step] = field(default_factory=dict)
    _recent: deque[Step] = field(default_factory=lambda: deque(maxlen=MAX_RECENT))
    _next: int = 0

    def begin(self, address: str, service: str, detail: str = "") -> tuple[int, Step]:
        step = Step(address, service, detail, time.time())
        with self._lock:
            self._next += 1
            key = self._next
            self._active[key] = step
        return key, step

    def end(self, key: int) -> None:
        with self._lock:
            step = self._active.pop(key, None)
            if step is not None:
                step.seconds = max(0.0, time.time() - step.started)
                self._recent.appendleft(step)

    def snapshot(self) -> ActivitySnapshot:
        with self._lock:
            steps = sorted(self._active.values(), key=lambda s: s.started)
            return ActivitySnapshot(steps[:MAX_ACTIVE], len(steps), list(self._recent))


_current: contextvars.ContextVar[ActivityBoard | None] = contextvars.ContextVar(
    "netpqc_activity", default=None
)
_boards: dict[int, ActivityBoard] = {}
_boards_lock = threading.Lock()


@contextmanager
def scan_activity(scan_id: int) -> Iterator[ActivityBoard]:
    """Record activity for ``scan_id`` while the block runs (the scan's runner uses this)."""
    board = ActivityBoard()
    with _boards_lock:
        _boards[scan_id] = board
    token = _current.set(board)
    try:
        yield board
    finally:
        _current.reset(token)
        with _boards_lock:
            if _boards.get(scan_id) is board:
                del _boards[scan_id]


def board_for(scan_id: int) -> ActivityBoard | None:
    """The live board of a running scan in this process, if any."""
    with _boards_lock:
        return _boards.get(scan_id)


class StepHandle:
    """Lets the code inside ``activity`` mark the step as failed."""

    def __init__(self, step: Step | None) -> None:
        self._step = step

    def fail(self) -> None:
        if self._step is not None:
            self._step.outcome = "failed"


@contextmanager
def activity(address: str, service: str, detail: str = "") -> Iterator[StepHandle]:
    """One step against ``address``; an exception that escapes marks it failed."""
    board = _current.get()
    if board is None:
        yield StepHandle(None)
        return
    key, step = board.begin(address, service, detail)
    handle = StepHandle(step)
    try:
        yield handle
    except BaseException:
        handle.fail()
        raise
    finally:
        board.end(key)
