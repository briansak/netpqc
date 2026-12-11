"""Evidence transcripts: what a credential-less probe sent and what came back, in order.

Each probe records one ``ProbeStep`` per exchange (connect, hello, reply). Text is
summarized for people (message names and algorithm lists), never raw bytes or
key material, and is cut to a bounded size because it comes from the device.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from netpqc.core.observations import ProbeStep, StepOutcome

MAX_STEPS = 96
MAX_TEXT = 4000
MAX_TITLE = 160

Clock = Callable[[], datetime]


def _now() -> datetime:
    return datetime.now(UTC)


def clean(text: str | None, limit: int = MAX_TEXT) -> str | None:
    """Printable text only (device strings may carry control bytes), cut to ``limit``."""
    if text is None:
        return None
    printable = "".join(c if c.isprintable() or c in "\n\t" else "\ufffd" for c in text)
    if len(printable) > limit:
        printable = printable[: limit - 1] + "…"
    return printable


def name_list(label: str, names: list[str]) -> str:
    """'kex:\\n  a\\n  b' — an algorithm list the way the transcript shows it."""
    if not names:
        return f"{label}: (none)"
    return f"{label}:\n" + "\n".join(f"  {n}" for n in names)


class Transcript:
    def __init__(self, clock: Clock = _now, limit: int = MAX_STEPS) -> None:
        self.clock = clock
        self.limit = limit
        self.steps: list[ProbeStep] = []
        self.dropped = 0

    def now(self) -> datetime:
        return self.clock()

    def add(
        self,
        title: str,
        *,
        sent: str | None = None,
        received: str | None = None,
        outcome: StepOutcome = "info",
        at: datetime | None = None,
    ) -> None:
        if len(self.steps) >= self.limit:
            self.dropped += 1
            return
        self.steps.append(
            ProbeStep(
                at=at or self.clock(),
                title=clean(title, MAX_TITLE) or "",
                sent=clean(sent),
                received=clean(received),
                outcome=outcome,
            )
        )

    def result(self) -> list[ProbeStep]:
        """The recorded steps, with a closing note if the step limit cut the transcript."""
        steps = list(self.steps)
        if self.dropped:
            steps.append(
                ProbeStep(
                    at=self.clock(),
                    title=f"{self.dropped} more exchange(s) not recorded (transcript limit)",
                )
            )
        return steps
