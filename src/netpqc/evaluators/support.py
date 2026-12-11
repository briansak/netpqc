"""Support versus enforcement: does the device accept a compliant option at all?

A tier says how far an endpoint is from the standard. It does not say what fixes it, and the
two fixes are different jobs:

- ``configurable``  a compliant option is already accepted next to non-compliant ones
                    (AES-256-GCM next to AES-128-CBC, ML-KEM next to X25519, TLS 1.3 next to
                    TLS 1.2). A configuration change removes the rest; no upgrade is needed.
- ``unsupported``   no compliant option is accepted. Configuration cannot add one: the
                    software or firmware must be upgraded, or the device replaced or isolated.
- ``enforced``      only compliant options are accepted.

Each ``SupportGroup`` is one independent choice the endpoint offers (SSH ciphers, the TLS
cipher suites of one listener, TLS versions, key exchange groups). A pillar's support is the
worst of its groups, since one group with no compliant option is enough to need an upgrade.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from netpqc.standards import Catalog

Support = Literal["enforced", "configurable", "unsupported"]
Topic = Literal["cipher", "tls_version", "kex"]

SUPPORT_LABELS: dict[Support, str] = {
    "enforced": "Enforced",
    "configurable": "Supported, not enforced",
    "unsupported": "Not supported",
}
# The kind of fix each state calls for, for columns and summaries.
SUPPORT_FIX: dict[Support, str] = {
    "enforced": "none",
    "configurable": "configuration",
    "unsupported": "upgrade or replace",
}
_RANK: dict[Support, int] = {"enforced": 0, "configurable": 1, "unsupported": 2}


class SupportGroup(BaseModel):
    """One choice an endpoint offers, and whether a compliant option is among the accepted."""

    model_config = ConfigDict(extra="forbid")

    label: str  # "TLS tcp/443 cipher suites"
    topic: Topic
    status: Support
    compliant: list[str] = Field(default_factory=list)  # accepted options that meet the standard
    non_compliant: list[str] = Field(default_factory=list)  # accepted options that do not


def _unique(names: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(names))


def build_group(
    label: str,
    topic: Topic,
    rated: Iterable[tuple[str, bool | None]],
    *,
    stand_in: Sequence[str] = (),
) -> SupportGroup | None:
    """Classify ``(name, meets_standard)`` pairs; ``None`` as the flag means unrated (skipped).

    ``stand_in`` names options that make a compliant one unnecessary, for example an AEAD
    cipher, which needs no separate MAC: a group of weak MACs next to AES-256-GCM can be
    fixed by configuration because the MAC is not used.
    """
    pairs = [(name, flag) for name, flag in rated if flag is not None]
    compliant = _unique(name for name, flag in pairs if flag)
    other = _unique(name for name, flag in pairs if not flag)
    if not compliant and not other:
        return None
    if not other:
        status: Support = "enforced"
    elif compliant or stand_in:
        status = "configurable"
        compliant = compliant or list(stand_in)
    else:
        status = "unsupported"
    return SupportGroup(
        label=label, topic=topic, status=status, compliant=compliant, non_compliant=other
    )


def worst_support(groups: Iterable[SupportGroup]) -> Support | None:
    worst: Support | None = None
    for group in groups:
        if worst is None or _RANK[group.status] > _RANK[worst]:
            worst = group.status
    return worst


def _join(names: list[str], limit: int = 8) -> str:
    shown = ", ".join(names[:limit])
    return shown + (f" and {len(names) - limit} more" if len(names) > limit else "")


def describe_group(group: SupportGroup, catalog: Catalog) -> str | None:
    """What to do about one group, or None when it needs nothing."""
    if group.status == "enforced":
        return None
    template = catalog.remediation.get("support", {}).get(f"{group.topic}_{group.status}")
    if template is None:
        return None
    return (
        template.replace("{label}", group.label)
        .replace("{compliant}", _join(group.compliant) or "none")
        .replace("{non_compliant}", _join(group.non_compliant))
    )


def remediation(groups: Iterable[SupportGroup], catalog: Catalog) -> str | None:
    """Fix text for every group that needs one, upgrades first (they are the bigger job)."""
    ordered = sorted(groups, key=lambda g: -_RANK[g.status])
    texts = [t for g in ordered if (t := describe_group(g, catalog))]
    return " ".join(texts) or None
