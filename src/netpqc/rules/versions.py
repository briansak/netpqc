"""Tolerant version comparison for network OS version strings.

Only the numeric parts are compared, so "17.03.04" -> (17, 3, 4) and
"15.2(4)E10" -> (15, 2, 4, 10). This is approximate: release train letters
(the "E" in 15.2(4)E10) are ignored. That is good enough for floor checks but
should not be used to order releases across different trains.
"""

from __future__ import annotations

import re
from itertools import zip_longest


def parse_version(text: str) -> tuple[int, ...] | None:
    """Return the numeric components of a version string, or None if it has none."""
    parts = re.findall(r"\d+", text)
    return tuple(int(p) for p in parts) if parts else None


def version_at_least(version: str | None, minimum: str) -> bool | None:
    """True if ``version`` >= ``minimum``; None if ``version`` is missing or unparseable."""
    if version is None:
        return None
    have = parse_version(version)
    want = parse_version(minimum)
    if have is None or want is None:
        return None
    # Pad with zeros so (17, 3) compares equal to (17, 3, 0).
    pairs = list(zip_longest(have, want, fillvalue=0))
    return tuple(a for a, _ in pairs) >= tuple(b for _, b in pairs)


_TLS_VERSION = re.compile(r"(ssl|tls)?v?(\d+)(?:\.(\d+))?")


def parse_tls_version(text: str) -> tuple[int, int] | None:
    """Parse "1.3", "TLSv1.2", "TLS 1.0", "TLSv1" or "SSLv3" into a comparable tuple.

    SSL versions map to (0, n) so they sort below every TLS version.
    Returns None for anything unrecognized.
    """
    m = _TLS_VERSION.fullmatch(re.sub(r"[\s_]", "", text.lower()))
    if not m:
        return None
    major, minor = int(m.group(2)), int(m.group(3) or 0)
    if m.group(1) == "ssl":
        return (0, major)
    return (major, minor)
