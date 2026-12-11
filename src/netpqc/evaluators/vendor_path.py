"""What the vendor documents for getting post-quantum protection on this platform.

For each pillar still on a classical key exchange, the platform's ``pqc_features`` (from its
rules file) give one note: the release that has the feature, how to enable it, or that the
vendor documents none. Notes sit with the pillar, like the preference notes, and never change
a tier. Each carries its source so a reader can check it.
"""

from __future__ import annotations

from netpqc.db.models import CnsaTier, MatrixPillar
from netpqc.rules import PlatformRules, PqcFeature
from netpqc.rules.versions import version_at_least

PROTOCOL_PILLARS: dict[str, MatrixPillar] = {
    "ssh": MatrixPillar.SSH_KEX,
    "tls": MatrixPillar.HTTPS_KEX,
    "ipsec": MatrixPillar.IKE_KEX,
}


def vendor_path_note(feature: PqcFeature, installed: str | None) -> str:
    """One sentence about one documented capability, given the installed version."""
    if feature.since is None:
        scope = f" ({feature.applies_to})" if feature.applies_to else ""
        return (
            f"Vendor path: no release is documented with {feature.feature}{scope}. "
            f"Source: {feature.source} (read {feature.checked_on})."
        )
    have = version_at_least(installed, feature.since)
    if have is True:
        state = f"present in the installed release {installed} (from {feature.since})"
    elif have is False:
        state = f"first in release {feature.since}; installed {installed}"
    else:
        state = f"first in release {feature.since}; installed release not known"
    parts = [f"Vendor path: {feature.feature} is {state}."]
    if feature.applies_to:
        parts.append(f"Applies to: {feature.applies_to}.")
    if feature.enable:
        parts.append(f"Enable: {feature.enable}.")
    parts.append(f"Source: {feature.source} (read {feature.checked_on}).")
    return " ".join(parts)


def vendor_path_notes(
    rules: PlatformRules | None,
    installed: str | None,
    tiers: dict[MatrixPillar, CnsaTier],
) -> dict[MatrixPillar, list[str]]:
    """Notes per pillar, only for pillars that are present and not already compliant."""
    notes: dict[MatrixPillar, list[str]] = {}
    if rules is None:
        return notes
    for feature in rules.pqc_features:
        pillar = PROTOCOL_PILLARS[feature.protocol]
        tier = tiers.get(pillar)
        if tier is None or tier is CnsaTier.COMPLIANT:
            continue
        notes.setdefault(pillar, []).append(vendor_path_note(feature, installed))
    return notes
