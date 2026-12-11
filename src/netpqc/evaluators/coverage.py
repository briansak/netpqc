"""How much of a host an assessment could see: the wire, vendor rules, or its configuration.

A readiness verdict is only as good as the evidence behind it, and the evidence differs a
lot by vendor. Three kinds exist, and the report says which a host had:

* **wire**: what the host answers to anyone on the network (SSH, TLS and IKE probes).
* **rules**: the vendor's rules matched, so firmware floors, hardware-refresh models and
  vendor remediation applied. That needs the OS name and version.
* **config**: a login (CLI, NETCONF or RESTCONF) read the device's own configuration.

The level is the deepest one reached (config, then rules, then wire); ``none`` means nothing
was assessed. The gaps spell out what is missing, so a host graded from the wire alone is
not mistaken for a fully assessed one.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from typing import Literal

from pydantic import BaseModel, Field

from netpqc.collectors import registered_vendors
from netpqc.core.loginguard import LOGIN_FAILED_NOTE
from netpqc.core.observations import (
    SOURCE_IKE_PROBE,
    SOURCE_MOCK,
    SOURCE_NETCONF,
    SOURCE_REDFISH,
    SOURCE_RESTCONF,
    SOURCE_SSH_CLI,
    SOURCE_SSH_PROBE,
    SOURCE_TLS_PROBE,
)
from netpqc.db.models import ScanHost
from netpqc.evaluators.host import default_registry

CoverageLevel = Literal["none", "wire", "rules", "config"]

COVERAGE_LABELS: dict[CoverageLevel, str] = {
    "none": "Not assessed",
    "wire": "Wire-graded",
    "rules": "Rule-graded",
    "config": "Config-graded",
}
# Sources that read the device's configuration through a login (the mock stands in for one).
LOGIN_SOURCES = frozenset({SOURCE_SSH_CLI, SOURCE_NETCONF, SOURCE_RESTCONF, SOURCE_MOCK})
# Sources that observe what the host answers on the network.
PROBE_SOURCES = frozenset({SOURCE_SSH_PROBE, SOURCE_TLS_PROBE, SOURCE_IKE_PROBE, SOURCE_REDFISH})
# The key under which discovery records how the vendor was identified.
VENDOR_SOURCE_KEY = "vendor"


class HostCoverage(BaseModel):
    """What backed a host's verdict (see the module docstring)."""

    level: CoverageLevel
    rules_matched: bool = False
    login_data: bool = False
    # Probe sources that contributed, e.g. ["ssh_probe", "tls_probe"].
    probes: list[str] = Field(default_factory=list)
    # How the vendor was identified: "snmp_sysobjectid", "ssh_banner", "hint", "ssh_cli", ...
    vendor_source: str | None = None
    # What the verdict could not use, one plain sentence each.
    gaps: list[str] = Field(default_factory=list)

    @property
    def label(self) -> str:
        return COVERAGE_LABELS[self.level]


def _names(values: Collection[str]) -> str:
    return ", ".join(sorted(values)) or "none"


def host_coverage(
    *,
    vendor: str | None,
    sources: Mapping[str, str],
    rules_matched: bool,
    error: str | None,
    rules_vendors: Collection[str],
    collector_vendors: Collection[str],
    login_failures: Sequence[str] = (),
) -> HostCoverage:
    """Classify one host's evidence.

    ``rules_matched`` is whether a rules entry applied to the device (the "No rules matched"
    gate did not fire); ``rules_vendors`` and ``collector_vendors`` are the vendors netpqc
    ships rules and login collectors for.
    """
    observed = {k: v for k, v in sources.items() if k != VENDOR_SOURCE_KEY}
    login = bool(LOGIN_SOURCES & set(observed.values()))
    probes = sorted(PROBE_SOURCES & set(observed.values()))
    known = vendor is not None and vendor != "unknown"
    vendor_source = sources.get(VENDOR_SOURCE_KEY)

    if error:
        return HostCoverage(
            level="none",
            vendor_source=vendor_source,
            gaps=["The host could not be assessed: collection failed."],
        )
    if not (login or probes):
        return HostCoverage(
            level="none",
            vendor_source=vendor_source,
            gaps=["No observation was collected (no probe answered and no login was used)."],
        )

    level: CoverageLevel = "config" if login else "rules" if rules_matched else "wire"
    gaps: list[str] = []
    if not known:
        gaps.append("The vendor was not identified, so no vendor rules could apply.")
    elif not rules_matched:
        if vendor in rules_vendors:
            gaps.append(
                f"Rules exist for {vendor} but the OS name or version was not read, so firmware "
                "floors and hardware-refresh checks were skipped."
            )
        else:
            gaps.append(
                f"No rules for vendor {vendor!r} (rules exist for: {_names(rules_vendors)}): "
                "firmware floors, hardware-refresh checks and vendor remediation do not apply."
            )
    if not login:
        if login_failures:
            gaps.append(
                "A login was attempted and refused, so the device configuration was not read "
                f"({login_failures[0][:200]}). It is not retried: correct the account or "
                "credentials and scan again."
            )
        elif known and vendor not in collector_vendors:
            gaps.append(
                f"No login collector for vendor {vendor!r} (collectors: "
                f"{_names(collector_vendors)}); the device configuration was not read. NETCONF "
                "or RESTCONF can read it where the device offers standard YANG models."
            )
        else:
            gaps.append(
                "No device login was used, so configuration-only settings (disabled algorithms, "
                "IKE policy) were not read."
            )
    return HostCoverage(
        level=level,
        rules_matched=rules_matched,
        login_data=login,
        probes=probes,
        vendor_source=vendor_source,
        gaps=gaps,
    )


def coverage_for(scan_host: ScanHost) -> HostCoverage:
    """Coverage of a stored scan host, from its snapshot sources and findings."""
    raw = (scan_host.snapshot or {}).get("sources")
    sources = {str(k): str(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
    notes = (scan_host.snapshot or {}).get("notes")
    prefix = f"{LOGIN_FAILED_NOTE}: "
    login_failures = (
        [n.removeprefix(prefix) for n in notes if isinstance(n, str) and n.startswith(prefix)]
        if isinstance(notes, list)
        else []
    )
    return host_coverage(
        vendor=scan_host.host.vendor,
        sources=sources,
        # The gates raise protocol "rules" findings only when no rules entry matched.
        rules_matched=not any(f.protocol == "rules" for f in scan_host.findings),
        error=scan_host.error,
        rules_vendors=default_registry().vendors,
        collector_vendors=registered_vendors(),
        login_failures=login_failures,
    )
