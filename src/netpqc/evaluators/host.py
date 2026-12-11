"""Runs every evaluator for one device."""

from __future__ import annotations

from functools import lru_cache

from pydantic import BaseModel, ConfigDict, Field

from netpqc.collectors.base import BootIntegrity, CryptoConfig, Neighbor, PlatformInfo
from netpqc.core.observations import (
    CertificateInfo,
    CtAudit,
    IkeProbeResult,
    ProtocolConfig,
    RedfishResult,
    SshProbeResult,
    TlsProbeResult,
)
from netpqc.db.models import FindingCategory, PQCStatus
from netpqc.evaluators._common import worst_status
from netpqc.evaluators.findings import FindingDraft
from netpqc.evaluators.gates import PILLAR_PLATFORM, PILLAR_TRANSPORT, SCOPE_SSH, apply_gates
from netpqc.evaluators.ipsec import evaluate_ipsec
from netpqc.evaluators.platform import evaluate_platform
from netpqc.evaluators.ssh import evaluate_ssh
from netpqc.evaluators.tls import evaluate_tls
from netpqc.rules import RulesLoader, RulesRegistry


class HostSnapshot(BaseModel):
    """Everything a collector gathered from one device. None means not collected.

    Build it with ``collector_adapter.build_host_snapshot`` so the collected
    flags are set consistently.
    """

    model_config = ConfigDict(extra="forbid")

    platform: PlatformInfo
    crypto: CryptoConfig | None = None
    boot: BootIntegrity | None = None
    # True if the collector queried TLS / IPsec, so an empty list means "none".
    tls_collected: bool = False
    ipsec_collected: bool = False
    # CDP/LLDP neighbors. Scanned only by an LLDP crawl within its allowlist.
    neighbors: list[Neighbor] = Field(default_factory=list)
    # Credential-less observations (see discovery.ssh_prober / tls_prober / cert_transparency).
    ssh_probe: SshProbeResult | None = None
    tls_probes: list[TlsProbeResult] = Field(default_factory=list)
    ct: CtAudit | None = None
    # Set only when the ikev2 / redfish discovery methods ran (see discovery.ikev2 / redfish).
    ike_probe: IkeProbeResult | None = None
    redfish: RedfishResult | None = None
    # Certificates from the device configuration (NETCONF/RESTCONF keystore, Redfish).
    certificates: list[CertificateInfo] = Field(default_factory=list)
    # Protocols the wire does not show (BGP, SNMP, MACsec, RADIUS, ...), read from the config.
    protocol_configs: list[ProtocolConfig] = Field(default_factory=list)
    # Provenance per component ("platform", "ssh", "tls", "boot", "neighbors", ...),
    # e.g. {"ssh": "ssh_cli", "tls": "tls_probe"}.
    sources: dict[str, str] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)


@lru_cache(maxsize=1)
def default_registry() -> RulesRegistry:
    return RulesLoader().load_all()


def evaluate_host(
    snapshot: HostSnapshot, registry: RulesRegistry | None = None
) -> list[FindingDraft]:
    """Gate the device, then run each evaluator whose scope the gates left open.

    ``registry`` defaults to the packaged rules; pass one explicitly in the API
    (``app.state.rules``) or in tests.
    """
    probe = snapshot.ssh_probe
    gate = apply_gates(
        snapshot.platform,
        registry or default_registry(),
        ssh_observed=probe is not None and bool(probe.kex_algorithms),
    )
    findings = list(gate.findings)
    crypto = snapshot.crypto

    if PILLAR_TRANSPORT not in gate.decided:
        if SCOPE_SSH not in gate.decided:
            findings += evaluate_ssh(crypto.ssh if crypto else None, gate).findings
        tls = crypto.tls if crypto else None
        ipsec = crypto.ipsec if crypto else None
        findings += evaluate_tls(tls, gate, collected=snapshot.tls_collected).findings
        findings += evaluate_ipsec(ipsec, gate, collected=snapshot.ipsec_collected).findings

    if PILLAR_PLATFORM not in gate.decided:
        findings += evaluate_platform(snapshot.boot, snapshot.platform, gate).findings

    return findings


def pillar_statuses(findings: list[FindingDraft]) -> dict[FindingCategory, PQCStatus]:
    """Worst status per pillar. A pillar with no findings is UNKNOWN."""
    return {
        category: worst_status(f.pqc_status for f in findings if f.category is category)
        for category in FindingCategory
    }
