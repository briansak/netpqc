"""Builds a HostSnapshot from collector output.

The snapshot's ``tls_collected`` / ``ipsec_collected`` flags tell evaluators
whether an empty TLS or IPsec list means "none configured" (collected) or
"we never looked" (not collected, so readiness is unknown).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TypeVar

from netpqc.collectors.base import (
    BaseCollector,
    BootIntegrity,
    CollectorError,
    CryptoConfig,
    Neighbor,
    PlatformInfo,
    ProtocolCollection,
)
from netpqc.core.observations import SOURCE_SSH_CLI
from netpqc.evaluators.host import HostSnapshot

_T = TypeVar("_T")


def build_host_snapshot(
    platform: PlatformInfo,
    crypto: CryptoConfig | None = None,
    boot: BootIntegrity | None = None,
    notes: list[str] | None = None,
    neighbors: list[Neighbor] | None = None,
    protocols: ProtocolCollection | None = None,
) -> HostSnapshot:
    """Combine collector output models into a HostSnapshot."""
    # Data present means the protocol was collected, whatever the flag says.
    tls_collected = crypto is not None and (crypto.tls_collected or bool(crypto.tls))
    ipsec_collected = crypto is not None and (crypto.ipsec_collected or bool(crypto.ipsec))
    return HostSnapshot(
        platform=platform,
        crypto=crypto,
        boot=boot,
        tls_collected=tls_collected,
        ipsec_collected=ipsec_collected,
        neighbors=list(neighbors or []),
        protocol_configs=[
            config.model_copy(update={"source": config.source or SOURCE_SSH_CLI})
            for config in (protocols.configs if protocols else [])
        ],
        notes=[*(notes or []), *(protocols.notes if protocols else [])],
    )


def _attempt(step: Callable[[], _T], label: str, notes: list[str]) -> _T | None:
    try:
        return step()
    except CollectorError as exc:
        notes.append(f"Could not collect {label}: {exc}")
        return None


def collect_host_snapshot(collector: BaseCollector) -> HostSnapshot:
    """Run a connected collector and build a snapshot.

    Platform info is required (it selects the rules), so its errors propagate.
    Crypto and boot failures are recorded as notes and left as None, which the
    evaluators report as unknown.
    """
    platform = collector.get_platform_info()
    notes: list[str] = list(platform.notes)
    crypto = _attempt(collector.get_crypto_config, "crypto configuration", notes)
    boot = _attempt(collector.get_boot_integrity, "boot integrity", notes)
    neighbors = _attempt(collector.get_neighbors, "neighbors", notes)
    protocols = _attempt(collector.get_protocol_configs, "protocol configuration", notes)
    return build_host_snapshot(platform, crypto, boot, notes, neighbors, protocols)
