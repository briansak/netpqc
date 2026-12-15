"""Scan records shared by the HTTP API and the CLI."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from netpqc.api.schemas import (
    IpamSyncRequest,
    IpamSyncResponse,
    ScanRequest,
    StagedTarget,
    TargetSpec,
)
from netpqc.db.models import Environment, Host, Scan, ScanHost
from netpqc.discovery.ipam import IpamInventory, IpamSource, auto_methods
from netpqc.discovery.methods import MAX_TARGETS_PER_REQUEST


class ScanNotFoundError(LookupError):
    pass


class EnvironmentNotFoundError(LookupError):
    pass


def record_scan(db: Session, body: ScanRequest, ipam: dict[str, Any] | None = None) -> Scan:
    """Store a pending scan with one ScanHost per unique target host, and commit.

    ``ipam`` describes the IPAM sync that staged the targets, if any.
    """
    if body.environment_id is not None and db.get(Environment, body.environment_id) is None:
        raise EnvironmentNotFoundError(body.environment_id)
    plan = body.plan()
    addresses = [address for address, _, _ in plan]
    existing = {
        host.address: host for host in db.scalars(select(Host).where(Host.address.in_(addresses)))
    }
    scan = Scan(
        targets=body.target_strings(),
        vendor_hints=body.vendor_hints or None,
        discovery_methods=list(body.discovery_methods) if body.discovery_methods else None,
        lldp_max_depth=body.max_depth,
        crawl_allowlist=body.crawl_allowlist or None,
        eval_standard=body.eval_standard,
        ipam=ipam,
        environment_id=body.environment_id,
        description=body.description,
    )
    for address, vendor, methods in plan:
        host = existing.get(address) or Host(address=address)
        inventory = body.inventory_for(address)
        scan.scan_hosts.append(
            ScanHost(
                host=host,
                vendor_hint=vendor,
                discovery_methods=methods,
                discovered_via=f"ipam:{inventory.source}" if inventory else "seed",
                depth=0,
                inventory=inventory.model_dump(mode="json") if inventory else None,
            )
        )
    db.add(scan)
    db.commit()
    return scan


def stage_ipam_targets(
    inventory: IpamInventory, base_methods: Sequence[str] | None, auto: bool = True
) -> list[StagedTarget]:
    """Scan targets for IPAM records, at most MAX_TARGETS_PER_REQUEST.

    In-band devices get ``base_methods`` (default ["ssh"]), plus ikev2 for
    firewall / VPN roles when ``auto`` is set. OOB addresses and BMC roles get
    only redfish: a BMC is not a network device, so device credentials are not
    tried on it.
    """
    staged = []
    for record in inventory.records[:MAX_TARGETS_PER_REQUEST]:
        suggested = auto_methods(record.inventory) if auto else []
        if record.inventory.oob or "redfish" in suggested:
            methods = ["redfish"]
        else:
            methods = list(dict.fromkeys([*(base_methods or ["ssh"]), *suggested]))
        staged.append(
            StagedTarget(
                address=record.address,
                vendor=record.vendor,
                discovery_methods=methods,
                inventory=record.inventory,
            )
        )
    return staged


def staged_request(targets: Sequence[StagedTarget], **fields: Any) -> ScanRequest:
    """A ScanRequest for staged IPAM targets (``fields``: e.g. eval_standard)."""
    return ScanRequest.model_validate(
        {
            "targets": [
                TargetSpec.model_validate(
                    {
                        "target": t.address,
                        "vendor": t.vendor,
                        "discovery_methods": t.discovery_methods,
                        "inventory": t.inventory,
                    }
                )
                for t in targets
            ],
            **fields,
        }
    )


def sync_ipam(client: IpamSource, body: IpamSyncRequest) -> IpamSyncResponse:
    """Query the IPAM and stage its devices (nothing is scanned or stored yet)."""
    inventory = client.devices(
        body.filters(), prefer_oob=body.prefer_oob, include_oob=body.include_oob_targets
    )
    targets = stage_ipam_targets(inventory, body.discovery_methods, body.auto_methods)
    return IpamSyncResponse(
        source=inventory.source,
        device_count=inventory.device_count,
        truncated=inventory.truncated or len(targets) < len(inventory.records),
        targets=targets,
        skipped=inventory.skipped,
    )


def record_ipam_scan(db: Session, body: IpamSyncRequest, sync: IpamSyncResponse) -> Scan:
    """Store a pending scan of the staged targets, with the sync's metadata."""
    request = staged_request(
        sync.targets, discovery_methods=body.discovery_methods, eval_standard=body.eval_standard
    )
    ipam = {
        "source": sync.source,
        "filters": body.filters().model_dump(mode="json", exclude_defaults=True),
        "device_count": sync.device_count,
        "staged": len(sync.targets),
        "skipped": len(sync.skipped),
        "truncated": sync.truncated,
    }
    return record_scan(db, request, ipam=ipam)


def summary_fields(scan: Scan) -> dict[str, object]:
    return {
        "id": scan.id,
        "status": scan.status,
        "targets": scan.targets,
        "vendor_hints": scan.vendor_hints,
        "collection_mode": scan.collection_mode,
        "discovery_methods": scan.discovery_methods,
        "lldp_max_depth": scan.lldp_max_depth or 0,
        "crawl_allowlist": scan.crawl_allowlist,
        "eval_standard": scan.eval_standard,
        "ipam": scan.ipam,
        "host_count": len(scan.scan_hosts),
        "created_at": scan.created_at,
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        "error": scan.error,
        "environment_id": scan.environment_id,
        "description": scan.description or "",
    }


def load_scan(db: Session, scan_id: int) -> Scan:
    """A scan with its hosts and findings loaded."""
    scan = db.scalar(
        select(Scan)
        .where(Scan.id == scan_id)
        .options(
            selectinload(Scan.scan_hosts).selectinload(ScanHost.host),
            selectinload(Scan.scan_hosts).selectinload(ScanHost.findings),
        )
    )
    if scan is None:
        raise ScanNotFoundError(scan_id)
    return scan


def load_environment(db: Session, environment_id: int) -> Environment:
    environment = db.get(Environment, environment_id)
    if environment is None:
        raise EnvironmentNotFoundError(environment_id)
    return environment


def load_environment_scans(db: Session, environment_id: int) -> list[Scan]:
    """The member scans of an environment, newest first, with their hosts and findings."""
    return list(
        db.scalars(
            select(Scan)
            .where(Scan.environment_id == environment_id)
            .options(
                selectinload(Scan.scan_hosts).selectinload(ScanHost.host),
                selectinload(Scan.scan_hosts).selectinload(ScanHost.findings),
            )
            .order_by(Scan.created_at.desc(), Scan.id.desc())
        )
    )
