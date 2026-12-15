"""SQLAlchemy models: Host, Scan, Finding.

Relationships:
    Scan     1 --- * ScanHost * --- 1 Host
    ScanHost 1 --- * Finding

A Host is a device we have seen (unique by address). A Scan is one run. A
ScanHost is one host within one scan: it stores the collected snapshot and the
per-pillar result, since those change from scan to scan. A Finding is one
readiness issue (or observation) for one host in one scan.

Schema changes go through Alembic (``db/migrations``); keep the migration in
sync with these models.
"""

from __future__ import annotations

import enum
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    false,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    """Declarative base for all netpqc tables."""


# -- enums (stored as strings, so no native DB enum type is needed) ----------


class ScanStatus(enum.StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class Severity(enum.StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingCategory(enum.StrEnum):
    TRANSPORT = "transport"  # SSH, TLS, IPsec
    PLATFORM = "platform"  # Secure Boot, image signing


class PQCStatus(enum.StrEnum):
    """Quantum readiness of the thing the finding is about."""

    VULNERABLE = "vulnerable"  # relies on quantum-breakable crypto only
    HYBRID = "hybrid"  # classical plus PQC
    READY = "ready"  # PQC algorithms in use
    UPGRADABLE = "upgradable"  # can reach ready via config or software update
    UNKNOWN = "unknown"


class EvalStandard(enum.StrEnum):
    """Which compliance baseline the risk matrix is scored against."""

    # NSA CNSA 2.0 for National Security Systems: ML-KEM-1024, ML-DSA-87,
    # AES-256, SHA-384/512. ML-KEM-768 / ML-DSA-65 count as transition.
    CNSA_2_0 = "CNSA_2_0"
    # NIST FIPS 203/204/205 enterprise baseline: ML-KEM-768 and ML-DSA-65 are
    # compliant, 128-bit classical algorithms are legacy rather than exposed.
    NIST_PQC = "NIST_PQC"


class CnsaTier(enum.StrEnum):
    """Risk matrix rating of one pillar, or of the whole endpoint."""

    COMPLIANT = "COMPLIANT_CNSA2"
    TRANSITION = "TRANSITION_HYBRID_OR_MIXED"
    LEGACY = "LEGACY_CNSA1"
    EXPOSED = "EXPOSED_NON_APPROVED"
    UNKNOWN = "UNKNOWN"  # no data for this pillar
    NOT_APPLICABLE = "NOT_APPLICABLE"  # service not present (e.g. no HTTPS listener)


class MatrixPillar(enum.StrEnum):
    """Columns of the risk matrix."""

    CNSA_APPROVAL = "cnsa_approval"
    SSH_KEX = "ssh_kex"
    HTTPS_KEX = "https_kex"
    HOST_KEY = "host_key"
    CERT_KEY = "cert_key"
    # Optional: rated only for hosts probed with the ikev2 discovery method.
    IKE_KEX = "ike_kex"


class ThreatVector(enum.StrEnum):
    """Quantum threat a finding is exposed to (NSA CSA PP-26-4956)."""

    # Harvest Now, Decrypt Later: recorded key exchanges decrypted once a
    # cryptographically relevant quantum computer exists (KEX, symmetric).
    HNDL = "HNDL"
    # Trust Now, Forge Later: forged signatures (certificates, host keys,
    # firmware and image signing, roots of trust).
    TNFL = "TNFL"
    # Reserved for findings about the hybrid transition itself. The evaluators
    # tag hybrid findings with the threat their pillar addresses instead.
    HYBRID_TRANSITION = "HYBRID_TRANSITION"
    NOT_APPLICABLE = "N/A"  # inventory, rules coverage, scan errors, isolation


def _enum_column(enum_cls: type[enum.Enum], length: int | None = None) -> Enum:
    # native_enum=False stores the value as VARCHAR, which is portable and
    # avoids Postgres enum migrations when values are added.
    return Enum(
        enum_cls,
        native_enum=False,
        values_callable=lambda e: [m.value for m in e],
        length=length,
    )


# -- tables --------------------------------------------------------------------


class Host(Base):
    __tablename__ = "hosts"

    id: Mapped[int] = mapped_column(primary_key=True)
    address: Mapped[str] = mapped_column(String(255), unique=True, index=True)  # IP or DNS name
    hostname: Mapped[str | None] = mapped_column(String(255))
    vendor: Mapped[str | None] = mapped_column(String(64))
    model: Mapped[str | None] = mapped_column(String(128))
    os_name: Mapped[str | None] = mapped_column(String(64))
    os_version: Mapped[str | None] = mapped_column(String(64))
    serial_number: Mapped[str | None] = mapped_column(String(128))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )

    findings: Mapped[list[Finding]] = relationship(back_populates="host")
    scan_results: Mapped[list[ScanHost]] = relationship(back_populates="host")


class Environment(Base):
    """A named group of scans that together describe one environment.

    Its report combines what each member scan saw of every host (see ``netpqc.environment``).
    A scan belongs to at most one environment.
    """

    __tablename__ = "environments"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(String(500), default="", server_default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    scans: Mapped[list[Scan]] = relationship(back_populates="environment")


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True)
    # List of IPs / CIDR ranges requested for this scan.
    targets: Mapped[list[str]] = mapped_column(JSON)
    # Optional {ip or cidr: vendor} hints supplied with the request.
    vendor_hints: Mapped[dict[str, str] | None] = mapped_column(JSON)
    # Where snapshots came from: "live", "mock", or "custom". Set when the scan runs.
    collection_mode: Mapped[str | None] = mapped_column(String(16))
    # Default discovery methods for targets without their own (None = ["ssh"]).
    discovery_methods: Mapped[list[str] | None] = mapped_column(JSON)
    lldp_max_depth: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    eval_standard: Mapped[EvalStandard | None] = mapped_column(
        _enum_column(EvalStandard, length=16)
    )
    # Networks an LLDP crawl may enter (None = the scan's CIDR targets).
    crawl_allowlist: Mapped[list[str] | None] = mapped_column(JSON)
    # IPAM sync that staged this scan: {"source", "filters", "device_count", ...}.
    ipam: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    status: Mapped[ScanStatus] = mapped_column(
        _enum_column(ScanStatus), default=ScanStatus.PENDING, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str | None] = mapped_column(Text)
    # What the person who ran the scan wrote about it, e.g. "Building 2 closets, after the
    # firmware upgrade". Helps to tell scans apart and to group them into an environment later.
    description: Mapped[str] = mapped_column(String(500), default="", server_default="")
    # The environment this scan is part of, if any (see Environment).
    environment_id: Mapped[int | None] = mapped_column(
        ForeignKey("environments.id", ondelete="SET NULL"), index=True
    )

    environment: Mapped[Environment | None] = relationship(back_populates="scans")
    findings: Mapped[list[Finding]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    scan_hosts: Mapped[list[ScanHost]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="ScanHost.id"
    )


class ScanHost(Base):
    """One host within one scan."""

    __tablename__ = "scan_hosts"
    __table_args__ = (UniqueConstraint("scan_id", "host_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), index=True)
    vendor_hint: Mapped[str | None] = mapped_column(String(64))
    discovery_methods: Mapped[list[str] | None] = mapped_column(JSON)
    # "seed", "ipam:<source>", or "lldp:<parent address>" for hosts added by the crawl.
    discovered_via: Mapped[str | None] = mapped_column(String(300))
    depth: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # discovery.ipam.DeviceInventory as JSON (DCIM site, role, rack, ...).
    inventory: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    # HostSnapshot as JSON: the collector output the findings were derived from.
    snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    # Worst status per pillar; None until the host has been evaluated.
    transport_status: Mapped[PQCStatus | None] = mapped_column(_enum_column(PQCStatus))
    platform_status: Mapped[PQCStatus | None] = mapped_column(_enum_column(PQCStatus))
    cnsa_status: Mapped[CnsaTier | None] = mapped_column(_enum_column(CnsaTier, length=32))
    # evaluators.cnsa2.RiskMatrix as JSON.
    matrix: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    # No software or configuration path to PQC (hardware refresh or no PQC
    # release): segment or restrict until replaced (CSA Action 6).
    requires_isolation: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    isolation_reasons: Mapped[list[str] | None] = mapped_column(JSON)
    # Set when collection or evaluation failed for this host.
    error: Mapped[str | None] = mapped_column(Text)
    evaluated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    scan: Mapped[Scan] = relationship(back_populates="scan_hosts")
    host: Mapped[Host] = relationship(back_populates="scan_results")
    findings: Mapped[list[Finding]] = relationship(
        back_populates="scan_host", order_by="Finding.id"
    )


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), index=True)
    scan_host_id: Mapped[int] = mapped_column(
        ForeignKey("scan_hosts.id", ondelete="CASCADE"), index=True
    )

    category: Mapped[FindingCategory] = mapped_column(_enum_column(FindingCategory))
    # What was assessed: "ssh", "tls", "ipsec", "secure_boot", "image_signing", ...
    protocol: Mapped[str] = mapped_column(String(32))
    # Always copied from FindingDraft.severity, which is derived from pqc_status.
    severity: Mapped[Severity] = mapped_column(_enum_column(Severity), index=True)
    pqc_status: Mapped[PQCStatus] = mapped_column(
        _enum_column(PQCStatus), default=PQCStatus.UNKNOWN
    )

    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    # The specific algorithm or setting involved, e.g. "diffie-hellman-group14-sha1".
    algorithm: Mapped[str | None] = mapped_column(String(128))
    recommendation: Mapped[str | None] = mapped_column(Text)
    # Raw collector evidence for auditing.
    evidence: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    # Where the data came from: ssh_cli, ssh_probe, tls_probe, netconf, ...
    source: Mapped[str | None] = mapped_column(String(64))
    matrix_pillar: Mapped[MatrixPillar | None] = mapped_column(
        _enum_column(MatrixPillar, length=32)
    )
    # NSA CSA PP-26-4956 tags; None on findings stored before revision 0005.
    threat_vector: Mapped[ThreatVector | None] = mapped_column(
        _enum_column(ThreatVector, length=32)
    )
    csa_action_reference: Mapped[str | None] = mapped_column(String(160))
    # Stable code for policy findings, e.g. "DEPRECATED_TLS_VERSION".
    finding_code: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    scan: Mapped[Scan] = relationship(back_populates="findings")
    host: Mapped[Host] = relationship(back_populates="findings")
    scan_host: Mapped[ScanHost] = relationship(back_populates="findings")
