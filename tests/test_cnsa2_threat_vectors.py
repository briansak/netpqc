"""NSA CSA PP-26-4956 threat vector (HNDL / TNFL) and action tagging, exposure, containment."""

from __future__ import annotations

import csv
import io
import re
from importlib import resources
from pathlib import Path
from typing import Any

import pytest
import yaml
from alembic import command
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import inspect, select

from csa_fleet import IOS_XE, LEGACY_SWITCH, FleetSource, hybrid_host, ikev1_host, legacy_host
from netpqc.collectors.base import CryptoConfig, PlatformInfo, SSHConfig
from netpqc.db import session as db_session
from netpqc.db.models import (
    CnsaTier,
    EvalStandard,
    FindingCategory,
    MatrixPillar,
    PQCStatus,
    ScanHost,
    ThreatVector,
)
from netpqc.evaluators import FindingDraft, HostSnapshot, evaluate_host
from netpqc.evaluators.advisory import ISOLATION_CODE, assess_containment, isolation_finding
from netpqc.evaluators.cnsa2 import (
    EXPOSURE_LABELS,
    PillarResult,
    RiskMatrix,
    evaluate_matrix,
    threat_vector_tiers,
)
from netpqc.rules import RulesRegistry
from netpqc.runner import failure_findings
from netpqc.standards import default_catalog, load_catalog

HNDL, TNFL, NA = ThreatVector.HNDL, ThreatVector.TNFL, ThreatVector.NOT_APPLICABLE
ACTIONS = default_catalog().advisory.actions
ACTION_REFERENCE = re.compile(r"^Action [1-6]: .+")


def _action(number: int) -> str:
    return f"Action {number}: {ACTIONS[number]}"


# -- matrix findings -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pillar", "vector", "action"),
    [
        (MatrixPillar.SSH_KEX, HNDL, 5),
        (MatrixPillar.HTTPS_KEX, HNDL, 2),
        (MatrixPillar.IKE_KEX, HNDL, 5),
        (MatrixPillar.HOST_KEY, TNFL, 4),
        (MatrixPillar.CERT_KEY, TNFL, 4),
        (MatrixPillar.CNSA_APPROVAL, NA, 1),
    ],
)
def test_matrix_findings_are_tagged_by_pillar(
    pillar: MatrixPillar, vector: ThreatVector, action: int
) -> None:
    findings = evaluate_matrix(hybrid_host()).findings
    tagged = [f for f in findings if f.matrix_pillar is pillar and f.finding_code is None]
    assert len(tagged) == 1
    assert tagged[0].threat_vector is vector
    assert tagged[0].csa_action_reference == _action(action)


def test_action_titles_match_the_advisory() -> None:
    assert ACTIONS == {
        1: "Inventory where cryptography is currently used",
        2: "Move TLS services to TLS 1.3 with approved crypto profiles",
        3: "Stand up PQC Certificate Authorities and roots of trust",
        4: "Replace or reconfigure certificates, PKI, and code signing",
        5: "Update and upgrade software and firmware to enable PQC",
        6: "Triage non-upgradable systems and add live detection for residual weak cryptography",
    }
    assert default_catalog().advisory.id == "PP-26-4956"


def test_hybrid_findings_keep_their_pillar_vector() -> None:
    # A hybrid key exchange still addresses HNDL; HYBRID_TRANSITION is not emitted.
    findings = evaluate_matrix(hybrid_host()).findings
    hybrid = [f for f in findings if f.pqc_status is PQCStatus.HYBRID]
    assert hybrid and ThreatVector.HYBRID_TRANSITION not in {f.threat_vector for f in findings}
    assert {
        f.threat_vector for f in hybrid if f.matrix_pillar is not MatrixPillar.CNSA_APPROVAL
    } == {HNDL}


# -- rules-based findings ------------------------------------------------------------------


def _by_protocol(findings: list[FindingDraft]) -> dict[str, FindingDraft]:
    return {f.protocol: f for f in findings}


def test_rules_findings_are_tagged_by_protocol(registry: RulesRegistry) -> None:
    findings = _by_protocol(evaluate_host(hybrid_host(), registry))
    expected = {
        "ssh": (HNDL, 5),
        "tls": (HNDL, 2),
        "ipsec": (HNDL, 5),
        "secure_boot": (TNFL, 5),
        "trust_anchor": (TNFL, 3),
        "image_signing": (TNFL, 4),
    }
    assert set(findings) == set(expected)
    for protocol, (vector, action) in expected.items():
        assert findings[protocol].threat_vector is vector, protocol
        assert findings[protocol].csa_action_reference == _action(action), protocol


def test_ssh_host_key_findings_are_tnfl(registry: RulesRegistry) -> None:
    ssh = SSHConfig(
        enabled=True,
        kex_algorithms=["diffie-hellman-group14-sha1"],
        host_key_algorithms=["ssh-rsa"],
        host_key_bits=1024,
    )
    snapshot = HostSnapshot(platform=IOS_XE, crypto=CryptoConfig(ssh=ssh))
    findings = [f for f in evaluate_host(snapshot, registry) if f.protocol == "ssh"]
    host_key = [f for f in findings if "host key" in f.title]
    kex = [f for f in findings if "key exchange" in f.title]
    assert host_key and {f.threat_vector for f in host_key} == {TNFL}
    assert {f.csa_action_reference for f in host_key} == {_action(4)}
    assert kex and {f.threat_vector for f in kex} == {HNDL}


def test_gate_findings(registry: RulesRegistry) -> None:
    hardware = evaluate_host(legacy_host(), registry)
    assert {(f.protocol, f.category, f.threat_vector) for f in hardware} == {
        ("hardware", FindingCategory.TRANSPORT, HNDL),
        ("hardware", FindingCategory.PLATFORM, TNFL),
    }
    assert {f.csa_action_reference for f in hardware} == {_action(6)}

    no_rules = evaluate_host(HostSnapshot(platform=PlatformInfo(vendor="acme")), registry)
    assert {(f.protocol, f.threat_vector) for f in no_rules} == {("rules", NA)}
    assert {f.threat_vector for f in failure_findings("boom")} == {NA}


def test_explicit_tags_win_and_every_draft_gets_a_reference() -> None:
    draft = FindingDraft(
        category=FindingCategory.TRANSPORT,
        protocol="tls",
        pqc_status=PQCStatus.UNKNOWN,
        title="x",
        threat_vector=TNFL,
        csa_action_reference="Action 4: custom",
    )
    assert (draft.threat_vector, draft.csa_action_reference) == (TNFL, "Action 4: custom")
    derived = FindingDraft(
        category=FindingCategory.PLATFORM,
        protocol="something-new",
        pqc_status=PQCStatus.UNKNOWN,
        title="x",
    )
    assert derived.threat_vector is TNFL  # category fallback
    assert ACTION_REFERENCE.match(derived.csa_action_reference)
    dumped = derived.model_dump(mode="json")
    assert dumped["threat_vector"] == "TNFL" and dumped["severity"] == "medium"


def test_catalog_rejects_an_incomplete_advisory(tmp_path: Path) -> None:
    source = resources.files("netpqc.standards").joinpath("catalog.yaml").read_text("utf-8")
    data: dict[str, Any] = yaml.safe_load(source)
    del data["advisory"]["pillars"]["cert_key"]
    broken = tmp_path / "catalog.yaml"
    broken.write_text(yaml.safe_dump(data))
    with pytest.raises(ValidationError, match="every matrix pillar"):
        load_catalog(broken)


# -- exposure ------------------------------------------------------------------------------


def test_exposure_per_vector() -> None:
    def labels(snapshot: HostSnapshot) -> dict[ThreatVector, str]:
        matrix = evaluate_matrix(snapshot).matrix
        assert matrix.threat_vectors == threat_vector_tiers(matrix)
        return {v: EXPOSURE_LABELS[t] for v, t in matrix.threat_vectors.items()}

    assert labels(hybrid_host()) == {HNDL: "low", TNFL: "legacy_cnsa1"}
    assert labels(legacy_host()) == {HNDL: "high", TNFL: "high"}
    assert labels(ikev1_host()) == {HNDL: "high", TNFL: "unknown"}
    assert labels(HostSnapshot(platform=IOS_XE)) == {HNDL: "unknown", TNFL: "unknown"}


def test_compliance_is_not_claimed_with_an_unobserved_pillar() -> None:
    def pillar(p: MatrixPillar, tier: CnsaTier) -> PillarResult:
        return PillarResult(pillar=p, tier=tier)

    matrix = RiskMatrix(
        standard=EvalStandard.CNSA_2_0,
        cnsa_approval=CnsaTier.UNKNOWN,
        pillars={
            MatrixPillar.SSH_KEX: pillar(MatrixPillar.SSH_KEX, CnsaTier.COMPLIANT),
            MatrixPillar.HTTPS_KEX: pillar(MatrixPillar.HTTPS_KEX, CnsaTier.UNKNOWN),
            MatrixPillar.HOST_KEY: pillar(MatrixPillar.HOST_KEY, CnsaTier.NOT_APPLICABLE),
            MatrixPillar.CERT_KEY: pillar(MatrixPillar.CERT_KEY, CnsaTier.NOT_APPLICABLE),
        },
    )
    assert threat_vector_tiers(matrix) == {HNDL: CnsaTier.UNKNOWN, TNFL: CnsaTier.NOT_APPLICABLE}


# -- containment ---------------------------------------------------------------------------


def test_containment_comes_from_the_rules_only(registry: RulesRegistry) -> None:
    hardware = assess_containment(LEGACY_SWITCH, registry)
    assert hardware.requires_isolation
    assert hardware.reasons == ["model WS-C2960X-48FPD-L is on the hardware refresh list"]

    no_path = assess_containment(LEGACY_SWITCH.model_copy(update={"model": "ISR1921"}), registry)
    assert no_path.requires_isolation
    assert no_path.reasons == ["no Cisco IOS (classic) release has a platform PQC path"]

    # Weak algorithms alone are fixable by configuration: not a containment candidate.
    assert not assess_containment(IOS_XE, registry).requires_isolation
    assert not assess_containment(PlatformInfo(vendor="acme"), registry).requires_isolation

    finding = isolation_finding(hardware)
    assert finding.finding_code == ISOLATION_CODE
    assert (finding.threat_vector, finding.csa_action_reference) == (NA, _action(6))
    assert "hardware refresh" in (finding.recommendation or "")


# -- API, report, CSV ----------------------------------------------------------------------


def _scan(client: TestClient, **body: Any) -> int:
    client.app.state.snapshot_source = FleetSource()  # type: ignore[attr-defined]
    response = client.post("/scan", json={"targets": ["10.0.0.1", "10.0.0.2", "10.0.0.3"], **body})
    assert response.status_code == 202, response.text
    scan_id: int = response.json()["scan_id"]
    return scan_id


def test_stored_findings_carry_tags(client: TestClient) -> None:
    scan_id = _scan(client, eval_standard="CNSA_2_0")
    hosts = {h["address"]: h for h in client.get(f"/scans/{scan_id}").json()["hosts"]}
    for host in hosts.values():
        for finding in host["findings"]:
            assert finding["threat_vector"] in {"HNDL", "TNFL", "N/A"}
            assert ACTION_REFERENCE.match(finding["csa_action_reference"])
    legacy = hosts["10.0.0.2"]
    assert legacy["requires_isolation"] is True and legacy["isolation_reasons"]
    codes = {f["finding_code"] for f in legacy["findings"]} - {None}
    assert codes == {"DEPRECATED_TLS_VERSION", "DEPRECATED_SSH_VERSION", ISOLATION_CODE}
    assert hosts["10.0.0.1"]["requires_isolation"] is False


def test_isolation_does_not_change_gated_pillars(client: TestClient) -> None:
    default = client.get(f"/scans/{_scan(client)}").json()["hosts"]
    rated = client.get(f"/scans/{_scan(client, eval_standard='CNSA_2_0')}").json()["hosts"]
    for plain, with_matrix in zip(default, rated, strict=True):
        assert plain["transport_status"] == with_matrix["transport_status"]
        assert plain["platform_status"] == with_matrix["platform_status"]
        assert plain["requires_isolation"] == with_matrix["requires_isolation"]
    # Policy findings are opt-in like every matrix finding; the flag is always stored.
    assert all(f["finding_code"] is None for h in default for f in h["findings"])
    assert default[1]["requires_isolation"] is True


def test_fleet_summary_counts(client: TestClient) -> None:
    scan_id = _scan(client, eval_standard="CNSA_2_0")
    report = client.get(f"/scans/{scan_id}/report").json()
    summary = report["summary"]
    assert summary["hndl_exposed_hosts_count"] == 2  # legacy switch, IKEv1
    assert summary["tnfl_exposed_hosts_count"] == 2  # hybrid host (CNSA 1.0 keys), legacy switch
    assert summary["containment_candidates_count"] == 1
    assert summary["threat_vectors"]["HNDL"]["TRANSITION_HYBRID_OR_MIXED"] == 1
    assert summary["threat_vectors"]["TNFL"]["UNKNOWN"] == 1
    hosts = {h["address"]: h for h in report["hosts"]}
    assert (hosts["10.0.0.1"]["hndl_exposure"], hosts["10.0.0.1"]["tnfl_exposure"]) == (
        "low",
        "legacy_cnsa1",
    )
    assert hosts["10.0.0.1"]["protocol_versions"] == [
        "tls tcp/443: TLSv1.3, TLSv1.2",
        "ssh tcp/22: 2.0",
        "ike udp/500: IKEv2",
    ]
    finding = next(f for f in hosts["10.0.0.3"]["findings"] if f["finding_code"])
    assert finding["csa_action_reference"] == _action(5)


def test_csv_columns(client: TestClient) -> None:
    scan_id = _scan(client, eval_standard="CNSA_2_0")
    text = client.get(f"/scans/{scan_id}/report", params={"format": "csv"}).text
    rows = list(csv.DictReader(io.StringIO(text)))
    columns = {
        "threat_vector",
        "csa_action_reference",
        "requires_isolation",
        "protocol_versions",
        "hndl_exposure",
        "tnfl_exposure",
        "finding_code",
    }
    assert columns <= set(rows[0])
    legacy = [r for r in rows if r["address"] == "10.0.0.2"]
    assert {r["requires_isolation"] for r in legacy} == {"True"}
    assert {r["protocol_versions"] for r in legacy} == {
        "tls tcp/443: TLSv1.2, TLSv1.0; ssh tcp/22: 1.99"
    }
    tls = next(r for r in legacy if r["finding_code"] == "DEPRECATED_TLS_VERSION")
    assert (tls["threat_vector"], tls["csa_action_reference"]) == ("HNDL", _action(2))


def test_report_recomputes_exposure_for_old_matrices(client: TestClient) -> None:
    scan_id = _scan(client)
    with db_session.new_session() as db:
        for scan_host in db.scalars(select(ScanHost).where(ScanHost.scan_id == scan_id)):
            matrix = dict(scan_host.matrix or {})
            for key in ("threat_vectors", "deprecations", "protocol_versions"):
                matrix.pop(key, None)  # as stored before revision 0005
            scan_host.matrix = matrix
        db.commit()
    hosts = {h["address"]: h for h in client.get(f"/scans/{scan_id}/report").json()["hosts"]}
    assert hosts["10.0.0.1"]["tnfl_exposure"] == "legacy_cnsa1"
    assert hosts["10.0.0.3"]["hndl_exposure"] == "high"


def test_migration_0005_round_trip(client: TestClient) -> None:
    config = db_session.alembic_config()
    with db_session.get_engine().begin() as connection:
        config.attributes["connection"] = connection

        def columns(table: str) -> set[str]:
            return {c["name"] for c in inspect(connection).get_columns(table)}

        new_findings = {"threat_vector", "csa_action_reference", "finding_code"}
        new_hosts = {"requires_isolation", "isolation_reasons"}
        command.downgrade(config, "0004")
        assert not new_findings & columns("findings") and not new_hosts & columns("scan_hosts")
        command.upgrade(config, "head")
        assert new_findings <= columns("findings") and new_hosts <= columns("scan_hosts")
