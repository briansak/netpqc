"""Finding drafts and the single status-to-severity mapping.

Severity is always derived from pqc_status here. Evaluators must not choose a
severity themselves, which keeps the mapping consistent everywhere.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

from netpqc.db.models import FindingCategory, MatrixPillar, PQCStatus, Severity, ThreatVector
from netpqc.standards import default_catalog

SEVERITY_BY_STATUS: dict[PQCStatus, Severity] = {
    PQCStatus.READY: Severity.INFO,
    PQCStatus.HYBRID: Severity.LOW,
    PQCStatus.UPGRADABLE: Severity.MEDIUM,
    PQCStatus.VULNERABLE: Severity.HIGH,
    PQCStatus.UNKNOWN: Severity.MEDIUM,
}

# Fail at import time if a status is ever added without a severity.
assert set(SEVERITY_BY_STATUS) == set(PQCStatus), "SEVERITY_BY_STATUS must cover every PQCStatus"


def severity_for(status: PQCStatus) -> Severity:
    return SEVERITY_BY_STATUS[status]


class FindingDraft(BaseModel):
    """A finding before it is stored. Maps onto the ``Finding`` table."""

    model_config = ConfigDict(extra="forbid")

    category: FindingCategory
    protocol: str  # "ssh", "tls", "ipsec", "platform", "hardware", "rules", ...
    pqc_status: PQCStatus
    title: str
    description: str = ""
    algorithm: str | None = None
    recommendation: str | None = None
    evidence: dict[str, Any] | None = Field(default=None)
    # Where the evaluated data came from ("ssh_cli", "tls_probe", "netconf", ...).
    source: str | None = None
    # Set on risk matrix findings (evaluators.cnsa2); None for rules-based findings.
    matrix_pillar: MatrixPillar | None = None
    # NSA CSA PP-26-4956 tags. Derived from matrix_pillar / protocol / category
    # (catalog.yaml "advisory") unless given explicitly.
    threat_vector: ThreatVector = ThreatVector.NOT_APPLICABLE
    csa_action_reference: str = ""
    # Stable code for policy findings, e.g. "DEPRECATED_TLS_VERSION".
    finding_code: str | None = None

    @model_validator(mode="after")
    def _advisory_tags(self) -> FindingDraft:
        missing = {"threat_vector", "csa_action_reference"} - self.model_fields_set
        if missing:
            vector, reference = default_catalog().advisory.tag(
                self.category, self.protocol, self.matrix_pillar
            )
            if "threat_vector" in missing:
                self.threat_vector = vector
            if "csa_action_reference" in missing:
                self.csa_action_reference = reference
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def severity(self) -> Severity:
        return severity_for(self.pqc_status)


class EvaluationResult(BaseModel):
    """Outcome of evaluating one scope (for example SSH): overall status plus findings."""

    status: PQCStatus
    findings: list[FindingDraft] = Field(default_factory=list)
