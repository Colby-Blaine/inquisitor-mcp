"""Finding and epistemic classification models for INQUISITOR assessments."""

from __future__ import annotations

import hashlib
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    """Ordered finding severity scale."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Numeric rank where higher numbers represent greater severity."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Confidence(StrEnum):
    """Confidence in the accuracy of the rule's observation."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class EpistemicClass(StrEnum):
    """Explicit separation of directly observed violations from inferred risks and gaps."""

    CONFIRMED_VIOLATION = "confirmed_violation"
    SUSPECTED_WEAKNESS = "suspected_weakness"
    INFORMATIONAL = "informational"
    INDETERMINATE = "indeterminate"


class VerificationStatus(StrEnum):
    """Whether a finding is directly verified from evidence or requires further analysis."""

    VERIFIED = "verified"
    NEEDS_REVIEW = "needs_review"
    INDETERMINATE = "indeterminate"


class ComponentType(StrEnum):
    """Type of MCP artifact targeted by a finding."""

    SERVER = "server"
    TOOL = "tool"
    RESOURCE = "resource"
    RESOURCE_TEMPLATE = "resource_template"
    PROMPT = "prompt"
    TRANSPORT = "transport"
    CAPABILITY = "capability"
    POLICY = "policy"


class AffectedComponent(BaseModel):
    """Precise pointer to the component implicated by a finding."""

    model_config = ConfigDict(extra="forbid")

    component_type: ComponentType
    name: str
    field: str | None = None


class EvidenceItem(BaseModel):
    """Concrete, bounded evidence supporting a finding."""

    model_config = ConfigDict(extra="forbid")

    kind: str
    location: str
    summary: str
    excerpt: str | None = None


class ReferenceLink(BaseModel):
    """Authoritative external or internal specification reference."""

    model_config = ConfigDict(extra="forbid")

    title: str
    url: str


class Finding(BaseModel):
    """Deterministic, evidence-backed security assessment finding."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    rule_id: str
    rule_version: str
    category: str
    title: str
    severity: Severity
    confidence: Confidence
    epistemic_class: EpistemicClass
    verification_status: VerificationStatus
    affected_component: AffectedComponent
    evidence: list[EvidenceItem] = Field(min_length=1)
    security_implications: str
    recommended_remediation: str
    references: list[ReferenceLink] = Field(default_factory=list)
    limitations: str


def build_finding_id(
    rule_id: str,
    component_type: ComponentType | str,
    component_name: str,
    discriminator: str,
) -> str:
    """Compute a deterministic, collision-resistant finding identifier.

    The identifier is derived solely from semantic coordinates (not timestamps
    or runtime memory addresses) so findings correlate reliably across runs
    and baseline comparisons.
    """
    comp_type_str = (
        component_type.value if isinstance(component_type, ComponentType) else str(component_type)
    )
    material = f"{rule_id}|{comp_type_str}|{component_name}|{discriminator}".encode()
    digest = hashlib.sha256(material).hexdigest()[:12]
    return f"{rule_id}-{digest}"
