"""Base classes and shared helpers for deterministic INQUISITOR security rules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field

from inquisitor.models.evidence import EvidenceBundle
from inquisitor.models.finding import Finding, ReferenceLink
from inquisitor.models.policy import AssessmentPolicy
from inquisitor.redaction import redact_sensitive_text

MAX_EXCERPT_LENGTH = 240

REF_MCP_SPEC = ReferenceLink(
    title="Model Context Protocol Specification (2025-11-25)",
    url="https://modelcontextprotocol.io/specification",
)
REF_MCP_SECURITY = ReferenceLink(
    title="MCP Security Best Practices",
    url="https://modelcontextprotocol.io/specification/draft/basic/security_best_practices",
)
REF_OWASP_MCP_CS = ReferenceLink(
    title="OWASP MCP Security Cheat Sheet",
    url="https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html",
)
REF_OWASP_AISVS = ReferenceLink(
    title="OWASP AI Security Verification Standard (AISVS)",
    url="https://github.com/OWASP/AISVS",
)


def safe_excerpt(text: str, *, max_len: int = MAX_EXCERPT_LENGTH) -> str:
    """Return a bounded, secret-redacted single-line representation of untrusted text."""
    collapsed = redact_sensitive_text(" ".join(text.splitlines()).strip())
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 3] + "..."


class RuleMetadata(BaseModel):
    """Self-describing catalog metadata for an INQUISITOR security rule."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    version: str
    title: str
    category: str
    rationale: str
    evidence_requirements: list[str]
    severity_criteria: str
    limitations: str
    references: list[ReferenceLink] = Field(default_factory=list)


@dataclass(frozen=True, slots=True)
class RuleContext:
    """Read-only context passed to every security rule.

    Rules MUST NOT perform network I/O, spawn subprocesses, or mutate the bundle.
    """

    bundle: EvidenceBundle
    policy: AssessmentPolicy | None = None


class SecurityRule(ABC):
    """Abstract base class for an independently testable deterministic security rule."""

    metadata: RuleMetadata

    def is_applicable(self, context: RuleContext) -> tuple[bool, str | None]:
        """Return ``(True, None)`` if this rule should run, or ``(False, reason)`` to skip."""
        return True, None

    @abstractmethod
    def evaluate(self, context: RuleContext) -> list[Finding]:
        """Evaluate ``context.bundle`` and return zero or more deterministic findings."""
