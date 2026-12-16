"""Versioned finding suppression & risk-acceptance governance.

Schema contract: ``capispect.suppressions/v1``

Security & epistemic invariants:
- Suppressions MUST specify exact ``rule_id``, exact ``component_name``, exact
  ``target_id``, non-trivial ``justification``, ``approved_by``, ``created_at``,
  and ``expires_at``. Broad wildcards (``*``) are explicitly rejected so a
  suppression cannot silently mask newly introduced unrelated weaknesses.
- Suppressed findings ALWAYS remain visible in assessment and gate artifacts
  under ``suppressed_findings``; they are NEVER reported as ``resolved``.
- Expired or invalid suppressions NEVER take effect silently and are surfaced
  explicitly as governance errors.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from capispect import SUPPRESSION_SCHEMA_VERSION
from capispect.compat import normalize_rule_id
from capispect.limits import DEFAULT_LIMITS, ResourceLimitExceededError, validate_json_depth
from capispect.models.finding import Finding


class SuppressionValidationError(ValueError):
    """Raised when a suppression manifest is malformed or contains invalid wildcards."""


class SuppressionEntry(BaseModel):
    """Single tightly scoped, expiring risk-acceptance entry."""

    model_config = ConfigDict(extra="forbid")

    suppression_id: str = Field(min_length=3)
    rule_id: str = Field(min_length=3)
    finding_id: str | None = None
    target_id: str = Field(min_length=1)
    component_name: str = Field(min_length=1)
    justification: str = Field(min_length=12)
    approved_by: str = Field(min_length=2)
    created_at: str
    expires_at: str
    baseline_fingerprint: str | None = None

    @field_validator("rule_id", "target_id", "component_name")
    @classmethod
    def _reject_broad_wildcards(cls, val: str) -> str:
        stripped = val.strip()
        if not stripped or "*" in stripped or stripped.lower() in {"all", "any"}:
            raise ValueError(
                f"Broad wildcard suppression value {val!r} is forbidden; "
                "specify an exact rule_id, target_id, and component_name."
            )
        return stripped


class SuppressionManifest(BaseModel):
    """Versioned collection of approved, time-bounded finding suppressions."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = SUPPRESSION_SCHEMA_VERSION
    entries: list[SuppressionEntry] = Field(default_factory=list)


class SuppressedFindingRecord(BaseModel):
    """Explicit audit record preserving visibility of a suppressed finding."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    rule_id: str
    severity: str
    component_name: str
    title: str
    suppression_id: str
    approved_by: str
    justification: str
    expires_at: str
    status: str = "suppressed_not_resolved"


class SuppressionEvaluation(BaseModel):
    """Outcome of applying a SuppressionManifest against observed findings."""

    model_config = ConfigDict(extra="forbid")

    active_findings: list[Finding] = Field(default_factory=list)
    suppressed_findings: list[SuppressedFindingRecord] = Field(default_factory=list)
    expired_suppression_ids: list[str] = Field(default_factory=list)
    invalid_suppression_reasons: list[str] = Field(default_factory=list)


def _parse_iso(ts: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def load_suppression_manifest(path: Path) -> SuppressionManifest:
    """Load and strictly validate a ``capispect.suppressions/v1`` JSON file."""
    if not path.exists() or not path.is_file():
        raise SuppressionValidationError(f"Suppression manifest not found: {path}")
    size = path.stat().st_size
    if size > DEFAULT_LIMITS.max_input_bytes:
        raise SuppressionValidationError(
            f"Suppression manifest exceeds size limit ({size} bytes): {path}"
        )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        validate_json_depth(raw, max_depth=DEFAULT_LIMITS.max_json_depth)
    except (OSError, json.JSONDecodeError, ResourceLimitExceededError) as exc:
        raise SuppressionValidationError(f"Invalid JSON in suppression manifest: {exc}") from exc
    try:
        return SuppressionManifest.model_validate(raw)
    except ValidationError as exc:
        raise SuppressionValidationError(f"Invalid suppression manifest: {exc}") from exc


def evaluate_suppressions(
    findings: list[Finding],
    manifest: SuppressionManifest | None,
    *,
    target_id: str,
    baseline_fingerprint: str | None = None,
    now: datetime | None = None,
) -> SuppressionEvaluation:
    """Apply valid, unexpired suppressions while preserving full visibility."""
    if manifest is None or not manifest.entries:
        return SuppressionEvaluation(active_findings=list(findings))

    ref_now = now or datetime.now(UTC)
    valid_entries: list[SuppressionEntry] = []
    expired_ids: list[str] = []
    invalid_reasons: list[str] = []

    for entry in manifest.entries:
        created_dt = _parse_iso(entry.created_at)
        expires_dt = _parse_iso(entry.expires_at)
        if created_dt is None or expires_dt is None:
            invalid_reasons.append(
                f"Suppression '{entry.suppression_id}' has unparseable ISO-8601 timestamps."
            )
            continue
        if expires_dt <= created_dt:
            invalid_reasons.append(
                f"Suppression '{entry.suppression_id}' expires_at must be after created_at."
            )
            continue
        if ref_now >= expires_dt:
            expired_ids.append(entry.suppression_id)
            continue
        if entry.target_id != target_id:
            continue
        if (
            entry.baseline_fingerprint is not None
            and baseline_fingerprint is not None
            and entry.baseline_fingerprint != baseline_fingerprint
        ):
            continue
        valid_entries.append(entry)

    active: list[Finding] = []
    suppressed: list[SuppressedFindingRecord] = []

    for finding in findings:
        ac = finding.affected_component
        comp = f"{ac.component_type.value}:{ac.name}"
        matched: SuppressionEntry | None = None
        for entry in valid_entries:
            if normalize_rule_id(entry.rule_id) != normalize_rule_id(finding.rule_id):
                continue
            if entry.component_name not in {comp, finding.affected_component.name}:
                continue
            if entry.finding_id is not None and entry.finding_id != finding.finding_id:
                continue
            matched = entry
            break

        if matched is not None:
            suppressed.append(
                SuppressedFindingRecord(
                    finding_id=finding.finding_id,
                    rule_id=finding.rule_id,
                    severity=finding.severity.value,
                    component_name=comp,
                    title=finding.title,
                    suppression_id=matched.suppression_id,
                    approved_by=matched.approved_by,
                    justification=matched.justification,
                    expires_at=matched.expires_at,
                )
            )
        else:
            active.append(finding)

    return SuppressionEvaluation(
        active_findings=active,
        suppressed_findings=suppressed,
        expired_suppression_ids=sorted(set(expired_ids)),
        invalid_suppression_reasons=invalid_reasons,
    )
