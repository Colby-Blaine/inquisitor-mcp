"""SARIF 2.1.0 reporter for CI/CD and GitHub Code Scanning integration.

Implements OASIS Static Analysis Results Interchange Format (SARIF) Version 2.1.0
strictly as a pure presentation layer over pre-computed findings and diffs.
"""

from __future__ import annotations

import json
from typing import Any

from capispect import ASSURANCE_DISCLAIMER, __version__
from capispect.models.baseline import BaselineComparison
from capispect.models.finding import Finding, Severity
from capispect.models.report import AssessmentReport
from capispect.redaction import redact_sensitive_text
from capispect.rules.base import RuleMetadata
from capispect.rules.registry import list_rule_metadata

SARIF_SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/"
    "sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"


def _severity_to_sarif_level(severity: Severity) -> str:
    if severity in {Severity.CRITICAL, Severity.HIGH}:
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def _severity_to_security_score(severity: Severity) -> str:
    """Numeric CVSS-like string used by GitHub Code Scanning security-severity."""
    return {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "7.8",
        Severity.MEDIUM: "5.3",
        Severity.LOW: "2.5",
        Severity.INFO: "0.0",
    }[severity]


def _rule_descriptor(meta: RuleMetadata) -> dict[str, Any]:
    return {
        "id": meta.rule_id,
        "name": meta.category,
        "shortDescription": {"text": meta.title},
        "fullDescription": {"text": meta.rationale},
        "help": {
            "text": (
                f"Rationale: {meta.rationale}\n\n"
                f"Severity Criteria: {meta.severity_criteria}\n\n"
                f"Known Limitations: {meta.limitations}"
            )
        },
        "properties": {
            "version": meta.version,
            "category": meta.category,
            "tags": ["security", "mcp", meta.category],
            "limitations": meta.limitations,
        },
    }


def _sanitize_sarif_artifact_uri(uri: str) -> str:
    """Normalize a SARIF artifactLocation.uri into a valid RFC 3986 relative path URI.

    GitHub Code Scanning rejects relative URIs whose first path segment contains a colon
    (such as ``approved_target:reference-c`` or Windows drive prefixes like ``C:/...``).
    """
    cleaned = redact_sensitive_text(uri).replace("\\", "/").lstrip("/")
    if ":" in cleaned:
        cleaned = cleaned.replace(":", "/")
    return cleaned or "mcp-assessment.json"


def _finding_to_sarif_result(finding: Finding, artifact_uri: str) -> dict[str, Any]:
    comp = finding.affected_component
    logical_fqn = (
        f"{comp.component_type.value}:{comp.name}.{comp.field}"
        if comp.field
        else f"{comp.component_type.value}:{comp.name}"
    )
    evidence_lines = [
        f"[{redact_sensitive_text(e.location)}] {redact_sensitive_text(e.summary)}"
        for e in finding.evidence
    ]
    message_text = redact_sensitive_text(
        f"{finding.title} "
        f"[{finding.epistemic_class.value} / {finding.verification_status.value}]. "
        f"Evidence: {'; '.join(evidence_lines)}. "
        f"Remediation: {finding.recommended_remediation}"
    )

    safe_name = redact_sensitive_text(comp.name)
    safe_fqn = redact_sensitive_text(logical_fqn)
    return {
        "ruleId": finding.rule_id,
        "level": _severity_to_sarif_level(finding.severity),
        "message": {"text": message_text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _sanitize_sarif_artifact_uri(artifact_uri)},
                },
                "logicalLocations": [
                    {
                        "name": safe_name,
                        "fullyQualifiedName": safe_fqn,
                        "kind": comp.component_type.value,
                    }
                ],
            }
        ],
        "partialFingerprints": {
            "capispectFindingId/v1": finding.finding_id,
        },
        "properties": {
            "finding_id": finding.finding_id,
            "severity": finding.severity.value,
            "security-severity": _severity_to_security_score(finding.severity),
            "confidence": finding.confidence.value,
            "epistemic_class": finding.epistemic_class.value,
            "verification_status": finding.verification_status.value,
            "security_implications": redact_sensitive_text(finding.security_implications),
            "recommended_remediation": redact_sensitive_text(finding.recommended_remediation),
            "limitations": finding.limitations,
        },
    }


def build_findings_sarif_dict(
    findings: list[Finding],
    *,
    artifact_uri: str,
    rules_metadata: list[RuleMetadata],
    run_properties: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log dictionary for any list of Capispect findings."""
    seen_ids: set[str] = set()
    descriptors: list[dict[str, Any]] = []
    for meta in rules_metadata:
        if meta.rule_id not in seen_ids:
            seen_ids.add(meta.rule_id)
            descriptors.append(_rule_descriptor(meta))

    # Ensure every emitted finding's ruleId has a corresponding descriptor
    for finding in findings:
        if finding.rule_id not in seen_ids:
            seen_ids.add(finding.rule_id)
            descriptors.append(
                {
                    "id": finding.rule_id,
                    "name": finding.category,
                    "shortDescription": {"text": redact_sensitive_text(finding.title)},
                }
            )

    props: dict[str, Any] = {
        "assurance_disclaimer": ASSURANCE_DISCLAIMER,
    }
    if run_properties:
        props.update(run_properties)

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Capispect",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": "https://modelcontextprotocol.io/specification",
                        "rules": descriptors,
                    }
                },
                "results": [
                    _finding_to_sarif_result(f, artifact_uri) for f in findings
                ],
                "properties": props,
            }
        ],
    }


def render_findings_sarif(
    findings: list[Finding],
    *,
    artifact_uri: str,
    rules_metadata: list[RuleMetadata],
    run_properties: dict[str, Any] | None = None,
) -> str:
    """Serialize findings to deterministic UTF-8 SARIF 2.1.0 JSON."""
    sarif_obj = build_findings_sarif_dict(
        findings,
        artifact_uri=artifact_uri,
        rules_metadata=rules_metadata,
        run_properties=run_properties,
    )
    return json.dumps(sarif_obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def render_assessment_sarif(report: AssessmentReport) -> str:
    """Render an AssessmentReport as deterministic SARIF 2.1.0 JSON."""
    artifact_uri = report.evidence.source_reference or f"{report.target_id}.json"
    return render_findings_sarif(
        report.findings,
        artifact_uri=artifact_uri,
        rules_metadata=list_rule_metadata(),
        run_properties={
            "schema_version": report.schema_version,
            "target_id": report.target_id,
            "evidence_fingerprint": report.evidence_fingerprint,
            "collection_mode": report.collection_mode.value,
        },
    )


def render_comparison_sarif(comparison: BaselineComparison) -> str:
    """Render a BaselineComparison as SARIF 2.1.0 JSON for CI regression gating."""
    artifact_uri = _sanitize_sarif_artifact_uri(f"{comparison.current_target_id}.json")
    rule_descriptors: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    results: list[dict[str, Any]] = []

    for change in comparison.changes:
        rule_id = f"CS-REG-{change.category.value.upper()}"
        safe_rationale = redact_sensitive_text(change.security_rationale)
        safe_summary = redact_sensitive_text(change.summary)
        safe_component = redact_sensitive_text(change.component_name)
        safe_indet = (
            redact_sensitive_text(change.indeterminate_details)
            if change.indeterminate_details
            else None
        )
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rule_descriptors.append(
                {
                    "id": rule_id,
                    "name": change.category.value,
                    "shortDescription": {
                        "text": f"Baseline regression change: {change.category.value}"
                    },
                    "fullDescription": {"text": safe_rationale},
                    "properties": {"tags": ["security", "mcp", "regression"]},
                }
            )

        msg = f"{safe_summary} Rationale: {safe_rationale}"
        if safe_indet:
            msg += f" Indeterminate: {safe_indet}"

        results.append(
            {
                "ruleId": rule_id,
                "level": _severity_to_sarif_level(change.significance),
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                        },
                        "logicalLocations": [
                            {
                                "name": safe_component,
                                "fullyQualifiedName": (
                                    f"{change.component_type}:{safe_component}"
                                ),
                                "kind": change.component_type,
                            }
                        ],
                    }
                ],
                "partialFingerprints": {
                    "capispectChangeId/v1": change.change_id,
                },
                "properties": {
                    "change_id": change.change_id,
                    "category": change.category.value,
                    "significance": change.significance.value,
                    "security-severity": _severity_to_security_score(change.significance),
                    "indeterminate_details": safe_indet,
                },
            }
        )

    sarif_obj: dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Capispect",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": "https://modelcontextprotocol.io/specification",
                        "rules": rule_descriptors,
                    }
                },
                "results": results,
                "properties": {
                    "schema_version": comparison.schema_version,
                    "baseline_id": comparison.baseline_id,
                    "baseline_fingerprint": comparison.baseline_fingerprint,
                    "current_target_id": comparison.current_target_id,
                    "current_fingerprint": comparison.current_fingerprint,
                    "fingerprint_matched": comparison.fingerprint_matched,
                    "policy_passed": comparison.summary.policy_passed,
                    "assurance_disclaimer": comparison.assurance_disclaimer,
                },
            }
        ],
    }
    return json.dumps(sarif_obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
