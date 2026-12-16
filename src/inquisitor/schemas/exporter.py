"""Deterministic JSON Schema (Draft 2020-12) exporter for INQUISITOR contracts.

Exports versioned schemas directly from Pydantic models so external governance
and CI consumers can validate INQUISITOR artifacts strictly
through documented JSON contracts without any Python code coupling.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from inquisitor import (
    ASSESSMENT_SCHEMA_VERSION,
    BASELINE_SCHEMA_VERSION,
    BEHAVIORAL_SCHEMA_VERSION,
    CAPABILITY_GRAPH_SCHEMA_VERSION,
    COMPARISON_SCHEMA_VERSION,
    CONFIG_AUDIT_SCHEMA_VERSION,
    EVIDENCE_SCHEMA_VERSION,
    FLEET_ASSESSMENT_SCHEMA_VERSION,
    GATE_RESULT_SCHEMA_VERSION,
    GRAPH_DIFF_SCHEMA_VERSION,
    HISTORY_SCHEMA_VERSION,
    POLICY_RECOMMENDATION_SCHEMA_VERSION,
    SOURCE_AUDIT_SCHEMA_VERSION,
    SUPPLY_CHAIN_SCHEMA_VERSION,
    SUPPRESSION_SCHEMA_VERSION,
    TARGET_MANIFEST_SCHEMA_VERSION,
)
from inquisitor.behavioral import BehavioralVerificationReport
from inquisitor.config_audit import ConfigAuditReport
from inquisitor.gates import GateEvaluationResult
from inquisitor.graph import CapabilityGraph, CapabilityGraphDiff
from inquisitor.models.baseline import BaselineComparison, SecurityBaseline
from inquisitor.models.evidence import EvidenceBundle
from inquisitor.models.policy import ApprovedTargetManifest
from inquisitor.models.report import AssessmentReport
from inquisitor.policies import PolicyRecommendationBundle, SuppressionManifest
from inquisitor.reporting.history_reporter import AssessmentHistoryReport
from inquisitor.rules.cross_server import FleetAssessmentReport
from inquisitor.source_audit import SourceAuditReport
from inquisitor.supply_chain import SupplyChainReport

CONTRACT_MODELS: dict[str, type[BaseModel]] = {
    EVIDENCE_SCHEMA_VERSION: EvidenceBundle,
    BASELINE_SCHEMA_VERSION: SecurityBaseline,
    ASSESSMENT_SCHEMA_VERSION: AssessmentReport,
    COMPARISON_SCHEMA_VERSION: BaselineComparison,
    CONFIG_AUDIT_SCHEMA_VERSION: ConfigAuditReport,
    FLEET_ASSESSMENT_SCHEMA_VERSION: FleetAssessmentReport,
    SOURCE_AUDIT_SCHEMA_VERSION: SourceAuditReport,
    SUPPLY_CHAIN_SCHEMA_VERSION: SupplyChainReport,
    BEHAVIORAL_SCHEMA_VERSION: BehavioralVerificationReport,
    POLICY_RECOMMENDATION_SCHEMA_VERSION: PolicyRecommendationBundle,
    HISTORY_SCHEMA_VERSION: AssessmentHistoryReport,
    TARGET_MANIFEST_SCHEMA_VERSION: ApprovedTargetManifest,
    CAPABILITY_GRAPH_SCHEMA_VERSION: CapabilityGraph,
    GRAPH_DIFF_SCHEMA_VERSION: CapabilityGraphDiff,
    SUPPRESSION_SCHEMA_VERSION: SuppressionManifest,
    GATE_RESULT_SCHEMA_VERSION: GateEvaluationResult,
}


def schema_filename_for_version(schema_version: str) -> str:
    """Convert ``inquisitor.evidence/v1`` into ``inquisitor.evidence.v1.schema.json``."""
    return schema_version.replace("/", ".") + ".schema.json"


def generate_contract_schema(schema_version: str) -> dict[str, Any]:
    """Generate a Draft 2020-12 JSON Schema dictionary for a registered contract."""
    model_cls = CONTRACT_MODELS[schema_version]
    schema: dict[str, Any] = model_cls.model_json_schema(mode="serialization")
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["$id"] = f"https://inquisitor.mcp.local/schemas/{schema_filename_for_version(schema_version)}"
    return schema


def export_all_schemas(output_dir: Path) -> list[Path]:
    """Write all versioned JSON Schemas deterministically to ``output_dir``."""
    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for version in sorted(CONTRACT_MODELS.keys()):
        target = output_dir / schema_filename_for_version(version)
        schema = generate_contract_schema(version)
        target.write_text(
            json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        written.append(target)
    return written
