"""INQUISITOR — Deterministic MCP Security Assessment and Assurance Framework."""

from __future__ import annotations

__version__ = "0.5.0rc1"

EVIDENCE_SCHEMA_VERSION = "inquisitor.evidence/v1"
BASELINE_SCHEMA_VERSION = "inquisitor.baseline/v1"
ASSESSMENT_SCHEMA_VERSION = "inquisitor.assessment/v1"
COMPARISON_SCHEMA_VERSION = "inquisitor.comparison/v1"
CONFIG_AUDIT_SCHEMA_VERSION = "inquisitor.config_audit/v1"
FLEET_ASSESSMENT_SCHEMA_VERSION = "inquisitor.fleet/v1"
SOURCE_AUDIT_SCHEMA_VERSION = "inquisitor.source_audit/v1"
SUPPLY_CHAIN_SCHEMA_VERSION = "inquisitor.supply_chain/v1"
BEHAVIORAL_SCHEMA_VERSION = "inquisitor.behavioral/v1"
POLICY_RECOMMENDATION_SCHEMA_VERSION = "inquisitor.policy_recommendation/v1"
HISTORY_SCHEMA_VERSION = "inquisitor.history/v1"
TARGET_MANIFEST_SCHEMA_VERSION = "inquisitor.targets/v1"
CAPABILITY_GRAPH_SCHEMA_VERSION = "inquisitor.capability_graph/v1"
GRAPH_DIFF_SCHEMA_VERSION = "inquisitor.graph_diff/v1"
SUPPRESSION_SCHEMA_VERSION = "inquisitor.suppressions/v1"
GATE_RESULT_SCHEMA_VERSION = "inquisitor.gate_result/v1"
FINGERPRINT_ALGORITHM = "inquisitor-canonical-sha256-v1"

ASSURANCE_DISCLAIMER = (
    "INQUISITOR performs deterministic metadata and structural assessment. "
    "Absence of findings does not prove that an MCP server is secure, and a matching "
    "baseline fingerprint certifies equality of the captured metadata representation "
    "rather than proof that the underlying server implementation is unchanged."
)

__all__ = [
    "ASSESSMENT_SCHEMA_VERSION",
    "ASSURANCE_DISCLAIMER",
    "BASELINE_SCHEMA_VERSION",
    "BEHAVIORAL_SCHEMA_VERSION",
    "CAPABILITY_GRAPH_SCHEMA_VERSION",
    "COMPARISON_SCHEMA_VERSION",
    "CONFIG_AUDIT_SCHEMA_VERSION",
    "EVIDENCE_SCHEMA_VERSION",
    "FINGERPRINT_ALGORITHM",
    "FLEET_ASSESSMENT_SCHEMA_VERSION",
    "GATE_RESULT_SCHEMA_VERSION",
    "GRAPH_DIFF_SCHEMA_VERSION",
    "HISTORY_SCHEMA_VERSION",
    "POLICY_RECOMMENDATION_SCHEMA_VERSION",
    "SOURCE_AUDIT_SCHEMA_VERSION",
    "SUPPLY_CHAIN_SCHEMA_VERSION",
    "SUPPRESSION_SCHEMA_VERSION",
    "TARGET_MANIFEST_SCHEMA_VERSION",
    "__version__",
]
