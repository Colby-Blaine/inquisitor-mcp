"""Capispect — Deterministic MCP Security Assessment and Assurance Framework."""

from __future__ import annotations

__version__ = "0.7.0rc1"

EVIDENCE_SCHEMA_VERSION = "capispect.evidence/v1"
BASELINE_SCHEMA_VERSION = "capispect.baseline/v1"
ASSESSMENT_SCHEMA_VERSION = "capispect.assessment/v1"
COMPARISON_SCHEMA_VERSION = "capispect.comparison/v1"
CONFIG_AUDIT_SCHEMA_VERSION = "capispect.config_audit/v1"
FLEET_ASSESSMENT_SCHEMA_VERSION = "capispect.fleet/v1"
SOURCE_AUDIT_SCHEMA_VERSION = "capispect.source_audit/v1"
SUPPLY_CHAIN_SCHEMA_VERSION = "capispect.supply_chain/v1"
BEHAVIORAL_SCHEMA_VERSION = "capispect.behavioral/v1"
POLICY_RECOMMENDATION_SCHEMA_VERSION = "capispect.policy_recommendation/v1"
HISTORY_SCHEMA_VERSION = "capispect.history/v1"
TARGET_MANIFEST_SCHEMA_VERSION = "capispect.targets/v1"
CAPABILITY_GRAPH_SCHEMA_VERSION = "capispect.capability_graph/v1"
GRAPH_DIFF_SCHEMA_VERSION = "capispect.graph_diff/v1"
SUPPRESSION_SCHEMA_VERSION = "capispect.suppressions/v1"
GATE_RESULT_SCHEMA_VERSION = "capispect.gate_result/v1"
TRUST_ROOT_SCHEMA_VERSION = "capispect.trust_root/v1"
TRUSTED_STATE_SCHEMA_VERSION = "capispect.trusted_state/v1"
EXTERNAL_EVIDENCE_SCHEMA_VERSION = "capispect.external_evidence/v1"
CORRELATION_REPORT_SCHEMA_VERSION = "capispect.correlation/v1"
COUNTERFACTUAL_PROPOSAL_SCHEMA_VERSION = "capispect.counterfactual_proposal/v1"
SIMULATION_RESULT_SCHEMA_VERSION = "capispect.simulation_result/v1"
SYNTHESIS_CONSTRAINTS_SCHEMA_VERSION = "capispect.synthesis_constraints/v1"
SYNTHESIS_RESULT_SCHEMA_VERSION = "capispect.synthesis_result/v1"
FINGERPRINT_ALGORITHM = "capispect-canonical-sha256-v1"

ASSURANCE_DISCLAIMER = (
    "Capispect performs deterministic metadata and structural assessment. "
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
    "CORRELATION_REPORT_SCHEMA_VERSION",
    "COUNTERFACTUAL_PROPOSAL_SCHEMA_VERSION",
    "EVIDENCE_SCHEMA_VERSION",
    "EXTERNAL_EVIDENCE_SCHEMA_VERSION",
    "FINGERPRINT_ALGORITHM",
    "FLEET_ASSESSMENT_SCHEMA_VERSION",
    "GATE_RESULT_SCHEMA_VERSION",
    "GRAPH_DIFF_SCHEMA_VERSION",
    "HISTORY_SCHEMA_VERSION",
    "POLICY_RECOMMENDATION_SCHEMA_VERSION",
    "SIMULATION_RESULT_SCHEMA_VERSION",
    "SOURCE_AUDIT_SCHEMA_VERSION",
    "SUPPLY_CHAIN_SCHEMA_VERSION",
    "SUPPRESSION_SCHEMA_VERSION",
    "SYNTHESIS_CONSTRAINTS_SCHEMA_VERSION",
    "SYNTHESIS_RESULT_SCHEMA_VERSION",
    "TARGET_MANIFEST_SCHEMA_VERSION",
    "TRUSTED_STATE_SCHEMA_VERSION",
    "TRUST_ROOT_SCHEMA_VERSION",
    "__version__",
]
