"""Security rule engine and built-in rule registry."""

from inquisitor.rules.base import RuleContext, RuleMetadata, SecurityRule
from inquisitor.rules.cross_server import (
    CROSS_SERVER_RULES,
    FleetAssessmentReport,
    FleetServerEntry,
    FleetSummary,
    run_fleet_assessment,
)
from inquisitor.rules.registry import (
    build_summary,
    default_rules,
    get_rule_by_id,
    get_rule_metadata_by_id,
    list_rule_metadata,
    run_assessment,
)

__all__ = [
    "CROSS_SERVER_RULES",
    "FleetAssessmentReport",
    "FleetServerEntry",
    "FleetSummary",
    "RuleContext",
    "RuleMetadata",
    "SecurityRule",
    "build_summary",
    "default_rules",
    "get_rule_by_id",
    "get_rule_metadata_by_id",
    "list_rule_metadata",
    "run_assessment",
    "run_fleet_assessment",
]
