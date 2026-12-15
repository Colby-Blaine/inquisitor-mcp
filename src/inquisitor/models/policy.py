"""Policy and approved target manifest models."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from inquisitor import TARGET_MANIFEST_SCHEMA_VERSION
from inquisitor.execution import ExecutionProfile
from inquisitor.models.evidence import TransportType
from inquisitor.models.finding import Severity


class AssessmentPolicy(BaseModel):
    """Organizational policy evaluated deterministically by rule IQ-010 and CLI gates."""

    model_config = ConfigDict(extra="forbid")

    policy_name: str = "default-assessment-policy"
    description: str | None = None
    allowed_tools: list[str] = Field(default_factory=list)
    denied_tool_patterns: list[str] = Field(default_factory=list)
    denied_resource_patterns: list[str] = Field(default_factory=list)
    max_tools: int | None = Field(default=None, ge=0)
    require_annotations: bool = False
    require_strict_additional_properties: bool = False
    allowed_transports: list[TransportType] = Field(default_factory=list)
    min_protocol_version: str | None = None
    fail_on_severity: Severity | None = None


class RegressionPolicy(BaseModel):
    """Organizational policy governing acceptable vs. unacceptable changes between baselines."""

    model_config = ConfigDict(extra="forbid")

    policy_name: str = "default-regression-policy"
    description: str | None = None
    fail_on_new_tools: bool = True
    fail_on_removed_tools: bool = False
    fail_on_schema_expansion: bool = True
    fail_on_description_change: bool = False
    fail_on_annotation_weakening: bool = True
    fail_on_new_resources: bool = True
    fail_on_instruction_change: bool = True
    fail_on_new_findings_at_or_above: Severity = Severity.HIGH
    fail_on_significance_at_or_above: Severity = Severity.HIGH
    ignored_change_categories: list[str] = Field(default_factory=list)


class ApprovedTarget(BaseModel):
    """Explicitly approved local MCP discovery target definition.

    Security invariant: Discovery mode resolves targets ONLY from an operator-
    approved manifest. Arbitrary command strings are never accepted directly
    from untrusted inputs.
    """

    model_config = ConfigDict(extra="forbid")

    target_id: str
    description: str
    transport_type: TransportType = TransportType.STDIO
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    cwd: str | None = None
    allowed_env_keys: list[str] = Field(default_factory=list)
    endpoint_url: str | None = None
    allow_insecure_loopback: bool = False
    allow_behavioral_verification: bool = False
    execution_profile: ExecutionProfile = ExecutionProfile.TRUSTED_LOCAL
    container_image: str | None = None
    auth_header_env_key: str | None = None
    timeout_seconds: float = Field(default=15.0, gt=0.0, le=120.0)
    expected_server_name: str | None = None


class ApprovedTargetManifest(BaseModel):
    """Registry of approved local MCP targets authorized for read-only discovery."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = TARGET_MANIFEST_SCHEMA_VERSION
    targets: dict[str, ApprovedTarget] = Field(default_factory=dict)
