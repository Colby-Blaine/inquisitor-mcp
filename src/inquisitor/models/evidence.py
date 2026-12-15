"""Structured evidence models representing normalized MCP server declarations.

All server-supplied values captured in these models are treated as untrusted
assertions rather than verified guarantees.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import AliasChoices, BaseModel, ConfigDict, Field

from inquisitor import EVIDENCE_SCHEMA_VERSION, FINGERPRINT_ALGORITHM


class CollectionMode(StrEnum):
    """Operational mode used to capture an evidence bundle."""

    OFFLINE = "offline"
    DISCOVERY = "discovery"


class SurfaceStatus(StrEnum):
    """Explicit collection outcome for an MCP capability surface."""

    COLLECTED = "collected"
    UNSUPPORTED = "unsupported"
    NOT_COLLECTED = "not_collected"
    ERROR = "error"


class TransportType(StrEnum):
    """Observed or configured MCP transport mechanism."""

    STDIO = "stdio"
    STREAMABLE_HTTP = "streamable_http"
    SSE = "sse"
    UNKNOWN = "unknown"


class AuthMode(StrEnum):
    """Observed or configured authentication mechanism for the MCP target."""

    NONE = "none"
    OAUTH2_1 = "oauth2_1"
    BEARER = "bearer"
    API_KEY = "api_key"
    MTLS = "mtls"
    CUSTOM = "custom"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"


class ServerIdentity(BaseModel):
    """Self-reported server identity returned during MCP initialize."""

    model_config = ConfigDict(extra="forbid")

    name: str = "unknown"
    version: str | None = None
    title: str | None = None


class TransportMetadata(BaseModel):
    """Transport and launch metadata captured for an MCP target.

    Security invariant: ``env_keys`` records ONLY environment variable names,
    never secret values, to prevent accidental credential retention in artifacts.
    """

    model_config = ConfigDict(extra="forbid")

    transport_type: TransportType = TransportType.UNKNOWN
    endpoint_url: str | None = None
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env_keys: list[str] = Field(default_factory=list)
    auth_mode: AuthMode = AuthMode.UNKNOWN
    tls_enabled: bool | None = None
    oauth_metadata: dict[str, Any] | None = None
    notes: list[str] = Field(default_factory=list)


class CapabilitySurfaceStatus(BaseModel):
    """Explicit collection status for each MCP discovery surface."""

    model_config = ConfigDict(extra="forbid")

    tools: SurfaceStatus = SurfaceStatus.NOT_COLLECTED
    resources: SurfaceStatus = SurfaceStatus.NOT_COLLECTED
    resource_templates: SurfaceStatus = SurfaceStatus.NOT_COLLECTED
    prompts: SurfaceStatus = SurfaceStatus.NOT_COLLECTED
    errors: dict[str, str] = Field(default_factory=dict)


class ServerCapabilities(BaseModel):
    """Server capabilities advertised during MCP initialize."""

    model_config = ConfigDict(extra="forbid")

    tools: dict[str, Any] | None = None
    resources: dict[str, Any] | None = None
    prompts: dict[str, Any] | None = None
    logging: dict[str, Any] | None = None
    experimental: dict[str, Any] | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class ToolAnnotations(BaseModel):
    """MCP ToolAnnotations hints (2025-03-26+).

    Per the MCP specification, annotations are untrusted hints unless originating
    from a trusted server. Omitted fields remain ``None`` here so rules can
    distinguish explicit assertions from implicit protocol defaults.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    title: str | None = None
    read_only_hint: bool | None = Field(
        default=None,
        validation_alias=AliasChoices("read_only_hint", "readOnlyHint"),
    )
    destructive_hint: bool | None = Field(
        default=None,
        validation_alias=AliasChoices("destructive_hint", "destructiveHint"),
    )
    idempotent_hint: bool | None = Field(
        default=None,
        validation_alias=AliasChoices("idempotent_hint", "idempotentHint"),
    )
    open_world_hint: bool | None = Field(
        default=None,
        validation_alias=AliasChoices("open_world_hint", "openWorldHint"),
    )


class ToolEvidence(BaseModel):
    """Captured declaration of a single MCP tool."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    name: str
    title: str | None = None
    description: str | None = None
    input_schema: dict[str, Any] | None = Field(
        default=None,
        validation_alias=AliasChoices("input_schema", "inputSchema"),
    )
    output_schema: dict[str, Any] | None = Field(
        default=None,
        validation_alias=AliasChoices("output_schema", "outputSchema"),
    )
    annotations: ToolAnnotations | None = None


class ResourceEvidence(BaseModel):
    """Captured declaration of a single MCP resource."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    uri: str
    name: str
    title: str | None = None
    description: str | None = None
    mime_type: str | None = Field(
        default=None,
        validation_alias=AliasChoices("mime_type", "mimeType"),
    )
    size: int | None = None


class ResourceTemplateEvidence(BaseModel):
    """Captured declaration of a parameterized MCP resource template."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    uri_template: str = Field(
        validation_alias=AliasChoices("uri_template", "uriTemplate"),
    )
    name: str
    title: str | None = None
    description: str | None = None
    mime_type: str | None = Field(
        default=None,
        validation_alias=AliasChoices("mime_type", "mimeType"),
    )


class PromptArgumentEvidence(BaseModel):
    """Captured declaration of an MCP prompt argument."""

    model_config = ConfigDict(extra="forbid")

    name: str
    description: str | None = None
    required: bool | None = None


class PromptEvidence(BaseModel):
    """Captured declaration of an MCP prompt."""

    model_config = ConfigDict(extra="forbid")

    name: str
    title: str | None = None
    description: str | None = None
    arguments: list[PromptArgumentEvidence] = Field(default_factory=list)


class EvidenceBundle(BaseModel):
    """Canonical, versioned container for all metadata collected from an MCP target.

    Security note:
    Volatile fields (``collected_at``, ``source_reference``, ``normalization_notes``)
    are intentionally excluded from ``canonical_fingerprint`` so repeated captures
    of an identical MCP surface produce identical hashes.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = EVIDENCE_SCHEMA_VERSION
    target_id: str
    collection_mode: CollectionMode = CollectionMode.OFFLINE
    collected_at: str
    source_reference: str | None = None
    protocol_version: str | None = None
    server_identity: ServerIdentity = Field(default_factory=ServerIdentity)
    instructions: str | None = None
    capabilities: ServerCapabilities = Field(default_factory=ServerCapabilities)
    collection_status: CapabilitySurfaceStatus = Field(default_factory=CapabilitySurfaceStatus)
    transport: TransportMetadata = Field(default_factory=TransportMetadata)
    tools: list[ToolEvidence] = Field(default_factory=list)
    resources: list[ResourceEvidence] = Field(default_factory=list)
    resource_templates: list[ResourceTemplateEvidence] = Field(default_factory=list)
    prompts: list[PromptEvidence] = Field(default_factory=list)
    canonical_fingerprint: str | None = None
    fingerprint_algorithm: str = FINGERPRINT_ALGORITHM
    normalization_notes: list[str] = Field(default_factory=list)
