"""Offline snapshot collector — zero subprocess execution, zero network I/O."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from capispect import (
    ASSESSMENT_SCHEMA_VERSION,
    BASELINE_SCHEMA_VERSION,
    EVIDENCE_SCHEMA_VERSION,
)
from capispect.collectors.base import MAX_SNAPSHOT_BYTES, InvalidSnapshotError
from capispect.compat import normalize_schema_version
from capispect.limits import (
    DEFAULT_LIMITS,
    AssessmentLimits,
    ResourceLimitExceededError,
    validate_json_depth,
)
from capispect.models.evidence import (
    CapabilitySurfaceStatus,
    CollectionMode,
    EvidenceBundle,
    SurfaceStatus,
)
from capispect.normalization import normalize_evidence


def _infer_collection_status(raw: dict[str, Any]) -> dict[str, Any]:
    """Populate explicit SurfaceStatus values when loading a simplified raw snapshot."""
    if "collection_status" in raw and isinstance(raw["collection_status"], dict):
        return raw

    inferred = CapabilitySurfaceStatus(
        tools=(
            SurfaceStatus.COLLECTED
            if "tools" in raw and raw["tools"] is not None
            else SurfaceStatus.NOT_COLLECTED
        ),
        resources=(
            SurfaceStatus.COLLECTED
            if "resources" in raw and raw["resources"] is not None
            else SurfaceStatus.NOT_COLLECTED
        ),
        resource_templates=(
            SurfaceStatus.COLLECTED
            if "resource_templates" in raw and raw["resource_templates"] is not None
            else SurfaceStatus.NOT_COLLECTED
        ),
        prompts=(
            SurfaceStatus.COLLECTED
            if "prompts" in raw and raw["prompts"] is not None
            else SurfaceStatus.NOT_COLLECTED
        ),
    )
    patched = dict(raw)
    patched["collection_status"] = inferred.model_dump(mode="json")
    return patched


def load_offline_snapshot(
    path: Path, *, limits: AssessmentLimits = DEFAULT_LIMITS
) -> EvidenceBundle:
    """Load, validate, and normalize an EvidenceBundle from a local JSON file.

    Supports:
    - Canonical ``capispect.evidence/v1`` bundles.
    - ``capispect.baseline/v1`` files (extracts embedded ``evidence``).
    - ``capispect.assessment/v1`` files (extracts embedded ``evidence``).
    - Simplified raw MCP snapshot dictionaries containing server metadata,
      ``capabilities``, ``tools``, ``resources``, ``resource_templates``, and ``prompts``.

    Security guarantee: Never executes server code or opens network connections.
    """
    if not path.exists():
        raise InvalidSnapshotError(f"Snapshot file not found: {path}")
    if not path.is_file():
        raise InvalidSnapshotError(f"Snapshot path is not a file: {path}")

    size = path.stat().st_size
    max_bytes = min(MAX_SNAPSHOT_BYTES, limits.max_input_bytes)
    if size > max_bytes:
        raise InvalidSnapshotError(
            f"Snapshot file exceeds size limit ({size} > {max_bytes} bytes): {path}"
        )

    try:
        raw_obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidSnapshotError(f"Failed to parse JSON snapshot {path}: {exc}") from exc

    try:
        validate_json_depth(raw_obj, max_depth=limits.max_json_depth)
    except ResourceLimitExceededError as exc:
        raise InvalidSnapshotError(f"Resource limit exceeded in {path}: {exc}") from exc

    if not isinstance(raw_obj, dict):
        raise InvalidSnapshotError(f"Snapshot root must be a JSON object: {path}")

    schema_version = normalize_schema_version(raw_obj.get("schema_version"))
    evidence_payload: dict[str, Any]

    if schema_version in {BASELINE_SCHEMA_VERSION, ASSESSMENT_SCHEMA_VERSION}:
        nested = raw_obj.get("evidence")
        if not isinstance(nested, dict):
            raise InvalidSnapshotError(
                f"Artifact {path} with schema_version={schema_version} missing 'evidence' object"
            )
        evidence_payload = dict(nested)
    elif schema_version == EVIDENCE_SCHEMA_VERSION or schema_version is None:
        evidence_payload = dict(raw_obj)
    else:
        raise InvalidSnapshotError(
            f"Unsupported schema_version '{raw_obj.get('schema_version')}' in snapshot {path}"
        )

    if isinstance(evidence_payload.get("schema_version"), str):
        evidence_payload["schema_version"] = (
            normalize_schema_version(evidence_payload["schema_version"]) or EVIDENCE_SCHEMA_VERSION
        )
    evidence_payload.setdefault("schema_version", EVIDENCE_SCHEMA_VERSION)
    evidence_payload.setdefault("target_id", path.stem)
    evidence_payload.setdefault("collection_mode", CollectionMode.OFFLINE.value)
    evidence_payload.setdefault("collected_at", datetime.now(UTC).isoformat())
    evidence_payload.setdefault("source_reference", path.name)
    evidence_payload = _infer_collection_status(evidence_payload)

    try:
        bundle = EvidenceBundle.model_validate(evidence_payload)
    except ValidationError as exc:
        raise InvalidSnapshotError(f"Snapshot validation failed for {path}: {exc}") from exc

    if len(bundle.tools) > limits.max_tools:
        raise InvalidSnapshotError(
            f"Snapshot tool count ({len(bundle.tools)}) exceeds limit ({limits.max_tools}): {path}"
        )
    if len(bundle.resources) + len(bundle.resource_templates) > limits.max_resources:
        raise InvalidSnapshotError(
            f"Snapshot resource count exceeds limit ({limits.max_resources}): {path}"
        )
    if len(bundle.prompts) > limits.max_prompts:
        raise InvalidSnapshotError(
            f"Snapshot prompt count ({len(bundle.prompts)}) exceeds limit "
            f"({limits.max_prompts}): {path}"
        )

    return normalize_evidence(bundle)
