"""Offline snapshot collector — zero subprocess execution, zero network I/O."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from inquisitor import (
    ASSESSMENT_SCHEMA_VERSION,
    BASELINE_SCHEMA_VERSION,
    EVIDENCE_SCHEMA_VERSION,
)
from inquisitor.collectors.base import MAX_SNAPSHOT_BYTES, InvalidSnapshotError
from inquisitor.models.evidence import (
    CapabilitySurfaceStatus,
    CollectionMode,
    EvidenceBundle,
    SurfaceStatus,
)
from inquisitor.normalization import normalize_evidence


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


def load_offline_snapshot(path: Path) -> EvidenceBundle:
    """Load, validate, and normalize an EvidenceBundle from a local JSON file.

    Supports:
    - Canonical ``inquisitor.evidence/v1`` bundles.
    - ``inquisitor.baseline/v1`` files (extracts embedded ``evidence``).
    - ``inquisitor.assessment/v1`` files (extracts embedded ``evidence``).
    - Simplified raw MCP snapshot dictionaries containing server metadata,
      ``capabilities``, ``tools``, ``resources``, ``resource_templates``, and ``prompts``.

    Security guarantee: Never executes server code or opens network connections.
    """
    if not path.exists():
        raise InvalidSnapshotError(f"Snapshot file not found: {path}")
    if not path.is_file():
        raise InvalidSnapshotError(f"Snapshot path is not a file: {path}")

    size = path.stat().st_size
    if size > MAX_SNAPSHOT_BYTES:
        raise InvalidSnapshotError(
            f"Snapshot file exceeds size limit ({size} > {MAX_SNAPSHOT_BYTES} bytes): {path}"
        )

    try:
        raw_obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InvalidSnapshotError(f"Failed to parse JSON snapshot {path}: {exc}") from exc

    if not isinstance(raw_obj, dict):
        raise InvalidSnapshotError(f"Snapshot root must be a JSON object: {path}")

    schema_version = raw_obj.get("schema_version")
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
            f"Unsupported schema_version '{schema_version}' in snapshot {path}"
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

    return normalize_evidence(bundle)
