"""Loaders for organizational policies and approved target manifests."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import ValidationError

from inquisitor.models.policy import (
    ApprovedTarget,
    ApprovedTargetManifest,
    AssessmentPolicy,
    RegressionPolicy,
)

MAX_POLICY_FILE_BYTES = 1 * 1024 * 1024  # 1 MiB


class PolicyLoadError(ValueError):
    """Raised when a policy or target manifest cannot be loaded or validated."""


def _read_json_file(path: Path, *, max_bytes: int = MAX_POLICY_FILE_BYTES) -> object:
    if not path.exists():
        raise PolicyLoadError(f"File not found: {path}")
    if not path.is_file():
        raise PolicyLoadError(f"Path is not a file: {path}")
    size = path.stat().st_size
    if size > max_bytes:
        raise PolicyLoadError(
            f"File exceeds maximum allowed size ({size} > {max_bytes} bytes): {path}"
        )
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyLoadError(f"Invalid JSON in {path}: {exc}") from exc


def load_assessment_policy(path: Path) -> AssessmentPolicy:
    """Load and validate an AssessmentPolicy JSON file."""
    raw = _read_json_file(path)
    try:
        return AssessmentPolicy.model_validate(raw)
    except ValidationError as exc:
        raise PolicyLoadError(f"Invalid AssessmentPolicy in {path}: {exc}") from exc


def load_regression_policy(path: Path) -> RegressionPolicy:
    """Load and validate a RegressionPolicy JSON file."""
    raw = _read_json_file(path)
    try:
        return RegressionPolicy.model_validate(raw)
    except ValidationError as exc:
        raise PolicyLoadError(f"Invalid RegressionPolicy in {path}: {exc}") from exc


def load_approved_target_manifest(path: Path) -> ApprovedTargetManifest:
    """Load and validate an ApprovedTargetManifest JSON file."""
    raw = _read_json_file(path)
    try:
        return ApprovedTargetManifest.model_validate(raw)
    except ValidationError as exc:
        raise PolicyLoadError(f"Invalid ApprovedTargetManifest in {path}: {exc}") from exc


def resolve_approved_target(manifest_path: Path, target_id: str) -> ApprovedTarget:
    """Look up an explicitly approved target by ID.

    Raises PolicyLoadError if the target ID is not explicitly registered in the
    approved manifest.
    """
    manifest = load_approved_target_manifest(manifest_path)
    target = manifest.targets.get(target_id)
    if target is None:
        known = ", ".join(sorted(manifest.targets.keys())) or "(none)"
        raise PolicyLoadError(
            f"Target '{target_id}' is not registered in approved target manifest "
            f"{manifest_path}. Approved targets: {known}"
        )
    return target
