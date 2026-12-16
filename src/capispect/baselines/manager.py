"""Security baseline creation, persistence, and integrity verification."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from capispect import BASELINE_SCHEMA_VERSION, FINGERPRINT_ALGORITHM
from capispect.collectors.base import MAX_SNAPSHOT_BYTES, InvalidSnapshotError
from capispect.collectors.offline import load_offline_snapshot
from capispect.compat import normalize_schema_version
from capispect.models.baseline import SecurityBaseline
from capispect.models.evidence import EvidenceBundle
from capispect.models.policy import AssessmentPolicy
from capispect.normalization import compute_sha256, normalize_evidence
from capispect.rules import run_assessment


class BaselineIntegrityError(ValueError):
    """Raised when a loaded SecurityBaseline fails fingerprint integrity verification."""


def compute_baseline_fingerprint(surface_fingerprint: str, finding_ids: list[str]) -> str:
    """Compute a deterministic fingerprint covering both surface metadata and finding IDs."""
    return compute_sha256(
        {
            "surface_fingerprint": surface_fingerprint,
            "finding_ids": sorted(set(finding_ids)),
        }
    )


def create_baseline(
    bundle: EvidenceBundle,
    *,
    baseline_id: str | None = None,
    approved_by: str | None = None,
    notes: str | None = None,
    policy: AssessmentPolicy | None = None,
) -> SecurityBaseline:
    """Create a canonically fingerprinted SecurityBaseline from an EvidenceBundle."""
    report = run_assessment(bundle, policy=policy)
    canonical_bundle = report.evidence
    surface_fp = report.evidence_fingerprint
    finding_ids = sorted({f.finding_id for f in report.findings})
    baseline_fp = compute_baseline_fingerprint(surface_fp, finding_ids)
    resolved_id = baseline_id or f"{canonical_bundle.target_id}-baseline"

    return SecurityBaseline(
        schema_version=BASELINE_SCHEMA_VERSION,
        baseline_id=resolved_id,
        created_at=datetime.now(UTC).isoformat(),
        approved_by=approved_by,
        notes=notes,
        fingerprint_algorithm=FINGERPRINT_ALGORITHM,
        surface_fingerprint=surface_fp,
        baseline_fingerprint=baseline_fp,
        evidence=canonical_bundle,
        findings=report.findings,
        finding_ids=finding_ids,
    )


def verify_baseline_integrity(baseline: SecurityBaseline) -> bool:
    """Verify that stored surface and baseline fingerprints match embedded evidence."""
    recomputed_bundle = normalize_evidence(baseline.evidence)
    if recomputed_bundle.canonical_fingerprint != baseline.surface_fingerprint:
        return False
    recomputed_baseline_fp = compute_baseline_fingerprint(
        baseline.surface_fingerprint, baseline.finding_ids
    )
    return recomputed_baseline_fp == baseline.baseline_fingerprint


def save_baseline(baseline: SecurityBaseline, path: Path) -> None:
    """Persist a SecurityBaseline as deterministic UTF-8 JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(baseline.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"
    path.write_text(rendered, encoding="utf-8")


def load_baseline_or_snapshot(
    path: Path,
    *,
    policy: AssessmentPolicy | None = None,
    verify_integrity: bool = True,
) -> SecurityBaseline:
    """Load a ``SecurityBaseline`` JSON file, or promote an offline snapshot into a baseline.

    If ``path`` contains a ``SecurityBaseline`` (``schema_version == capispect.baseline/v1``),
    its fingerprint integrity is verified before returning. Otherwise, the file is loaded
    via ``load_offline_snapshot`` and converted into an ephemeral baseline for comparison.
    """
    if not path.exists():
        raise InvalidSnapshotError(f"Baseline or snapshot file not found: {path}")
    if not path.is_file():
        raise InvalidSnapshotError(f"Path is not a file: {path}")
    size = path.stat().st_size
    if size > MAX_SNAPSHOT_BYTES:
        raise InvalidSnapshotError(
            f"File exceeds size limit ({size} > {MAX_SNAPSHOT_BYTES} bytes): {path}"
        )

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InvalidSnapshotError(f"Invalid JSON in {path}: {exc}") from exc

    if (
        isinstance(raw, dict)
        and normalize_schema_version(raw.get("schema_version")) == BASELINE_SCHEMA_VERSION
    ):
        try:
            baseline = SecurityBaseline.model_validate(raw)
        except ValidationError as exc:
            raise InvalidSnapshotError(f"Invalid SecurityBaseline in {path}: {exc}") from exc
        if verify_integrity and not verify_baseline_integrity(baseline):
            raise BaselineIntegrityError(
                f"Baseline integrity check failed for {path}: embedded evidence no longer "
                "matches recorded surface_fingerprint or baseline_fingerprint."
            )
        return baseline

    bundle = load_offline_snapshot(path)
    return create_baseline(bundle, baseline_id=path.stem, policy=policy)
