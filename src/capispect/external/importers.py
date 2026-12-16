"""Hardened offline importers for SARIF 2.1.0 and selected MCP scanner/test outputs."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from capispect.external.models import (
    ExternalEvidenceBundle,
    ExternalObservation,
    ExternalSourceFormat,
)
from capispect.limits import (
    DEFAULT_LIMITS,
    AssessmentLimits,
    ResourceLimitExceededError,
    validate_json_depth,
)
from capispect.models.finding import EpistemicClass, Severity, VerificationStatus
from capispect.redaction import redact_sensitive_text

MAX_EXTERNAL_OBSERVATIONS = 2000


class ExternalIngestionError(ValueError):
    """Raised when an untrusted external artifact is malformed or violates limits."""


def _stable_obs_id(
    source_tool: str,
    rule_id: str,
    target_id: str,
    component: str,
    message: str,
) -> str:
    payload = f"{source_tool}|{rule_id}|{target_id}|{component}|{message}"
    return f"EXT-{hashlib.sha256(payload.encode()).hexdigest()[:16]}"


def _normalize_severity(raw: str | None) -> Severity:
    val = (raw or "").strip().lower()
    if val in {"critical", "crit"}:
        return Severity.CRITICAL
    if val in {"high", "error"}:
        return Severity.HIGH
    if val in {"medium", "moderate", "warning", "warn"}:
        return Severity.MEDIUM
    if val in {"low", "note"}:
        return Severity.LOW
    return Severity.INFO


def _load_bounded_external_json(
    path: Path, limits: AssessmentLimits = DEFAULT_LIMITS
) -> tuple[dict[str, Any], str]:
    if not path.exists() or not path.is_file():
        raise ExternalIngestionError(f"External evidence file not found: {path}")
    raw_bytes = path.read_bytes()
    if len(raw_bytes) > limits.max_input_bytes:
        raise ExternalIngestionError(
            f"External file exceeds size limit ({len(raw_bytes)} > {limits.max_input_bytes})."
        )
    digest = hashlib.sha256(raw_bytes).hexdigest()
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExternalIngestionError(f"Invalid UTF-8 JSON in {path}: {exc}") from exc
    try:
        validate_json_depth(parsed, max_depth=limits.max_json_depth)
    except ResourceLimitExceededError as exc:
        raise ExternalIngestionError(str(exc)) from exc
    if not isinstance(parsed, dict):
        raise ExternalIngestionError("External evidence root must be a JSON object.")
    return parsed, digest


def ingest_sarif_dict(
    data: dict[str, Any],
    *,
    source_sha256: str = "",
    default_target_id: str = "external:unknown",
    ingested_at: str | None = None,
) -> ExternalEvidenceBundle:
    """Ingest an OASIS SARIF 2.1.0 dictionary into an ``ExternalEvidenceBundle``."""
    version = str(data.get("version", ""))
    if version != "2.1.0":
        raise ExternalIngestionError(f"Unsupported SARIF version '{version}' (expected '2.1.0').")
    runs = data.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ExternalIngestionError("SARIF payload must contain a non-empty 'runs' list.")

    known_top = {"$schema", "version", "runs", "properties"}
    unsupported = sorted(str(k) for k in data if k not in known_top)
    limitations = [
        "Imported SARIF observations do not establish complete assessment of an MCP deployment.",
        "Imported findings remain externally reported (unverified) and never override policy.",
    ]

    observations: list[ExternalObservation] = []
    seen_ids: set[str] = set()
    dup_count = 0
    tool_names: list[str] = []
    tool_version: str | None = None

    for run in runs:
        if not isinstance(run, dict):
            continue
        driver = (
            ((run.get("tool") or {}).get("driver") or {})
            if isinstance(run.get("tool"), dict)
            else {}
        )
        t_name = str(driver.get("name") or "unknown-sarif-tool")
        t_ver = driver.get("version") or driver.get("semanticVersion")
        tool_names.append(t_name)
        if tool_version is None and t_ver is not None:
            tool_version = str(t_ver)

        # Check invocations for incomplete execution
        for inv in run.get("invocations") or []:
            if isinstance(inv, dict) and inv.get("executionSuccessful") is False:
                limitations.append(
                    f"Source tool '{t_name}' reported executionSuccessful=false (incomplete scan)."
                )

        raw_run_props = run.get("properties")
        run_props: dict[str, Any] = raw_run_props if isinstance(raw_run_props, dict) else {}
        run_target = str(run_props.get("target_id") or default_target_id)

        results = run.get("results")
        if not isinstance(results, list):
            continue

        for res in results:
            if len(observations) >= MAX_EXTERNAL_OBSERVATIONS:
                limitations.append(
                    f"Truncated observations at max cap ({MAX_EXTERNAL_OBSERVATIONS})."
                )
                break
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId") or "UNKNOWN_RULE")
            raw_level = str(res.get("level") or "warning")
            raw_props = res.get("properties")
            props: dict[str, Any] = raw_props if isinstance(raw_props, dict) else {}
            raw_sev = str(props.get("severity") or raw_level)
            raw_msg_obj = res.get("message")
            msg_obj: dict[str, Any] = raw_msg_obj if isinstance(raw_msg_obj, dict) else {}
            raw_msg = str(msg_obj.get("text") or rule_id)
            safe_msg = redact_sensitive_text(raw_msg)

            # Extract component & target from locations
            comp_name = "unknown"
            comp_type = "tool"
            target_id = run_target
            refs: list[str] = []
            locs = res.get("locations")
            if isinstance(locs, list) and locs and isinstance(locs[0], dict):
                loc0 = locs[0]
                phys = loc0.get("physicalLocation")
                if isinstance(phys, dict):
                    art = phys.get("artifactLocation")
                    if isinstance(art, dict) and art.get("uri"):
                        uri = redact_sensitive_text(str(art["uri"]))
                        refs.append(uri)
                        if target_id == "external:unknown":
                            target_id = uri.removesuffix(".json")
                log_locs = loc0.get("logicalLocations")
                if isinstance(log_locs, list) and log_locs and isinstance(log_locs[0], dict):
                    comp_name = redact_sensitive_text(str(log_locs[0].get("name") or comp_name))
                    comp_type = str(log_locs[0].get("kind") or comp_type)

            fp_map = res.get("partialFingerprints")
            orig_id = None
            if isinstance(fp_map, dict) and fp_map:
                first_key = sorted(fp_map.keys())[0]
                orig_id = str(fp_map[first_key])

            obs_id = _stable_obs_id(t_name, rule_id, target_id, comp_name, safe_msg)
            if obs_id in seen_ids:
                dup_count += 1
                continue
            seen_ids.add(obs_id)

            norm_sev = _normalize_severity(raw_sev)
            epistemic = (
                EpistemicClass.INFORMATIONAL
                if norm_sev == Severity.INFO
                else EpistemicClass.SUSPECTED_WEAKNESS
            )
            observations.append(
                ExternalObservation(
                    observation_id=obs_id,
                    source_tool=t_name,
                    source_tool_version=str(t_ver) if t_ver is not None else None,
                    source_format=ExternalSourceFormat.SARIF_2_1_0,
                    original_finding_id=orig_id,
                    original_rule_id=rule_id,
                    original_severity=raw_sev,
                    original_classification=str(props.get("epistemic_class") or raw_level),
                    normalized_severity=norm_sev,
                    epistemic_class=epistemic,
                    verification_status=VerificationStatus.NEEDS_REVIEW,
                    assessment_scope="sarif_static_or_metadata",
                    target_id=target_id,
                    component_name=comp_name,
                    component_type=comp_type,
                    title=redact_sensitive_text(f"[{t_name}:{rule_id}] {comp_name}"),
                    message=safe_msg,
                    evidence_refs=refs,
                    normalization_notes=[
                        "Imported SARIF 2.1.0; capped at suspected_weakness/informational."
                    ],
                )
            )

    content_hash = (
        source_sha256
        or hashlib.sha256(
            json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    )
    return ExternalEvidenceBundle(
        ingested_at=ingested_at or datetime.now(UTC).isoformat(),
        source_tool=", ".join(sorted(set(tool_names))) or "sarif-tool",
        source_tool_version=tool_version,
        source_format=ExternalSourceFormat.SARIF_2_1_0,
        source_content_sha256=content_hash,
        assessment_scope="sarif_2_1_0",
        coverage_limitations=limitations,
        observations=observations,
        unsupported_fields_ignored=unsupported,
        duplicate_count=dup_count,
    )


def ingest_mcpradar_dict(
    data: dict[str, Any],
    *,
    source_sha256: str = "",
    ingested_at: str | None = None,
) -> ExternalEvidenceBundle:
    """Ingest an MCPRadar JSON ScanReport (verified schema v1.1 structure)."""
    if "findings" not in data or not isinstance(data.get("findings"), list):
        raise ExternalIngestionError("MCPRadar JSON must contain a 'findings' list.")

    target_id = str(data.get("target") or data.get("server_name") or "mcpradar:unknown")
    incomplete = bool(data.get("incomplete", False))
    limitations = [
        "Imported MCPRadar findings are externally reported and unverified by Capispect.",
    ]
    if incomplete:
        limitations.append("MCPRadar reported incomplete=true; assessment coverage is partial.")

    observations: list[ExternalObservation] = []
    seen_ids: set[str] = set()
    dup_count = 0
    for item in data["findings"][:MAX_EXTERNAL_OBSERVATIONS]:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("rule_id") or item.get("id") or "MCPRADAR_UNKNOWN")
        raw_sev = str(item.get("severity") or "medium")
        comp = redact_sensitive_text(
            str(item.get("tool_name") or item.get("component") or target_id)
        )
        msg = redact_sensitive_text(str(item.get("message") or item.get("title") or rule_id))
        obs_id = _stable_obs_id("mcpradar", rule_id, target_id, comp, msg)
        if obs_id in seen_ids:
            dup_count += 1
            continue
        seen_ids.add(obs_id)
        observations.append(
            ExternalObservation(
                observation_id=obs_id,
                source_tool="mcpradar",
                source_tool_version=str(data.get("report_schema_version") or "1.1"),
                source_format=ExternalSourceFormat.MCPRADAR_JSON,
                original_finding_id=str(item.get("finding_id") or rule_id),
                original_rule_id=rule_id,
                original_severity=raw_sev,
                normalized_severity=_normalize_severity(raw_sev),
                epistemic_class=(
                    EpistemicClass.INDETERMINATE
                    if incomplete
                    else EpistemicClass.SUSPECTED_WEAKNESS
                ),
                verification_status=VerificationStatus.NEEDS_REVIEW,
                assessed_at=str(data.get("timestamp")) if data.get("timestamp") else None,
                assessment_scope="mcpradar_scan",
                target_id=target_id,
                component_name=comp,
                title=redact_sensitive_text(
                    str(item.get("title") or f"[mcpradar:{rule_id}] {comp}")
                ),
                message=msg,
                normalization_notes=["Redacted raw detail substrings on ingestion."],
            )
        )

    content_hash = (
        source_sha256
        or hashlib.sha256(
            json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    )
    return ExternalEvidenceBundle(
        ingested_at=ingested_at or datetime.now(UTC).isoformat(),
        source_tool="mcpradar",
        source_tool_version=str(data.get("report_schema_version") or "1.1"),
        source_format=ExternalSourceFormat.MCPRADAR_JSON,
        source_content_sha256=content_hash,
        assessment_scope="mcpradar_json",
        coverage_limitations=limitations,
        observations=observations,
        duplicate_count=dup_count,
    )


def ingest_cisco_mcp_scanner_dict(
    data: dict[str, Any],
    *,
    source_sha256: str = "",
    default_target_id: str = "cisco:unknown",
    ingested_at: str | None = None,
) -> ExternalEvidenceBundle:
    """Ingest Cisco MCP Scanner raw JSON output (supporting tri-state is_safe)."""
    items = data.get("results") if isinstance(data.get("results"), list) else data.get("tools")
    if not isinstance(items, list):
        raise ExternalIngestionError(
            "Cisco MCP Scanner JSON must contain 'results' or 'tools' list."
        )

    target_id = str(data.get("server_url") or data.get("target_id") or default_target_id)
    limitations = [
        "Imported Cisco MCP Scanner outputs may rely on external LLM/API analyzers (unverified).",
    ]
    observations: list[ExternalObservation] = []
    seen_ids: set[str] = set()
    dup_count = 0

    for entry in items[:MAX_EXTERNAL_OBSERVATIONS]:
        if not isinstance(entry, dict):
            continue
        comp = redact_sensitive_text(str(entry.get("tool_name") or entry.get("name") or "unknown"))
        is_safe = entry.get("is_safe")
        findings = entry.get("findings") or {}

        if is_safe is None:
            msg = f"Cisco MCP Scanner returned tri-state is_safe=null (UNKNOWN) for '{comp}'."
            obs_id = _stable_obs_id("cisco-mcp-scanner", "CISCO_UNKNOWN", target_id, comp, msg)
            if obs_id not in seen_ids:
                seen_ids.add(obs_id)
                observations.append(
                    ExternalObservation(
                        observation_id=obs_id,
                        source_tool="cisco-mcp-scanner",
                        source_format=ExternalSourceFormat.CISCO_MCP_SCANNER_JSON,
                        original_rule_id="CISCO_UNKNOWN",
                        original_severity="unknown",
                        original_classification="UNKNOWN",
                        normalized_severity=Severity.INFO,
                        epistemic_class=EpistemicClass.INDETERMINATE,
                        assessment_scope="cisco_scanner_raw",
                        target_id=target_id,
                        component_name=comp,
                        title=f"[cisco-mcp-scanner] Indeterminate verdict for {comp}",
                        message=msg,
                        normalization_notes=[
                            "Mapped Cisco tri-state is_safe=None to indeterminate."
                        ],
                    )
                )
            continue

        if isinstance(findings, dict):
            for analyzer_name, detail in sorted(findings.items()):
                if not isinstance(detail, dict):
                    continue
                sev_raw = str(detail.get("severity") or ("high" if is_safe is False else "info"))
                summary = redact_sensitive_text(
                    str(detail.get("summary") or detail.get("threat_name") or analyzer_name)
                )
                rule_id = f"CISCO-{str(analyzer_name).upper()}"
                obs_id = _stable_obs_id("cisco-mcp-scanner", rule_id, target_id, comp, summary)
                if obs_id in seen_ids:
                    dup_count += 1
                    continue
                seen_ids.add(obs_id)
                observations.append(
                    ExternalObservation(
                        observation_id=obs_id,
                        source_tool="cisco-mcp-scanner",
                        source_format=ExternalSourceFormat.CISCO_MCP_SCANNER_JSON,
                        original_rule_id=rule_id,
                        original_severity=sev_raw,
                        original_classification="UNSAFE" if is_safe is False else "SAFE",
                        normalized_severity=_normalize_severity(sev_raw),
                        epistemic_class=(
                            EpistemicClass.SUSPECTED_WEAKNESS
                            if is_safe is False
                            else EpistemicClass.INFORMATIONAL
                        ),
                        assessment_scope=f"cisco_{analyzer_name}",
                        target_id=target_id,
                        component_name=comp,
                        title=f"[cisco-mcp-scanner:{analyzer_name}] {comp}",
                        message=summary,
                    )
                )

    content_hash = (
        source_sha256
        or hashlib.sha256(
            json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    )
    return ExternalEvidenceBundle(
        ingested_at=ingested_at or datetime.now(UTC).isoformat(),
        source_tool="cisco-mcp-scanner",
        source_format=ExternalSourceFormat.CISCO_MCP_SCANNER_JSON,
        source_content_sha256=content_hash,
        assessment_scope="cisco_mcp_scanner_json",
        coverage_limitations=limitations,
        observations=observations,
        duplicate_count=dup_count,
    )


def ingest_mcp_aegis_dict(
    data: dict[str, Any],
    *,
    source_sha256: str = "",
    default_target_id: str = "mcp-aegis:unknown",
    ingested_at: str | None = None,
) -> ExternalEvidenceBundle:
    """Ingest MCP Aegis functional QA ``--json`` test results ({summary, suites})."""
    suites = data.get("suites")
    if not isinstance(suites, list):
        raise ExternalIngestionError("MCP Aegis JSON must contain a 'suites' list.")

    target_id = str(data.get("target_id") or default_target_id)
    limitations = [
        "MCP Aegis is a functional QA harness, not a security scanner; functional results only.",
    ]
    observations: list[ExternalObservation] = []
    seen_ids: set[str] = set()
    dup_count = 0

    for suite in suites:
        if not isinstance(suite, dict):
            continue
        suite_name = str(suite.get("description") or suite.get("name") or "suite")
        for test in suite.get("tests") or []:
            if len(observations) >= MAX_EXTERNAL_OBSERVATIONS:
                break
            if not isinstance(test, dict):
                continue
            status = str(
                test.get("status") or ("passed" if test.get("passed") else "failed")
            ).lower()
            comp = redact_sensitive_text(str(test.get("tool") or test.get("it") or suite_name))
            msg = redact_sensitive_text(
                str(
                    test.get("error") or f"Functional test '{test.get('it', comp)}' status={status}"
                )
            )
            rule_id = "AEGIS-FUNC-FAIL" if status != "passed" else "AEGIS-FUNC-PASS"
            obs_id = _stable_obs_id("mcp-aegis", rule_id, target_id, comp, msg)
            if obs_id in seen_ids:
                dup_count += 1
                continue
            seen_ids.add(obs_id)
            observations.append(
                ExternalObservation(
                    observation_id=obs_id,
                    source_tool="mcp-aegis",
                    source_format=ExternalSourceFormat.MCP_AEGIS_JSON,
                    original_rule_id=rule_id,
                    original_severity="medium" if status != "passed" else "info",
                    original_classification=f"functional_test:{status}",
                    normalized_severity=Severity.MEDIUM if status != "passed" else Severity.INFO,
                    epistemic_class=(
                        EpistemicClass.SUSPECTED_WEAKNESS
                        if status != "passed"
                        else EpistemicClass.INFORMATIONAL
                    ),
                    assessment_scope="functional_behavioral_qa",
                    target_id=target_id,
                    component_name=comp,
                    title=f"[mcp-aegis:{status}] {comp}",
                    message=msg,
                )
            )

    content_hash = (
        source_sha256
        or hashlib.sha256(
            json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    )
    return ExternalEvidenceBundle(
        ingested_at=ingested_at or datetime.now(UTC).isoformat(),
        source_tool="mcp-aegis",
        source_format=ExternalSourceFormat.MCP_AEGIS_JSON,
        source_content_sha256=content_hash,
        assessment_scope="mcp_aegis_functional_json",
        coverage_limitations=limitations,
        observations=observations,
        duplicate_count=dup_count,
    )


def ingest_external_file(
    path: Path,
    source_format: ExternalSourceFormat,
    *,
    default_target_id: str = "external:unknown",
    limits: AssessmentLimits = DEFAULT_LIMITS,
) -> ExternalEvidenceBundle:
    """Load and ingest an untrusted external JSON/SARIF file with bounded resource checks."""
    data, digest = _load_bounded_external_json(path, limits=limits)
    if source_format == ExternalSourceFormat.SARIF_2_1_0:
        return ingest_sarif_dict(data, source_sha256=digest, default_target_id=default_target_id)
    if source_format == ExternalSourceFormat.MCPRADAR_JSON:
        return ingest_mcpradar_dict(data, source_sha256=digest)
    if source_format == ExternalSourceFormat.CISCO_MCP_SCANNER_JSON:
        return ingest_cisco_mcp_scanner_dict(
            data, source_sha256=digest, default_target_id=default_target_id
        )
    if source_format == ExternalSourceFormat.MCP_AEGIS_JSON:
        return ingest_mcp_aegis_dict(
            data, source_sha256=digest, default_target_id=default_target_id
        )
    raise ExternalIngestionError(f"Unsupported external format: {source_format}")
