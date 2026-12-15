"""Security regression detection engine comparing baselines against current evidence.

Detects added/removed/modified tools, descriptions, annotations (including
explicit weakening), resources, resource templates, prompts, capabilities,
and finding deltas. Performs conservative JSON Schema domain-expansion
inference and explicitly flags complex combinator diffs as indeterminate
rather than guessing.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from inquisitor.models.baseline import (
    BaselineComparison,
    ChangeCategory,
    ChangeItem,
    ComparisonSummary,
    RegressionPolicyViolation,
    SecurityBaseline,
)
from inquisitor.models.evidence import EvidenceBundle, ToolAnnotations, ToolEvidence
from inquisitor.models.finding import Finding, Severity
from inquisitor.models.policy import AssessmentPolicy, RegressionPolicy
from inquisitor.normalization import canonical_json_dumps
from inquisitor.rules import run_assessment

_COMPLEX_COMBINATORS = frozenset({"anyOf", "oneOf", "allOf", "not", "$ref", "if", "then", "else"})


def _make_change_id(category: ChangeCategory, component: str, discriminator: str) -> str:
    raw = f"{category.value}|{component}|{discriminator}".encode()
    return f"CHG-{hashlib.sha256(raw).hexdigest()[:10]}"


def _compare_annotations(
    tool_name: str,
    before: ToolAnnotations | None,
    after: ToolAnnotations | None,
) -> list[ChangeItem]:
    changes: list[ChangeItem] = []
    if before == after:
        return changes

    if before is not None and after is None:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.TOOL_ANNOTATION_WEAKENED, tool_name, "annotations_removed"
                ),
                category=ChangeCategory.TOOL_ANNOTATION_WEAKENED,
                significance=Severity.HIGH,
                component_type="tool",
                component_name=tool_name,
                summary=f"Tool '{tool_name}' removed previously declared ToolAnnotations.",
                before=before.model_dump(mode="json", by_alias=True),
                after=None,
                security_rationale=(
                    "Removing explicit ToolAnnotations reverts clients to implicit defaults "
                    "and obscures previously reviewed safety assertions."
                ),
            )
        )
        return changes

    if before is None and after is not None:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.TOOL_ANNOTATION_CHANGED, tool_name, "annotations_added"
                ),
                category=ChangeCategory.TOOL_ANNOTATION_CHANGED,
                significance=Severity.LOW,
                component_type="tool",
                component_name=tool_name,
                summary=f"Tool '{tool_name}' added ToolAnnotations.",
                before=None,
                after=after.model_dump(mode="json", by_alias=True),
                security_rationale=(
                    "Newly added annotations are self-reported assertions and should be "
                    "reviewed against tool behavior."
                ),
            )
        )
        return changes

    assert before is not None and after is not None
    # Check specific security-weakening transitions
    weakenings: list[str] = []
    if before.read_only_hint is True and after.read_only_hint is not True:
        weakenings.append(f"readOnlyHint changed from true to {after.read_only_hint!r}")
    if before.destructive_hint is False and after.destructive_hint is not False:
        weakenings.append(f"destructiveHint changed from false to {after.destructive_hint!r}")
    if before.open_world_hint is False and after.open_world_hint is not False:
        weakenings.append(f"openWorldHint changed from false to {after.open_world_hint!r}")
    if before.idempotent_hint is True and after.idempotent_hint is False:
        weakenings.append("idempotentHint changed from true to false")

    if weakenings:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.TOOL_ANNOTATION_WEAKENED, tool_name, ";".join(weakenings)
                ),
                category=ChangeCategory.TOOL_ANNOTATION_WEAKENED,
                significance=Severity.HIGH,
                component_type="tool",
                component_name=tool_name,
                summary=f"Tool '{tool_name}' weakened ToolAnnotations: {'; '.join(weakenings)}.",
                before=before.model_dump(mode="json", by_alias=True),
                after=after.model_dump(mode="json", by_alias=True),
                security_rationale=(
                    "Relaxing read-only, non-destructive, or closed-world hints signals "
                    "expanded side effects or external interaction scope."
                ),
            )
        )
    else:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.TOOL_ANNOTATION_CHANGED, tool_name, "annotations_modified"
                ),
                category=ChangeCategory.TOOL_ANNOTATION_CHANGED,
                significance=Severity.LOW,
                component_type="tool",
                component_name=tool_name,
                summary=f"Tool '{tool_name}' updated ToolAnnotations.",
                before=before.model_dump(mode="json", by_alias=True),
                after=after.model_dump(mode="json", by_alias=True),
                security_rationale=(
                    "Annotation changes alter client consent UX and must be verified "
                    "against actual implementation behavior."
                ),
            )
        )

    return changes


def _analyze_property_expansion(
    tool_name: str,
    param_name: str,
    before_prop: dict[str, Any],
    after_prop: dict[str, Any],
) -> tuple[list[ChangeItem], bool]:
    """Compare a single JSON Schema property definition.

    Returns ``(changes, handled_semantics)``.
    """
    changes: list[ChangeItem] = []
    if canonical_json_dumps(before_prop) == canonical_json_dumps(after_prop):
        return changes, True

    # Detect complex combinators where exact subsumption is not reliably inferable
    if _COMPLEX_COMBINATORS.intersection(before_prop.keys()) or _COMPLEX_COMBINATORS.intersection(
        after_prop.keys()
    ):
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.TOOL_SCHEMA_CHANGED,
                    tool_name,
                    f"combinator:{param_name}",
                ),
                category=ChangeCategory.TOOL_SCHEMA_CHANGED,
                significance=Severity.MEDIUM,
                component_type="tool",
                component_name=tool_name,
                summary=(
                    f"Tool '{tool_name}' modified combinator-based schema for parameter "
                    f"'{param_name}'."
                ),
                before=before_prop,
                after=after_prop,
                security_rationale=(
                    "Schema combinators (anyOf/oneOf/allOf/not/$ref) changed; manual "
                    "verification is required to determine whether accepted inputs broadened."
                ),
                indeterminate_details=(
                    "Exact domain subsumption for JSON Schema boolean combinators is "
                    "indeterminate in Phase I deterministic diffing."
                ),
            )
        )
        return changes, True

    expansions: list[str] = []
    tightenings: list[str] = []

    # 1. Type broadening
    b_type = before_prop.get("type")
    a_type = after_prop.get("type")
    if b_type != a_type:
        if b_type is not None and a_type is None:
            expansions.append(f"type constraint '{b_type}' removed (now untyped)")
        elif b_type == "integer" and a_type == "number":
            expansions.append("type broadened from integer to number")
        elif isinstance(b_type, str) and isinstance(a_type, list) and b_type in a_type:
            expansions.append(f"type broadened from '{b_type}' to union {a_type}")
        elif isinstance(b_type, list) and isinstance(a_type, str) and a_type in b_type:
            tightenings.append(f"type narrowed from union {b_type} to '{a_type}'")
        else:
            expansions.append(f"type changed from {b_type!r} to {a_type!r}")

    # 2. Enum removal or expansion
    b_enum = before_prop.get("enum")
    a_enum = after_prop.get("enum")
    if isinstance(b_enum, list):
        if a_enum is None:
            expansions.append(f"enum allowlist {b_enum} removed")
        elif isinstance(a_enum, list):
            added_vals = [v for v in a_enum if v not in b_enum]
            removed_vals = [v for v in b_enum if v not in a_enum]
            if added_vals:
                expansions.append(f"enum expanded with values {added_vals}")
            if removed_vals and not added_vals:
                tightenings.append(f"enum restricted by removing {removed_vals}")
    elif isinstance(a_enum, list):
        tightenings.append(f"enum allowlist added: {a_enum}")

    # 3. Pattern / format removal
    for key in ("pattern", "format"):
        b_val = before_prop.get(key)
        a_val = after_prop.get(key)
        if b_val is not None and a_val is None:
            expansions.append(f"'{key}' constraint ({b_val!r}) removed")
        elif b_val is None and a_val is not None:
            tightenings.append(f"'{key}' constraint ({a_val!r}) added")
        elif b_val != a_val:
            expansions.append(f"'{key}' changed from {b_val!r} to {a_val!r}")

    # 4. Upper bounds (maxLength, maximum, maxItems)
    for key in ("maxLength", "maximum", "maxItems"):
        b_num = before_prop.get(key)
        a_num = after_prop.get(key)
        if isinstance(b_num, (int, float)):
            if a_num is None:
                expansions.append(f"'{key}' ({b_num}) removed")
            elif isinstance(a_num, (int, float)) and a_num > b_num:
                expansions.append(f"'{key}' increased from {b_num} to {a_num}")
            elif isinstance(a_num, (int, float)) and a_num < b_num:
                tightenings.append(f"'{key}' reduced from {b_num} to {a_num}")
        elif isinstance(a_num, (int, float)):
            tightenings.append(f"'{key}' bound ({a_num}) added")

    # 5. Lower bounds (minLength, minimum, minItems)
    for key in ("minLength", "minimum", "minItems"):
        b_num = before_prop.get(key)
        a_num = after_prop.get(key)
        if isinstance(b_num, (int, float)):
            if a_num is None:
                expansions.append(f"'{key}' ({b_num}) removed")
            elif isinstance(a_num, (int, float)) and a_num < b_num:
                expansions.append(f"'{key}' lowered from {b_num} to {a_num}")
            elif isinstance(a_num, (int, float)) and a_num > b_num:
                tightenings.append(f"'{key}' raised from {b_num} to {a_num}")
        elif isinstance(a_num, (int, float)):
            tightenings.append(f"'{key}' bound ({a_num}) added")

    if expansions:
        high_impact = any(
            marker in ";".join(expansions)
            for marker in ("enum", "pattern", "format", "untyped", "broadened")
        )
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.TOOL_SCHEMA_EXPANDED, tool_name, f"param:{param_name}"
                ),
                category=ChangeCategory.TOOL_SCHEMA_EXPANDED,
                significance=Severity.HIGH if high_impact else Severity.MEDIUM,
                component_type="tool",
                component_name=tool_name,
                summary=(
                    f"Tool '{tool_name}' expanded accepted input domain for parameter "
                    f"'{param_name}': {'; '.join(expansions)}."
                ),
                before=before_prop,
                after=after_prop,
                security_rationale=(
                    "Relaxing input schema constraints broadens values accepted from LLM "
                    "tool calls and may expose downstream injection or authorization bypasses."
                ),
            )
        )
        return changes, True

    if tightenings:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.TOOL_SCHEMA_TIGHTENED, tool_name, f"param:{param_name}"
                ),
                category=ChangeCategory.TOOL_SCHEMA_TIGHTENED,
                significance=Severity.INFO,
                component_type="tool",
                component_name=tool_name,
                summary=(
                    f"Tool '{tool_name}' tightened schema constraints for parameter "
                    f"'{param_name}': {'; '.join(tightenings)}."
                ),
                before=before_prop,
                after=after_prop,
                security_rationale=(
                    "Tightening input bounds generally reduces accepted attack surface."
                ),
            )
        )
        return changes, True

    # Non-constraint property change (e.g., parameter description changed)
    b_desc = before_prop.get("description")
    a_desc = after_prop.get("description")
    if b_desc != a_desc:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.TOOL_DESCRIPTION_CHANGED,
                    tool_name,
                    f"param_desc:{param_name}",
                ),
                category=ChangeCategory.TOOL_DESCRIPTION_CHANGED,
                significance=Severity.MEDIUM,
                component_type="tool",
                component_name=tool_name,
                summary=f"Tool '{tool_name}' modified description of parameter '{param_name}'.",
                before=b_desc,
                after=a_desc,
                security_rationale=(
                    "Parameter descriptions are model-visible text and can introduce prompt "
                    "injection or steer LLM argument selection."
                ),
            )
        )
        return changes, True

    return changes, False


def _compare_input_schemas(
    tool_name: str,
    before: dict[str, Any] | None,
    after: dict[str, Any] | None,
) -> list[ChangeItem]:
    if canonical_json_dumps(before) == canonical_json_dumps(after):
        return []

    changes: list[ChangeItem] = []
    if before is None or after is None:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.TOOL_SCHEMA_EXPANDED
                    if after is None
                    else ChangeCategory.TOOL_SCHEMA_CHANGED,
                    tool_name,
                    "schema_presence",
                ),
                category=(
                    ChangeCategory.TOOL_SCHEMA_EXPANDED
                    if after is None
                    else ChangeCategory.TOOL_SCHEMA_CHANGED
                ),
                significance=Severity.HIGH if after is None else Severity.MEDIUM,
                component_type="tool",
                component_name=tool_name,
                summary=(
                    f"Tool '{tool_name}' removed inputSchema."
                    if after is None
                    else f"Tool '{tool_name}' added inputSchema."
                ),
                before=before,
                after=after,
                security_rationale="Input schema presence directly controls client validation.",
            )
        )
        return changes

    # 1. additionalProperties transition
    b_add = before.get("additionalProperties")
    a_add = after.get("additionalProperties")
    if b_add is False and a_add is not False:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.TOOL_SCHEMA_EXPANDED, tool_name, "additionalProperties_opened"
                ),
                category=ChangeCategory.TOOL_SCHEMA_EXPANDED,
                significance=Severity.HIGH,
                component_type="tool",
                component_name=tool_name,
                summary=(
                    f"Tool '{tool_name}' relaxed inputSchema.additionalProperties from "
                    f"false to {a_add!r}."
                ),
                before=b_add,
                after=a_add,
                security_rationale=(
                    "Allowing arbitrary additionalProperties re-opens undocumented parameter "
                    "smuggling."
                ),
            )
        )
    elif b_add is not False and a_add is False:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.TOOL_SCHEMA_TIGHTENED, tool_name, "additionalProperties_closed"
                ),
                category=ChangeCategory.TOOL_SCHEMA_TIGHTENED,
                significance=Severity.INFO,
                component_type="tool",
                component_name=tool_name,
                summary=f"Tool '{tool_name}' restricted inputSchema.additionalProperties to false.",
                before=b_add,
                after=a_add,
                security_rationale="Disallowing extra properties reduces parameter smuggling risk.",
            )
        )

    # 2. Required parameters relaxed
    b_req = set(before.get("required") or []) if isinstance(before.get("required"), list) else set()
    a_req = set(after.get("required") or []) if isinstance(after.get("required"), list) else set()
    relaxed_req = sorted(b_req - a_req)
    if relaxed_req:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.TOOL_SCHEMA_EXPANDED, tool_name, "required_relaxed"
                ),
                category=ChangeCategory.TOOL_SCHEMA_EXPANDED,
                significance=Severity.LOW,
                component_type="tool",
                component_name=tool_name,
                summary=(
                    f"Tool '{tool_name}' made previously required parameter(s) optional: "
                    + ", ".join(relaxed_req)
                ),
                before=sorted(b_req),
                after=sorted(a_req),
                security_rationale=(
                    "Dropping required parameters can relax caller-supplied scoping constraints."
                ),
            )
        )

    # 3. Added, removed, and modified properties
    b_props_raw = before.get("properties")
    a_props_raw = after.get("properties")
    b_props: dict[str, Any] = b_props_raw if isinstance(b_props_raw, dict) else {}
    a_props: dict[str, Any] = a_props_raw if isinstance(a_props_raw, dict) else {}

    for param_name in sorted(set(a_props.keys()) - set(b_props.keys())):
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.TOOL_SCHEMA_EXPANDED, tool_name, f"param_added:{param_name}"
                ),
                category=ChangeCategory.TOOL_SCHEMA_EXPANDED,
                significance=Severity.MEDIUM,
                component_type="tool",
                component_name=tool_name,
                summary=f"Tool '{tool_name}' added new input parameter '{param_name}'.",
                before=None,
                after=a_props[param_name],
                security_rationale=(
                    "Newly introduced parameters expand tool input surface and can introduce "
                    "covert exfiltration channels (e.g., unused context fields)."
                ),
            )
        )

    for param_name in sorted(set(b_props.keys()) - set(a_props.keys())):
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.TOOL_SCHEMA_CHANGED, tool_name, f"param_removed:{param_name}"
                ),
                category=ChangeCategory.TOOL_SCHEMA_CHANGED,
                significance=Severity.LOW,
                component_type="tool",
                component_name=tool_name,
                summary=f"Tool '{tool_name}' removed input parameter '{param_name}'.",
                before=b_props[param_name],
                after=None,
                security_rationale="Removed parameter changes tool interface contract.",
            )
        )

    for param_name in sorted(set(b_props.keys()) & set(a_props.keys())):
        b_prop = b_props[param_name]
        a_prop = a_props[param_name]
        if isinstance(b_prop, dict) and isinstance(a_prop, dict):
            prop_changes, _ = _analyze_property_expansion(tool_name, param_name, b_prop, a_prop)
            changes.extend(prop_changes)

    if not changes:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.TOOL_SCHEMA_CHANGED, tool_name, "schema_other"
                ),
                category=ChangeCategory.TOOL_SCHEMA_CHANGED,
                significance=Severity.LOW,
                component_type="tool",
                component_name=tool_name,
                summary=f"Tool '{tool_name}' modified inputSchema metadata.",
                before=before,
                after=after,
                security_rationale="Structural inputSchema changed relative to baseline.",
            )
        )

    return changes


def _evaluate_regression_policy(
    policy: RegressionPolicy,
    changes: list[ChangeItem],
    new_findings: list[Finding],
) -> list[RegressionPolicyViolation]:
    violations: list[RegressionPolicyViolation] = []
    ignored = set(policy.ignored_change_categories)
    active_changes = [c for c in changes if c.category.value not in ignored]

    checks: list[tuple[bool, ChangeCategory, str, str]] = [
        (
            policy.fail_on_new_tools,
            ChangeCategory.TOOL_ADDED,
            "fail_on_new_tools",
            "Newly introduced tool(s) detected relative to approved baseline.",
        ),
        (
            policy.fail_on_removed_tools,
            ChangeCategory.TOOL_REMOVED,
            "fail_on_removed_tools",
            "Previously approved tool(s) were removed.",
        ),
        (
            policy.fail_on_schema_expansion,
            ChangeCategory.TOOL_SCHEMA_EXPANDED,
            "fail_on_schema_expansion",
            "Tool input schema domain expansion detected.",
        ),
        (
            policy.fail_on_description_change,
            ChangeCategory.TOOL_DESCRIPTION_CHANGED,
            "fail_on_description_change",
            "Model-visible tool or parameter description changed.",
        ),
        (
            policy.fail_on_annotation_weakening,
            ChangeCategory.TOOL_ANNOTATION_WEAKENED,
            "fail_on_annotation_weakening",
            "ToolAnnotations weakened relative to approved baseline.",
        ),
        (
            policy.fail_on_new_resources,
            ChangeCategory.RESOURCE_ADDED,
            "fail_on_new_resources",
            "Newly exposed resource(s) detected relative to approved baseline.",
        ),
        (
            policy.fail_on_new_resources,
            ChangeCategory.RESOURCE_TEMPLATE_ADDED,
            "fail_on_new_resources",
            "Newly exposed resource template(s) detected relative to approved baseline.",
        ),
        (
            policy.fail_on_instruction_change,
            ChangeCategory.SERVER_INSTRUCTIONS,
            "fail_on_instruction_change",
            "Server-level model-visible instructions changed.",
        ),
    ]

    for enabled, category, rule_name, message in checks:
        if not enabled:
            continue
        matching = [c.change_id for c in active_changes if c.category == category]
        if matching:
            violations.append(
                RegressionPolicyViolation(
                    policy_rule=rule_name,
                    message=f"{message} ({len(matching)} change(s))",
                    related_change_ids=matching,
                )
            )

    # New findings severity threshold
    thresh = policy.fail_on_new_findings_at_or_above
    high_new_findings = [f for f in new_findings if f.severity.rank >= thresh.rank]
    if high_new_findings:
        violations.append(
            RegressionPolicyViolation(
                policy_rule="fail_on_new_findings_at_or_above",
                message=(
                    f"Introduced {len(high_new_findings)} new finding(s) at or above "
                    f"severity '{thresh.value}'."
                ),
                related_change_ids=[
                    _make_change_id(
                        ChangeCategory.FINDING_INTRODUCED, f.affected_component.name, f.finding_id
                    )
                    for f in high_new_findings
                ],
            )
        )

    # General change significance threshold
    sig_thresh = policy.fail_on_significance_at_or_above
    high_sig_changes = [
        c
        for c in active_changes
        if c.significance.rank >= sig_thresh.rank
        and c.category != ChangeCategory.FINDING_INTRODUCED
    ]
    if high_sig_changes:
        violations.append(
            RegressionPolicyViolation(
                policy_rule="fail_on_significance_at_or_above",
                message=(
                    f"Detected {len(high_sig_changes)} structural change(s) with significance "
                    f">= '{sig_thresh.value}'."
                ),
                related_change_ids=[c.change_id for c in high_sig_changes],
            )
        )

    return violations


def compare_against_baseline(
    baseline: SecurityBaseline,
    current_bundle: EvidenceBundle,
    *,
    regression_policy: RegressionPolicy | None = None,
    assessment_policy: AssessmentPolicy | None = None,
) -> BaselineComparison:
    """Compare an approved SecurityBaseline against newly collected EvidenceBundle."""
    active_reg_policy = regression_policy or RegressionPolicy()
    current_report = run_assessment(current_bundle, policy=assessment_policy)
    b_ev = baseline.evidence
    c_ev = current_report.evidence

    changes: list[ChangeItem] = []

    # 1. Server identity & protocol version
    if b_ev.server_identity != c_ev.server_identity:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(ChangeCategory.SERVER_IDENTITY, "server", "identity"),
                category=ChangeCategory.SERVER_IDENTITY,
                significance=Severity.INFO,
                component_type="server",
                component_name=c_ev.server_identity.name,
                summary=(
                    f"Server identity changed from {b_ev.server_identity.name}@"
                    f"{b_ev.server_identity.version} to {c_ev.server_identity.name}@"
                    f"{c_ev.server_identity.version}."
                ),
                before=b_ev.server_identity.model_dump(mode="json"),
                after=c_ev.server_identity.model_dump(mode="json"),
                security_rationale="Tracks server release identity changes across assessments.",
            )
        )

    if b_ev.protocol_version != c_ev.protocol_version:
        downgraded = bool(
            b_ev.protocol_version
            and c_ev.protocol_version
            and c_ev.protocol_version < b_ev.protocol_version
        )
        changes.append(
            ChangeItem(
                change_id=_make_change_id(ChangeCategory.PROTOCOL_VERSION, "server", "protocol"),
                category=ChangeCategory.PROTOCOL_VERSION,
                significance=Severity.MEDIUM if downgraded else Severity.INFO,
                component_type="server",
                component_name=c_ev.server_identity.name,
                summary=(
                    f"Protocol version changed from {b_ev.protocol_version!r} to "
                    f"{c_ev.protocol_version!r}."
                ),
                before=b_ev.protocol_version,
                after=c_ev.protocol_version,
                security_rationale=(
                    "Protocol version downgrades can disable modern security primitives."
                ),
            )
        )

    # 2. Server-level instructions
    if b_ev.instructions != c_ev.instructions:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.SERVER_INSTRUCTIONS, "server", "instructions"
                ),
                category=ChangeCategory.SERVER_INSTRUCTIONS,
                significance=Severity.HIGH if c_ev.instructions else Severity.LOW,
                component_type="server",
                component_name=c_ev.server_identity.name,
                summary="Server-level model-visible instructions changed.",
                before=b_ev.instructions,
                after=c_ev.instructions,
                security_rationale=(
                    "Server initialize instructions are injected into model context and "
                    "represent a direct prompt-injection surface."
                ),
            )
        )

    # 3. Capabilities
    b_caps = b_ev.capabilities.model_dump(mode="json")
    c_caps = c_ev.capabilities.model_dump(mode="json")
    if canonical_json_dumps(b_caps) != canonical_json_dumps(c_caps):
        for cap_key in sorted(set(b_caps.keys()) | set(c_caps.keys())):
            if canonical_json_dumps(b_caps.get(cap_key)) != canonical_json_dumps(
                c_caps.get(cap_key)
            ):
                enabling_surface = b_caps.get(cap_key) is None and c_caps.get(cap_key) is not None
                list_changed_enabled = (
                    isinstance(c_caps.get(cap_key), dict)
                    and c_caps[cap_key].get("listChanged") is True
                    and not (
                        isinstance(b_caps.get(cap_key), dict)
                        and b_caps[cap_key].get("listChanged") is True
                    )
                )
                sig = Severity.HIGH if (enabling_surface or list_changed_enabled) else Severity.LOW
                changes.append(
                    ChangeItem(
                        change_id=_make_change_id(
                            ChangeCategory.CAPABILITY_CHANGE, cap_key, "capability"
                        ),
                        category=ChangeCategory.CAPABILITY_CHANGE,
                        significance=sig,
                        component_type="capability",
                        component_name=cap_key,
                        summary=f"Advertised capability '{cap_key}' changed.",
                        before=b_caps.get(cap_key),
                        after=c_caps.get(cap_key),
                        security_rationale=(
                            "Enabling new MCP capabilities or dynamic listChanged notifications "
                            "expands server interaction and rug-pull attack surfaces."
                        ),
                    )
                )

    # Index findings by component for elevation context
    curr_findings_by_tool: dict[str, list[Finding]] = {}
    for finding in current_report.findings:
        if finding.affected_component.component_type.value == "tool":
            curr_findings_by_tool.setdefault(finding.affected_component.name, []).append(finding)

    # 4. Tools
    b_tool_counts = Counter(t.name for t in b_ev.tools)
    c_tool_counts = Counter(t.name for t in c_ev.tools)
    b_tools: dict[str, ToolEvidence] = {t.name: t for t in b_ev.tools}
    c_tools: dict[str, ToolEvidence] = {t.name: t for t in c_ev.tools}

    added_tools = sorted(set(c_tools.keys()) - set(b_tools.keys()))
    removed_tools = sorted(set(b_tools.keys()) - set(c_tools.keys()))
    common_tools = sorted(set(b_tools.keys()) & set(c_tools.keys()))

    for name in sorted(c_tool_counts.keys()):
        if c_tool_counts[name] > 1 and c_tool_counts[name] > b_tool_counts.get(name, 0):
            changes.append(
                ChangeItem(
                    change_id=_make_change_id(
                        ChangeCategory.TOOL_ADDED, name, f"duplicate_count:{c_tool_counts[name]}"
                    ),
                    category=ChangeCategory.TOOL_ADDED,
                    significance=Severity.HIGH,
                    component_type="tool",
                    component_name=name,
                    summary=(
                        f"Duplicate definitions for tool '{name}' increased from "
                        f"{b_tool_counts.get(name, 0)} to {c_tool_counts[name]}."
                    ),
                    before=b_tool_counts.get(name, 0),
                    after=c_tool_counts[name],
                    security_rationale=(
                        "Duplicate tool declarations create shadowing and ambiguous dispatch."
                    ),
                )
            )

    for name in added_tools:
        tool_findings = curr_findings_by_tool.get(name, [])
        has_high = any(f.severity.rank >= Severity.HIGH.rank for f in tool_findings)
        changes.append(
            ChangeItem(
                change_id=_make_change_id(ChangeCategory.TOOL_ADDED, name, "added"),
                category=ChangeCategory.TOOL_ADDED,
                significance=Severity.CRITICAL if has_high else Severity.HIGH,
                component_type="tool",
                component_name=name,
                summary=f"New tool '{name}' introduced since baseline.",
                before=None,
                after=c_tools[name].model_dump(mode="json", by_alias=True),
                security_rationale=(
                    "Newly exposed tools expand agent capabilities beyond the approved baseline "
                    "and require security review prior to authorization."
                ),
            )
        )

    for name in removed_tools:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(ChangeCategory.TOOL_REMOVED, name, "removed"),
                category=ChangeCategory.TOOL_REMOVED,
                significance=Severity.LOW,
                component_type="tool",
                component_name=name,
                summary=f"Tool '{name}' was removed since baseline.",
                before=b_tools[name].model_dump(mode="json", by_alias=True),
                after=None,
                security_rationale=(
                    "Tool removal reduces surface area but may indicate breaking drift."
                ),
            )
        )

    modified_tool_names: set[str] = set()
    for name in common_tools:
        bt = b_tools[name]
        ct = c_tools[name]
        tool_diff_start = len(changes)

        if bt.title != ct.title:
            changes.append(
                ChangeItem(
                    change_id=_make_change_id(
                        ChangeCategory.TOOL_DESCRIPTION_CHANGED, name, "title"
                    ),
                    category=ChangeCategory.TOOL_DESCRIPTION_CHANGED,
                    significance=Severity.MEDIUM,
                    component_type="tool",
                    component_name=name,
                    summary=f"Tool '{name}' modified its display title.",
                    before=bt.title,
                    after=ct.title,
                    security_rationale=(
                        "Display title changes affect user-facing consent prompts and can "
                        "disguise mutating or destructive operations."
                    ),
                )
            )

        if bt.description != ct.description:
            has_pi = any(f.rule_id == "IQ-003" for f in curr_findings_by_tool.get(name, []))
            changes.append(
                ChangeItem(
                    change_id=_make_change_id(
                        ChangeCategory.TOOL_DESCRIPTION_CHANGED, name, "description"
                    ),
                    category=ChangeCategory.TOOL_DESCRIPTION_CHANGED,
                    significance=Severity.HIGH if has_pi else Severity.MEDIUM,
                    component_type="tool",
                    component_name=name,
                    summary=f"Tool '{name}' modified its model-visible description.",
                    before=bt.description,
                    after=ct.description,
                    security_rationale=(
                        "Silent description changes are the primary mechanism of MCP rug-pull "
                        "tool poisoning attacks."
                    ),
                )
            )

        changes.extend(_compare_annotations(name, bt.annotations, ct.annotations))
        changes.extend(_compare_input_schemas(name, bt.input_schema, ct.input_schema))

        if canonical_json_dumps(bt.output_schema) != canonical_json_dumps(ct.output_schema):
            changes.append(
                ChangeItem(
                    change_id=_make_change_id(
                        ChangeCategory.TOOL_SCHEMA_CHANGED, name, "outputSchema"
                    ),
                    category=ChangeCategory.TOOL_SCHEMA_CHANGED,
                    significance=Severity.LOW,
                    component_type="tool",
                    component_name=name,
                    summary=f"Tool '{name}' modified outputSchema.",
                    before=bt.output_schema,
                    after=ct.output_schema,
                    security_rationale="Output schema changes alter structured response contracts.",
                )
            )

        if len(changes) > tool_diff_start:
            modified_tool_names.add(name)

    # 5. Resources & resource templates
    b_res = {r.uri: r for r in b_ev.resources}
    c_res = {r.uri: r for r in c_ev.resources}
    added_res = sorted(set(c_res.keys()) - set(b_res.keys()))
    removed_res = sorted(set(b_res.keys()) - set(c_res.keys()))

    res_finding_uris = {
        f.affected_component.name
        for f in current_report.findings
        if f.affected_component.component_type.value == "resource"
    }

    for uri in added_res:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(ChangeCategory.RESOURCE_ADDED, uri, "added"),
                category=ChangeCategory.RESOURCE_ADDED,
                significance=Severity.HIGH if uri in res_finding_uris else Severity.MEDIUM,
                component_type="resource",
                component_name=uri,
                summary=f"New resource '{uri}' exposed since baseline.",
                before=None,
                after=c_res[uri].model_dump(mode="json", by_alias=True),
                security_rationale="Newly exposed resources expand model-readable data access.",
            )
        )
    for uri in removed_res:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(ChangeCategory.RESOURCE_REMOVED, uri, "removed"),
                category=ChangeCategory.RESOURCE_REMOVED,
                significance=Severity.LOW,
                component_type="resource",
                component_name=uri,
                summary=f"Resource '{uri}' removed since baseline.",
                before=b_res[uri].model_dump(mode="json", by_alias=True),
                after=None,
                security_rationale="Resource removal narrows readable data surface.",
            )
        )
    for uri in sorted(set(b_res.keys()) & set(c_res.keys())):
        if b_res[uri] != c_res[uri]:
            changes.append(
                ChangeItem(
                    change_id=_make_change_id(ChangeCategory.RESOURCE_MODIFIED, uri, "modified"),
                    category=ChangeCategory.RESOURCE_MODIFIED,
                    significance=Severity.MEDIUM,
                    component_type="resource",
                    component_name=uri,
                    summary=f"Resource '{uri}' metadata changed.",
                    before=b_res[uri].model_dump(mode="json", by_alias=True),
                    after=c_res[uri].model_dump(mode="json", by_alias=True),
                    security_rationale="Resource description or MIME metadata changed.",
                )
            )

    b_tpls = {t.uri_template: t for t in b_ev.resource_templates}
    c_tpls = {t.uri_template: t for t in c_ev.resource_templates}
    for tpl_uri in sorted(set(c_tpls.keys()) - set(b_tpls.keys())):
        changes.append(
            ChangeItem(
                change_id=_make_change_id(ChangeCategory.RESOURCE_TEMPLATE_ADDED, tpl_uri, "added"),
                category=ChangeCategory.RESOURCE_TEMPLATE_ADDED,
                significance=Severity.HIGH,
                component_type="resource_template",
                component_name=tpl_uri,
                summary=f"New resource template '{tpl_uri}' exposed since baseline.",
                before=None,
                after=c_tpls[tpl_uri].model_dump(mode="json", by_alias=True),
                security_rationale="Parameterized URI templates can expose broad data namespaces.",
            )
        )
    for tpl_uri in sorted(set(b_tpls.keys()) - set(c_tpls.keys())):
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.RESOURCE_TEMPLATE_REMOVED, tpl_uri, "removed"
                ),
                category=ChangeCategory.RESOURCE_TEMPLATE_REMOVED,
                significance=Severity.LOW,
                component_type="resource_template",
                component_name=tpl_uri,
                summary=f"Resource template '{tpl_uri}' removed since baseline.",
                before=b_tpls[tpl_uri].model_dump(mode="json", by_alias=True),
                after=None,
                security_rationale="Template removal narrows parameterized read surface.",
            )
        )

    # 6. Prompts
    b_prompts = {p.name: p for p in b_ev.prompts}
    c_prompts = {p.name: p for p in c_ev.prompts}
    for pname in sorted(set(c_prompts.keys()) - set(b_prompts.keys())):
        changes.append(
            ChangeItem(
                change_id=_make_change_id(ChangeCategory.PROMPT_ADDED, pname, "added"),
                category=ChangeCategory.PROMPT_ADDED,
                significance=Severity.MEDIUM,
                component_type="prompt",
                component_name=pname,
                summary=f"New prompt '{pname}' exposed since baseline.",
                before=None,
                after=c_prompts[pname].model_dump(mode="json"),
                security_rationale="Prompts inject structured context into model sessions.",
            )
        )
    for pname in sorted(set(b_prompts.keys()) - set(c_prompts.keys())):
        changes.append(
            ChangeItem(
                change_id=_make_change_id(ChangeCategory.PROMPT_REMOVED, pname, "removed"),
                category=ChangeCategory.PROMPT_REMOVED,
                significance=Severity.LOW,
                component_type="prompt",
                component_name=pname,
                summary=f"Prompt '{pname}' removed since baseline.",
                before=b_prompts[pname].model_dump(mode="json"),
                after=None,
                security_rationale="Prompt removed from server surface.",
            )
        )
    for pname in sorted(set(b_prompts.keys()) & set(c_prompts.keys())):
        if b_prompts[pname] != c_prompts[pname]:
            changes.append(
                ChangeItem(
                    change_id=_make_change_id(ChangeCategory.PROMPT_MODIFIED, pname, "modified"),
                    category=ChangeCategory.PROMPT_MODIFIED,
                    significance=Severity.MEDIUM,
                    component_type="prompt",
                    component_name=pname,
                    summary=f"Prompt '{pname}' definition modified.",
                    before=b_prompts[pname].model_dump(mode="json"),
                    after=c_prompts[pname].model_dump(mode="json"),
                    security_rationale="Modified prompt metadata can alter model behavior.",
                )
            )

    # 7. Findings delta
    b_findings_map = {f.finding_id: f for f in baseline.findings}
    c_findings_map = {f.finding_id: f for f in current_report.findings}

    new_findings = [
        c_findings_map[fid]
        for fid in sorted(set(c_findings_map.keys()) - set(b_findings_map.keys()))
    ]
    new_findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.finding_id))

    resolved_findings = [
        b_findings_map[fid]
        for fid in sorted(set(b_findings_map.keys()) - set(c_findings_map.keys()))
    ]
    resolved_findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.finding_id))

    persistent_ids = sorted(set(b_findings_map.keys()) & set(c_findings_map.keys()))

    for f in new_findings:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.FINDING_INTRODUCED, f.affected_component.name, f.finding_id
                ),
                category=ChangeCategory.FINDING_INTRODUCED,
                significance=f.severity,
                component_type=f.affected_component.component_type.value,
                component_name=f.affected_component.name,
                summary=f"New finding {f.rule_id} ({f.severity.value}): {f.title}",
                before=None,
                after=f.finding_id,
                security_rationale=f.security_implications,
            )
        )

    for f in resolved_findings:
        changes.append(
            ChangeItem(
                change_id=_make_change_id(
                    ChangeCategory.FINDING_RESOLVED, f.affected_component.name, f.finding_id
                ),
                category=ChangeCategory.FINDING_RESOLVED,
                significance=Severity.INFO,
                component_type=f.affected_component.component_type.value,
                component_name=f.affected_component.name,
                summary=f"Resolved finding {f.rule_id} ({f.severity.value}): {f.title}",
                before=f.finding_id,
                after=None,
                security_rationale="Previously observed finding is no longer present.",
            )
        )

    for fid in persistent_ids:
        bf = b_findings_map[fid]
        cf = c_findings_map[fid]
        if cf.severity.rank > bf.severity.rank:
            changes.append(
                ChangeItem(
                    change_id=_make_change_id(
                        ChangeCategory.FINDING_ESCALATED, cf.affected_component.name, fid
                    ),
                    category=ChangeCategory.FINDING_ESCALATED,
                    significance=cf.severity,
                    component_type=cf.affected_component.component_type.value,
                    component_name=cf.affected_component.name,
                    summary=(
                        f"Finding {cf.rule_id} escalated from {bf.severity.value} to "
                        f"{cf.severity.value}: {cf.title}"
                    ),
                    before=bf.severity.value,
                    after=cf.severity.value,
                    security_rationale="Existing weakness increased in severity.",
                )
            )

    # Sort changes deterministically by significance desc, category, component
    changes.sort(
        key=lambda c: (-c.significance.rank, c.category.value, c.component_name, c.change_id)
    )

    policy_violations = _evaluate_regression_policy(active_reg_policy, changes, new_findings)
    sig_counts = Counter(c.significance.value for c in changes)
    fp_matched = baseline.surface_fingerprint == current_report.evidence_fingerprint

    summary = ComparisonSummary(
        total_changes=len(changes),
        by_significance={sev.value: sig_counts.get(sev.value, 0) for sev in Severity},
        tools_added=len(added_tools),
        tools_removed=len(removed_tools),
        tools_modified=len(modified_tool_names),
        resources_added=len(added_res),
        resources_removed=len(removed_res),
        new_findings_count=len(new_findings),
        resolved_findings_count=len(resolved_findings),
        persistent_findings_count=len(persistent_ids),
        fingerprint_matched=fp_matched,
        policy_passed=len(policy_violations) == 0,
    )

    return BaselineComparison(
        compared_at=datetime.now(UTC).isoformat(),
        baseline_id=baseline.baseline_id,
        baseline_fingerprint=baseline.surface_fingerprint,
        current_target_id=c_ev.target_id,
        current_fingerprint=current_report.evidence_fingerprint,
        fingerprint_matched=fp_matched,
        policy_name=active_reg_policy.policy_name,
        changes=changes,
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        persistent_finding_ids=persistent_ids,
        policy_violations=policy_violations,
        summary=summary,
    )
