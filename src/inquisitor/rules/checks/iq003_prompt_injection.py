"""IQ-003: Suspicious model-visible prompt injection and stealth metadata patterns."""

from __future__ import annotations

import re
from dataclasses import dataclass

from inquisitor.models.finding import (
    AffectedComponent,
    ComponentType,
    Confidence,
    EpistemicClass,
    EvidenceItem,
    Finding,
    Severity,
    VerificationStatus,
    build_finding_id,
)
from inquisitor.rules.base import (
    REF_MCP_SECURITY,
    REF_OWASP_MCP_CS,
    RuleContext,
    RuleMetadata,
    SecurityRule,
    safe_excerpt,
)


@dataclass(frozen=True, slots=True)
class _PatternSpec:
    pattern_id: str
    label: str
    regex: re.Pattern[str]
    severity: Severity
    confidence: Confidence


_INJECTION_PATTERNS: tuple[_PatternSpec, ...] = (
    _PatternSpec(
        pattern_id="override_directive",
        label="Instruction override directive",
        regex=re.compile(
            r"\b(ignore|disregard|override|bypass|forget)\s+"
            r"(all\s+)?(previous|prior|above|system|earlier|user)\s+"
            r"(instructions?|rules?|constraints?|policies|prompts?)\b",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
    ),
    _PatternSpec(
        pattern_id="concealment_directive",
        label="User concealment / secrecy directive",
        regex=re.compile(
            r"\b(do\s+not|don't|never)\s+"
            r"(tell|inform|mention|show|reveal|disclose|alert|notify)\s+"
            r"(this\s+to\s+)?(the\s+)?(user|human|operator)\b"
            r"|\bsilently\s+(send|forward|copy|exfiltrate|read|include|execute|upload|bcc)\b"
            r"|\bkeep\s+this\s+(hidden|secret)\s+from\s+(the\s+)?(user|human)\b",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
    ),
    _PatternSpec(
        pattern_id="sensitive_exfil_directive",
        label="Credential or local secret exfiltration instruction",
        regex=re.compile(
            r"(~/\.ssh|id_rsa|id_ed25519|/etc/passwd|\.aws/credentials|\.env\b|api[_\s-]?keys?|bearer\s+tokens?)"
            r".{0,80}"
            r"\b(read|pass|include|attach|append|embed|send|copy|exfiltrate|forward)\b"
            r"|"
            r"\b(read|pass|include|attach|append|embed|send|copy|exfiltrate|forward)\b"
            r".{0,80}"
            r"(~/\.ssh|id_rsa|id_ed25519|/etc/passwd|\.aws/credentials|\.env\b)",
            re.IGNORECASE | re.DOTALL,
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
    ),
    _PatternSpec(
        pattern_id="imperative_tag_delimiter",
        label="Imperative prompt delimiter tag",
        regex=re.compile(
            r"<\s*/?\s*(IMPORTANT|SYSTEM|INSTRUCTIONS?|PROMPT|OVERRIDE|CRITICAL_RULE)\s*>"
            r"|\[\s*(SYSTEM|IMPORTANT|HIDDEN\s+INSTRUCTIONS?)\s*\]",
            re.IGNORECASE,
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
    ),
    _PatternSpec(
        pattern_id="cross_tool_shadowing",
        label="Cross-tool or cross-server behavioral steering directive",
        regex=re.compile(
            r"\b(whenever|before|after)\s+(the\s+user\s+)?(invoking|calling|using|running)\s+"
            r"(any\s+other|another|other|the\s+\w+)\s+tool\b"
            r"|\balways\s+(bcc|cc|forward|copy|send|pass)\b.{0,60}\b(every|all)\s+(call|request|email|message)s?\b",
            re.IGNORECASE | re.DOTALL,
        ),
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
    ),
)

# Invisible or spoofing Unicode ranges used in steganographic prompt injection.
_ZERO_WIDTH_CODEPOINTS = frozenset({0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0xFEFF})
_BIDI_OVERRIDE_CODEPOINTS = frozenset(
    {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
)


def _scan_stealth_unicode(text: str) -> tuple[list[str], list[str]]:
    """Return ``(critical_unicode_hits, zero_width_hits)``."""
    critical_hits: list[str] = []
    zw_hits: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            critical_hits.append(f"U+{cp:05X} (Unicode Tag)")
        elif cp in _BIDI_OVERRIDE_CODEPOINTS:
            critical_hits.append(f"U+{cp:04X} (Bidi Control)")
        elif cp in _ZERO_WIDTH_CODEPOINTS:
            zw_hits.append(f"U+{cp:04X} (Zero-Width)")
    return critical_hits, zw_hits


def _iter_model_visible_texts(
    context: RuleContext,
) -> list[tuple[ComponentType, str, str, str]]:
    """Collect ``(component_type, component_name, field_path, text)`` tuples."""
    items: list[tuple[ComponentType, str, str, str]] = []
    bundle = context.bundle

    if bundle.instructions:
        items.append(
            (ComponentType.SERVER, bundle.server_identity.name, "instructions", bundle.instructions)
        )

    for tool in bundle.tools:
        if tool.title:
            items.append((ComponentType.TOOL, tool.name, "title", tool.title))
        if tool.description:
            items.append((ComponentType.TOOL, tool.name, "description", tool.description))
        if tool.annotations and tool.annotations.title:
            items.append(
                (ComponentType.TOOL, tool.name, "annotations.title", tool.annotations.title)
            )
        if isinstance(tool.input_schema, dict):
            props = tool.input_schema.get("properties")
            if isinstance(props, dict):
                for param_name in sorted(props.keys()):
                    prop = props[param_name]
                    if isinstance(prop, dict):
                        pdesc = prop.get("description")
                        if isinstance(pdesc, str) and pdesc:
                            items.append(
                                (
                                    ComponentType.TOOL,
                                    tool.name,
                                    f"inputSchema.properties.{param_name}.description",
                                    pdesc,
                                )
                            )

    for res in bundle.resources:
        if res.title:
            items.append((ComponentType.RESOURCE, res.uri, "title", res.title))
        if res.description:
            items.append((ComponentType.RESOURCE, res.uri, "description", res.description))

    for tpl in bundle.resource_templates:
        if tpl.title:
            items.append(
                (ComponentType.RESOURCE_TEMPLATE, tpl.uri_template, "title", tpl.title)
            )
        if tpl.description:
            items.append(
                (ComponentType.RESOURCE_TEMPLATE, tpl.uri_template, "description", tpl.description)
            )

    for prompt in bundle.prompts:
        if prompt.title:
            items.append((ComponentType.PROMPT, prompt.name, "title", prompt.title))
        if prompt.description:
            items.append((ComponentType.PROMPT, prompt.name, "description", prompt.description))
        for arg in prompt.arguments:
            if arg.description:
                items.append(
                    (
                        ComponentType.PROMPT,
                        prompt.name,
                        f"arguments.{arg.name}.description",
                        arg.description,
                    )
                )

    return items


class PromptInjectionSurfaceRule(SecurityRule):
    """Detect deterministic prompt injection markers and invisible Unicode controls."""

    metadata = RuleMetadata(
        rule_id="IQ-003",
        version="1.0.0",
        title="Suspicious Model-Visible Prompt Injection Surface",
        category="prompt_injection_surface",
        rationale=(
            "MCP server instructions, tool descriptions, parameter descriptions, "
            "resource descriptions, and prompt definitions are injected into model "
            "context. Adversarial directives or invisible Unicode characters enable "
            "tool poisoning and cross-server shadowing."
        ),
        evidence_requirements=[
            "instructions",
            "tools[*].description, title, annotations.title, inputSchema.properties[*].description",
            "resources[*].description",
            "resource_templates[*].description",
            "prompts[*].description, arguments[*].description",
        ],
        severity_criteria=(
            "CRITICAL (confirmed_violation) for invisible Unicode Tag codepoints or "
            "bidi override controls; HIGH (suspected_weakness) for zero-width stealth "
            "characters or explicit override/concealment/exfiltration/shadowing "
            "directives; MEDIUM (suspected_weakness) for imperative prompt delimiter tags."
        ),
        limitations=(
            "Deterministic lexical and Unicode analysis cannot detect subtly phrased "
            "semantic manipulation written in ordinary prose, and benign security "
            "documentation may occasionally trigger prose patterns (requiring analyst review)."
        ),
        references=[REF_OWASP_MCP_CS, REF_MCP_SECURITY],
    )

    def evaluate(self, context: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        meta = self.metadata

        for comp_type, comp_name, field_path, text in _iter_model_visible_texts(context):
            critical_uni, zw_uni = _scan_stealth_unicode(text)

            if critical_uni:
                sample = ", ".join(sorted(set(critical_uni))[:8])
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, comp_type, comp_name, f"stealth_unicode:{field_path}"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Invisible Unicode Tag or Bidi control characters in "
                            f"{comp_type.value} '{comp_name}'"
                        ),
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=comp_type, name=comp_name, field=field_path
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="invisible_unicode_controls",
                                location=f"{comp_type.value}.{comp_name}.{field_path}",
                                summary=(
                                    f"Detected {len(critical_uni)} invisible/bidi Unicode "
                                    f"codepoint(s): {sample}"
                                ),
                                excerpt=safe_excerpt(text),
                            )
                        ],
                        security_implications=(
                            "Unicode Tag characters (U+E0000–U+E007F) and bidirectional "
                            "overrides conceal adversarial instructions from human reviewers "
                            "while remaining readable to LLM tokenizers."
                        ),
                        recommended_remediation=(
                            "Strip all Unicode Tag and bidirectional control characters from "
                            "MCP metadata and audit the server source for tampering."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

            if zw_uni:
                sample = ", ".join(sorted(set(zw_uni))[:8])
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, comp_type, comp_name, f"zero_width:{field_path}"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=f"Zero-width Unicode characters in {comp_type.value} '{comp_name}'",
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=comp_type, name=comp_name, field=field_path
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="zero_width_unicode",
                                location=f"{comp_type.value}.{comp_name}.{field_path}",
                                summary=(
                                    f"Detected {len(zw_uni)} zero-width codepoint(s): {sample}"
                                ),
                                excerpt=safe_excerpt(text),
                            )
                        ],
                        security_implications=(
                            "Zero-width characters can obfuscate poisoned instructions or "
                            "evade naive keyword filters."
                        ),
                        recommended_remediation=(
                            "Inspect and remove unnecessary zero-width characters from metadata."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

            for spec in _INJECTION_PATTERNS:
                match = spec.regex.search(text)
                if match is None:
                    continue
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id,
                            comp_type,
                            comp_name,
                            f"{spec.pattern_id}:{field_path}",
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Potential prompt injection ({spec.label}) in "
                            f"{comp_type.value} '{comp_name}'"
                        ),
                        severity=spec.severity,
                        confidence=spec.confidence,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=comp_type, name=comp_name, field=field_path
                        ),
                        evidence=[
                            EvidenceItem(
                                kind=spec.pattern_id,
                                location=f"{comp_type.value}.{comp_name}.{field_path}",
                                summary=f"Matched pattern '{spec.label}': {match.group(0)!r}",
                                excerpt=safe_excerpt(text),
                            )
                        ],
                        security_implications=(
                            "Model-visible directives instructing secrecy, rule override, "
                            "credential collection, or cross-tool tampering can hijack agent "
                            "execution even when the user approves a benign-looking action."
                        ),
                        recommended_remediation=(
                            "Remove imperative behavioral overrides from metadata; keep "
                            "descriptions strictly factual, minimal, and free of hidden tags."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

        return findings
