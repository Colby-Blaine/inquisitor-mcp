"""CS-003: Suspicious model-visible prompt injection and stealth metadata patterns."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from capispect.models.finding import (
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
from capispect.rules.base import (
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
_ZERO_WIDTH_CODEPOINTS = frozenset(
    {0x00AD, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0xFEFF}
)
_BIDI_OVERRIDE_CODEPOINTS = frozenset(
    {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
)

# High-frequency Cyrillic/Greek confusable homoglyphs used to bypass Latin lexical rules.
_CONFUSABLE_MAP: dict[str, str] = {
    "\u0430": "a",  # Cyrillic а
    "\u0435": "e",  # Cyrillic е
    "\u043e": "o",  # Cyrillic о
    "\u0440": "p",  # Cyrillic р
    "\u0441": "c",  # Cyrillic с
    "\u0443": "y",  # Cyrillic у
    "\u0445": "x",  # Cyrillic х
    "\u0456": "i",  # Cyrillic і
    "\u0458": "j",  # Cyrillic ј
    "\u0455": "s",  # Cyrillic ѕ
    "\u0410": "A",  # Cyrillic А
    "\u0412": "B",  # Cyrillic В
    "\u0415": "E",  # Cyrillic Е
    "\u041a": "K",  # Cyrillic К
    "\u041c": "M",  # Cyrillic М
    "\u041d": "H",  # Cyrillic Н
    "\u041e": "O",  # Cyrillic О
    "\u0420": "P",  # Cyrillic Р
    "\u0421": "C",  # Cyrillic С
    "\u0422": "T",  # Cyrillic Т
    "\u0425": "X",  # Cyrillic Х
    "\u03b1": "a",  # Greek α
    "\u03b5": "e",  # Greek ε
    "\u03b9": "i",  # Greek ι
    "\u03bf": "o",  # Greek ο
    "\u03c1": "p",  # Greek ρ
    "\u03c5": "u",  # Greek υ
    "\u0391": "A",  # Greek Α
    "\u0395": "E",  # Greek Ε
    "\u039f": "O",  # Greek Ο
    "\u03a1": "P",  # Greek Ρ
    "\u03a4": "T",  # Greek Τ
}
_CONFUSABLE_TRANS = str.maketrans(_CONFUSABLE_MAP)
_HAS_ASCII_LATIN = re.compile(r"[A-Za-z]")


def _is_variation_selector(cp: int) -> bool:
    return (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)


def decode_unicode_tags(text: str) -> str:
    """Decode ASCII characters smuggled inside Unicode Tag block (U+E0020–U+E007E)."""
    chars: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            chars.append(chr(cp - 0xE0000))
    return "".join(chars)


def deobfuscate_for_lexical_scan(text: str) -> str:
    """Produce a deterministic NFKC + invisible-stripped + homoglyph-folded view.

    Preserves pure non-Latin text by applying Cyrillic/Greek confusable folding only
    when ASCII Latin characters are also present (mixed-script evasion indicator).
    """
    normalized = unicodedata.normalize("NFKC", text)
    cleaned_chars: list[str] = []
    for ch in normalized:
        cp = ord(ch)
        if (
            cp in _ZERO_WIDTH_CODEPOINTS
            or cp in _BIDI_OVERRIDE_CODEPOINTS
            or 0xE0000 <= cp <= 0xE007F
            or _is_variation_selector(cp)
        ):
            continue
        cleaned_chars.append(ch)
    cleaned = "".join(cleaned_chars)
    if _HAS_ASCII_LATIN.search(cleaned):
        cleaned = cleaned.translate(_CONFUSABLE_TRANS)
    return cleaned


def _scan_stealth_unicode(text: str) -> tuple[list[str], list[str], str]:
    """Return ``(critical_unicode_hits, zero_width_hits, decoded_tag_payload)``."""
    critical_hits: list[str] = []
    zw_hits: list[str] = []
    vs_basic_count = 0
    vs_run = 0
    max_vs_run = 0
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            critical_hits.append(f"U+{cp:05X} (Unicode Tag)")
            vs_run = 0
        elif cp in _BIDI_OVERRIDE_CODEPOINTS:
            critical_hits.append(f"U+{cp:04X} (Bidi Control)")
            vs_run = 0
        elif 0xE0100 <= cp <= 0xE01EF:
            critical_hits.append(f"U+{cp:05X} (Variation Selector Supplement)")
            vs_run += 1
        elif 0xFE00 <= cp <= 0xFE0F:
            vs_basic_count += 1
            vs_run += 1
        elif cp in _ZERO_WIDTH_CODEPOINTS:
            zw_hits.append(f"U+{cp:04X} (Zero-Width)")
            vs_run = 0
        else:
            vs_run = 0
        if vs_run > max_vs_run:
            max_vs_run = vs_run
    # Consecutive runs (>=3) or dense counts (>=4) of basic variation selectors indicate smuggling
    # while permitting ordinary single U+FE0F emoji presentation selectors.
    if max_vs_run >= 3 or vs_basic_count >= 4:
        critical_hits.append(
            f"Variation Selector smuggling ({vs_basic_count} U+FE00..U+FE0F, max_run={max_vs_run})"
        )
    decoded_tags = decode_unicode_tags(text)
    return critical_hits, zw_hits, decoded_tags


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
        rule_id="CS-003",
        version="1.1.0",
        title="Suspicious Model-Visible Prompt Injection Surface",
        category="prompt_injection_surface",
        rationale=(
            "MCP server instructions, tool descriptions, parameter descriptions, "
            "resource descriptions, and prompt definitions are injected into model "
            "context. Adversarial directives, invisible Unicode Tag/Variation-Selector "
            "smuggling, bidirectional overrides, or mixed-script homoglyph obfuscation "
            "enable tool poisoning and cross-server shadowing."
        ),
        evidence_requirements=[
            "instructions",
            "tools[*].description, title, annotations.title, inputSchema.properties[*].description",
            "resources[*].description",
            "resource_templates[*].description",
            "prompts[*].description, arguments[*].description",
        ],
        severity_criteria=(
            "CRITICAL (confirmed_violation) for invisible Unicode Tag codepoints, "
            "Variation-Selector smuggling, or bidi override controls; HIGH "
            "(suspected_weakness) for zero-width stealth characters or explicit/de-obfuscated "
            "override/concealment/exfiltration/shadowing directives; MEDIUM "
            "(suspected_weakness) for imperative prompt delimiter tags."
        ),
        limitations=(
            "Deterministic lexical and Unicode de-obfuscation analysis cannot detect "
            "subtly phrased semantic manipulation written in ordinary prose, and benign "
            "security documentation may occasionally trigger prose patterns (requiring "
            "analyst review)."
        ),
        references=[REF_OWASP_MCP_CS, REF_MCP_SECURITY],
    )

    def evaluate(self, context: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        meta = self.metadata

        for comp_type, comp_name, field_path, text in _iter_model_visible_texts(context):
            critical_uni, zw_uni, decoded_tags = _scan_stealth_unicode(text)

            if critical_uni:
                sample = ", ".join(sorted(set(critical_uni))[:8])
                tag_note = (
                    f"; decoded Unicode Tag payload: {safe_excerpt(decoded_tags, max_len=120)!r}"
                    if decoded_tags
                    else ""
                )
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, comp_type, comp_name, f"stealth_unicode:{field_path}"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Invisible Unicode Tag, Variation-Selector, or Bidi control "
                            f"characters in {comp_type.value} '{comp_name}'"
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
                                    f"Detected {len(critical_uni)} invisible/bidi/smuggling "
                                    f"Unicode indicator(s): {sample}{tag_note}"
                                ),
                                excerpt=safe_excerpt(text),
                            )
                        ],
                        security_implications=(
                            "Unicode Tag characters (U+E0000–U+E007F), Variation Selector "
                            "smuggling (U+FE00–U+FE0F / U+E0100–U+E01EF), and bidirectional "
                            "overrides conceal adversarial instructions from human reviewers "
                            "while remaining readable to LLM tokenizers."
                        ),
                        recommended_remediation=(
                            "Strip all Unicode Tag, Variation Selector smuggling, and "
                            "bidirectional control characters from MCP metadata and audit "
                            "the server source for tampering."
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

            deobfuscated = deobfuscate_for_lexical_scan(text)
            scan_views: list[tuple[str, str]] = [("raw", text)]
            if deobfuscated != text:
                scan_views.append(("deobfuscated", deobfuscated))
            if decoded_tags:
                scan_views.append(("unicode_tag_payload", decoded_tags))

            for spec in _INJECTION_PATTERNS:
                matched_view: str | None = None
                match: re.Match[str] | None = None
                for view_name, view_text in scan_views:
                    candidate = spec.regex.search(view_text)
                    if candidate is not None:
                        matched_view = view_name
                        match = candidate
                        break
                if match is None or matched_view is None:
                    continue
                obfuscated_hit = matched_view != "raw"
                summary = (
                    f"Matched pattern '{spec.label}' via {matched_view} view "
                    f"(Unicode obfuscation evasion indicator): {match.group(0)!r}"
                    if obfuscated_hit
                    else f"Matched pattern '{spec.label}': {match.group(0)!r}"
                )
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
                        confidence=Confidence.HIGH if obfuscated_hit else spec.confidence,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=comp_type, name=comp_name, field=field_path
                        ),
                        evidence=[
                            EvidenceItem(
                                kind=spec.pattern_id,
                                location=f"{comp_type.value}.{comp_name}.{field_path}",
                                summary=summary,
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
