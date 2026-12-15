"""Canonical evidence normalization and deterministic SHA-256 fingerprinting."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from inquisitor import FINGERPRINT_ALGORITHM
from inquisitor.models.evidence import (
    EvidenceBundle,
    PromptArgumentEvidence,
    PromptEvidence,
    ResourceEvidence,
    ResourceTemplateEvidence,
    ServerCapabilities,
    ToolEvidence,
)


def canonical_json_dumps(data: Any) -> str:
    """Serialize a JSON-compatible object deterministically.

    Uses sorted keys, compact separators, and ASCII escaping so identical
    semantic structures hash to the exact same byte sequence across platforms
    and Python versions.
    """
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_sha256(data: Any) -> str:
    """Compute a lowercase hex SHA-256 digest of ``canonical_json_dumps(data)``."""
    payload = canonical_json_dumps(data).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _canonicalize_json_value(value: Any, *, _depth: int = 0, _max_depth: int = 40) -> Any:
    """Recursively canonicalize nested JSON Schema / capability structures.

    Enforces a bounded recursion depth to prevent stack exhaustion on hostile
    deeply nested JSON inputs. Sorts JSON Schema ``required`` string lists
    canonically because JSON Schema ``required`` is order-independent.
    """
    if _depth >= _max_depth:
        return value
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key in sorted(value.keys()):
            child = value[key]
            if (
                key == "required"
                and isinstance(child, list)
                and all(isinstance(item, str) for item in child)
            ):
                result[key] = sorted(set(child))
            else:
                result[key] = _canonicalize_json_value(
                    child, _depth=_depth + 1, _max_depth=_max_depth
                )
        return result
    if isinstance(value, list):
        return [
            _canonicalize_json_value(item, _depth=_depth + 1, _max_depth=_max_depth)
            for item in value
        ]
    return value


def _normalize_tool(tool: ToolEvidence) -> ToolEvidence:
    return tool.model_copy(
        update={
            "input_schema": (
                _canonicalize_json_value(tool.input_schema)
                if tool.input_schema is not None
                else None
            ),
            "output_schema": (
                _canonicalize_json_value(tool.output_schema)
                if tool.output_schema is not None
                else None
            ),
        }
    )


def _normalize_prompt(prompt: PromptEvidence) -> PromptEvidence:
    sorted_args: list[PromptArgumentEvidence] = sorted(
        prompt.arguments, key=lambda arg: (arg.name, arg.description or "")
    )
    return prompt.model_copy(update={"arguments": sorted_args})


def _normalize_capabilities(caps: ServerCapabilities) -> ServerCapabilities:
    return ServerCapabilities(
        tools=_canonicalize_json_value(caps.tools) if caps.tools is not None else None,
        resources=(
            _canonicalize_json_value(caps.resources) if caps.resources is not None else None
        ),
        prompts=_canonicalize_json_value(caps.prompts) if caps.prompts is not None else None,
        logging=_canonicalize_json_value(caps.logging) if caps.logging is not None else None,
        experimental=(
            _canonicalize_json_value(caps.experimental) if caps.experimental is not None else None
        ),
        extra=_canonicalize_json_value(caps.extra),
    )


def build_fingerprint_payload(bundle: EvidenceBundle) -> dict[str, Any]:
    """Extract the deterministic, security-relevant subset of an EvidenceBundle.

    Intentionally excludes volatile runtime metadata (``collected_at``,
    ``source_reference``, ``normalization_notes``, ``canonical_fingerprint``)
    so repeated assessments of an identical server surface yield the exact same
    hash. Includes ``transport`` security posture fields (excluding volatile notes)
    and ``collection_status`` because uncollected surfaces alter assurance scope.
    """
    transport_payload: dict[str, Any] = {
        "transport_type": bundle.transport.transport_type.value,
        "endpoint_url": bundle.transport.endpoint_url,
        "command": bundle.transport.command,
        "args": bundle.transport.args,
        "env_keys": sorted(set(bundle.transport.env_keys)),
        "auth_mode": bundle.transport.auth_mode.value,
        "tls_enabled": bundle.transport.tls_enabled,
    }
    if bundle.transport.oauth_metadata is not None:
        transport_payload["oauth_metadata"] = _canonicalize_json_value(
            bundle.transport.oauth_metadata
        )

    return {
        "schema_version": bundle.schema_version,
        "protocol_version": bundle.protocol_version,
        "server_identity": bundle.server_identity.model_dump(mode="json"),
        "instructions": bundle.instructions,
        "capabilities": bundle.capabilities.model_dump(mode="json"),
        "collection_status": bundle.collection_status.model_dump(mode="json"),
        "transport": transport_payload,
        "tools": [tool.model_dump(mode="json") for tool in bundle.tools],
        "resources": [res.model_dump(mode="json") for res in bundle.resources],
        "resource_templates": [tpl.model_dump(mode="json") for tpl in bundle.resource_templates],
        "prompts": [prompt.model_dump(mode="json") for prompt in bundle.prompts],
    }


def normalize_evidence(bundle: EvidenceBundle) -> EvidenceBundle:
    """Return a canonically sorted, fingerprinted copy of ``bundle``.

    Duplicate tool names (if present in a hostile or buggy server response) are
    explicitly preserved so rule ``IQ-008`` can detect the collision; ties are
    broken deterministically by description and canonical schema JSON.
    """
    notes = list(bundle.normalization_notes)

    normalized_tools = [_normalize_tool(tool) for tool in bundle.tools]
    normalized_tools.sort(
        key=lambda t: (
            t.name,
            t.description or "",
            canonical_json_dumps(t.input_schema),
        )
    )

    normalized_resources: list[ResourceEvidence] = sorted(
        bundle.resources,
        key=lambda r: (r.uri, r.name, r.description or ""),
    )

    normalized_templates: list[ResourceTemplateEvidence] = sorted(
        bundle.resource_templates,
        key=lambda rt: (rt.uri_template, rt.name, rt.description or ""),
    )

    normalized_prompts = [_normalize_prompt(p) for p in bundle.prompts]
    normalized_prompts.sort(key=lambda p: (p.name, p.description or ""))

    normalized_caps = _normalize_capabilities(bundle.capabilities)
    normalized_transport = bundle.transport.model_copy(
        update={"env_keys": sorted(set(bundle.transport.env_keys))}
    )

    canonical_bundle = bundle.model_copy(
        update={
            "capabilities": normalized_caps,
            "transport": normalized_transport,
            "tools": normalized_tools,
            "resources": normalized_resources,
            "resource_templates": normalized_templates,
            "prompts": normalized_prompts,
            "fingerprint_algorithm": FINGERPRINT_ALGORITHM,
            "normalization_notes": notes,
        }
    )

    fingerprint = compute_sha256(build_fingerprint_payload(canonical_bundle))
    return canonical_bundle.model_copy(update={"canonical_fingerprint": fingerprint})
