"""Configurable resource exhaustion limits and structural guardrails.

Security invariant: Limit violations fail explicitly or emit an explicit
indeterminate coverage gap. INQUISITOR NEVER silently truncates security-
relevant evidence while reporting an assessment as complete.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ResourceLimitExceededError(ValueError):
    """Raised when an untrusted input exceeds configured structural or size bounds."""


class AssessmentLimits(BaseModel):
    """Configurable upper bounds protecting INQUISITOR against hostile inputs."""

    model_config = ConfigDict(extra="forbid")

    max_input_bytes: int = Field(default=10 * 1024 * 1024, ge=1024)
    max_json_depth: int = Field(default=64, ge=4, le=256)
    max_schema_depth: int = Field(default=24, ge=4, le=128)
    max_tools: int = Field(default=500, ge=1)
    max_resources: int = Field(default=1000, ge=1)
    max_prompts: int = Field(default=500, ge=1)
    max_text_field_chars: int = Field(default=100_000, ge=256)
    max_source_file_bytes: int = Field(default=2 * 1024 * 1024, ge=1024)
    max_subprocess_output_bytes: int = Field(default=5 * 1024 * 1024, ge=4096)
    max_graph_nodes: int = Field(default=2000, ge=10)
    max_graph_edges: int = Field(default=10000, ge=10)
    max_graph_path_depth: int = Field(default=6, ge=2, le=12)


DEFAULT_LIMITS = AssessmentLimits()


def validate_json_depth(
    obj: Any, *, max_depth: int = DEFAULT_LIMITS.max_json_depth
) -> None:
    """Iteratively verify JSON container nesting depth does not exceed ``max_depth``.

    Uses an explicit stack rather than Python recursion so deeply nested hostile
    JSON payloads cannot trigger ``RecursionError``.
    """
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ResourceLimitExceededError(
                f"JSON nesting depth exceeded maximum allowed limit ({max_depth})."
            )
        if isinstance(current, dict):
            for val in current.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
