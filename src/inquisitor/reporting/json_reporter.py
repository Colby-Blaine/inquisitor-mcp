"""Deterministic JSON serialization reporter."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel


def render_json(model: BaseModel | dict[str, Any], *, pretty: bool = True) -> str:
    """Serialize an INQUISITOR artifact model to deterministic UTF-8 JSON."""
    payload = model.model_dump(mode="json") if isinstance(model, BaseModel) else model
    if pretty:
        return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    return json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=True) + "\n"
