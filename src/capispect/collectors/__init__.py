"""Evidence collection adapters (Offline and Controlled Discovery)."""

from capispect.collectors.base import MAX_SNAPSHOT_BYTES, CollectorError, InvalidSnapshotError
from capispect.collectors.http_discovery import (
    discover_approved_http_target,
    inspect_oauth_metadata,
    validate_approved_http_url,
)
from capispect.collectors.mcp_discovery import build_sanitized_env, discover_approved_target
from capispect.collectors.offline import load_offline_snapshot

__all__ = [
    "MAX_SNAPSHOT_BYTES",
    "CollectorError",
    "InvalidSnapshotError",
    "build_sanitized_env",
    "discover_approved_http_target",
    "discover_approved_target",
    "inspect_oauth_metadata",
    "load_offline_snapshot",
    "validate_approved_http_url",
]
