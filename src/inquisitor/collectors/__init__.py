"""Evidence collection adapters (Offline and Controlled Discovery)."""

from inquisitor.collectors.base import MAX_SNAPSHOT_BYTES, CollectorError, InvalidSnapshotError
from inquisitor.collectors.mcp_discovery import build_sanitized_env, discover_approved_target
from inquisitor.collectors.offline import load_offline_snapshot

__all__ = [
    "MAX_SNAPSHOT_BYTES",
    "CollectorError",
    "InvalidSnapshotError",
    "build_sanitized_env",
    "discover_approved_target",
    "load_offline_snapshot",
]
