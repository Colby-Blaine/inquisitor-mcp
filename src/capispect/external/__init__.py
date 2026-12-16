"""External evidence ingestion and multi-scanner correlation subsystem."""

from __future__ import annotations

from capispect.external.correlator import correlate_evidence
from capispect.external.importers import (
    ExternalIngestionError,
    ingest_cisco_mcp_scanner_dict,
    ingest_external_file,
    ingest_mcp_aegis_dict,
    ingest_mcpradar_dict,
    ingest_sarif_dict,
)
from capispect.external.models import (
    CorrelatedEvidenceGroup,
    CorrelationRelation,
    CorrelationSummary,
    EvidenceCorrelationReport,
    ExternalEvidenceBundle,
    ExternalObservation,
    ExternalSourceFormat,
)

__all__ = [
    "CorrelatedEvidenceGroup",
    "CorrelationRelation",
    "CorrelationSummary",
    "EvidenceCorrelationReport",
    "ExternalEvidenceBundle",
    "ExternalIngestionError",
    "ExternalObservation",
    "ExternalSourceFormat",
    "correlate_evidence",
    "ingest_cisco_mcp_scanner_dict",
    "ingest_external_file",
    "ingest_mcp_aegis_dict",
    "ingest_mcpradar_dict",
    "ingest_sarif_dict",
]
