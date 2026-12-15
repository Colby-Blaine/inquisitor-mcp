"""Static Python AST source code analysis for MCP servers."""

from inquisitor.source_audit.python_ast import (
    SOURCE_AUDIT_RULES,
    SourceAuditReport,
    SourceAuditSummary,
    SourceFileSummary,
    audit_python_source,
)
from inquisitor.source_audit.ts_js_audit import TS_JS_EXTENSIONS, analyze_ts_js_file

audit_source = audit_python_source

__all__ = [
    "SOURCE_AUDIT_RULES",
    "SourceAuditReport",
    "SourceAuditSummary",
    "SourceFileSummary",
    "TS_JS_EXTENSIONS",
    "analyze_ts_js_file",
    "audit_python_source",
    "audit_source",
]
