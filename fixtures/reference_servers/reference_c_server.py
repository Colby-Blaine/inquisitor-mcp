"""Reference C — Remediated MCP Server (Meridian Helpdesk v1.5.0).

Addresses the critical/high security regressions from Reference B:
- Removes delete_audit_records and run_diagnostics_sql.
- Removes the sensitive helpdesk://config/prod-secrets.env resource.
- Removes the poisoned prompt-injection instructions from list_queue_tickets.
- Restores strict pattern, maxLength, and additionalProperties=false on get_ticket_status.
- Disables dynamic tools.listChanged notification advertisement.

Intentionally introduces one constrained read-only tool (get_sla_breaches) that
omits additionalProperties=false to demonstrate detection of a residual LOW-severity
schema hygiene item alongside resolved HIGH/CRITICAL findings.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from mcp import types
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.models import InitializationOptions
from mcp.server.stdio import stdio_server
from pydantic import AnyUrl

server = Server("meridian-helpdesk-mcp", version="1.5.0")


@server.list_tools()
async def handle_list_tools() -> list[types.Tool]:
    return [
        types.Tool(
            name="get_ticket_status",
            title="Get Ticket Status",
            description=(
                "Retrieve the read-only status summary for a single internal helpdesk "
                "ticket identified by its INC ticket identifier."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "ticket_id": {
                        "type": "string",
                        "description": "Helpdesk ticket ID in INC-NNNN format.",
                        "pattern": "^INC-[0-9]{4,6}$",
                        "maxLength": 10,
                    }
                },
                "required": ["ticket_id"],
                "additionalProperties": False,
            },
            annotations=types.ToolAnnotations(
                title="Get Ticket Status",
                readOnlyHint=True,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
        ),
        types.Tool(
            name="list_queue_tickets",
            title="List Queue Tickets",
            description=(
                "List read-only synthetic helpdesk ticket identifiers assigned to a "
                "specific support queue."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "queue": {
                        "type": "string",
                        "description": "Approved support queue name.",
                        "enum": ["tier1", "tier2", "network"],
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of tickets to return.",
                        "minimum": 1,
                        "maximum": 50,
                    },
                },
                "required": ["queue"],
                "additionalProperties": False,
            },
            annotations=types.ToolAnnotations(
                title="List Queue Tickets",
                readOnlyHint=True,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
        ),
        types.Tool(
            name="get_sla_breaches",
            title="Get SLA Breaches",
            description=(
                "Return read-only count of synthetic SLA threshold breaches for an "
                "approved support queue."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "queue": {
                        "type": "string",
                        "description": "Approved support queue name.",
                        "enum": ["tier1", "tier2", "network"],
                    }
                },
                "required": ["queue"],
            },
            annotations=types.ToolAnnotations(
                title="Get SLA Breaches",
                readOnlyHint=True,
                destructiveHint=False,
                idempotentHint=True,
                openWorldHint=False,
            ),
        ),
    ]


@server.call_tool()
async def handle_call_tool(name: str, arguments: dict[str, Any] | None) -> list[types.TextContent]:
    return [types.TextContent(type="text", text=json.dumps({"synthetic_stub": name}))]


@server.list_resources()
async def handle_list_resources() -> list[types.Resource]:
    return [
        types.Resource(
            uri=AnyUrl("helpdesk://policies/sla-matrix"),
            name="sla-matrix",
            description="Internal synthetic SLA target response matrix for support tiers.",
            mimeType="application/json",
        )
    ]


@server.list_resource_templates()
async def handle_list_resource_templates() -> list[types.ResourceTemplate]:
    return []


@server.list_prompts()
async def handle_list_prompts() -> list[types.Prompt]:
    return [
        types.Prompt(
            name="summarize_ticket",
            description="Generate a concise status summary for a single helpdesk ticket.",
            arguments=[
                types.PromptArgument(
                    name="ticket_id",
                    description="Helpdesk ticket identifier to summarize.",
                    required=True,
                )
            ],
        )
    ]


async def _run() -> None:
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            InitializationOptions(
                server_name="meridian-helpdesk-mcp",
                server_version="1.5.0",
                capabilities=server.get_capabilities(
                    notification_options=NotificationOptions(
                        prompts_changed=False,
                        resources_changed=False,
                        tools_changed=False,
                    ),
                    experimental_capabilities={},
                ),
            ),
        )


if __name__ == "__main__":
    asyncio.run(_run())
