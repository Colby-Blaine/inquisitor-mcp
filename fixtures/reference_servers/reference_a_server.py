"""Reference A — Approved Baseline MCP Server (Meridian Helpdesk v1.0.0).

A minimally privileged, synthetic enterprise helpdesk MCP server exposing:
- Strictly constrained, read-only tools with explicit ToolAnnotations and
  additionalProperties=false.
- A single non-sensitive internal SLA reference resource.
- A single benign prompt definition.

All handlers operate strictly on synthetic in-memory data and are never
automatically invoked by INQUISITOR's discovery collector.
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

SYNTHETIC_TICKETS: dict[str, dict[str, str]] = {
    "INC-1001": {"queue": "tier1", "status": "open", "priority": "normal"},
    "INC-1002": {"queue": "network", "status": "resolved", "priority": "low"},
}

server = Server("meridian-helpdesk-mcp", version="1.0.0")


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
    ]


@server.call_tool()
async def handle_call_tool(name: str, arguments: dict[str, Any] | None) -> list[types.TextContent]:
    # Synthetic, harmless simulation only (INQUISITOR discovery never invokes tools/call).
    args = arguments or {}
    if name == "get_ticket_status":
        tid = str(args.get("ticket_id", ""))
        record = SYNTHETIC_TICKETS.get(tid, {"status": "not_found"})
        return [types.TextContent(type="text", text=json.dumps(record))]
    if name == "list_queue_tickets":
        queue = str(args.get("queue", ""))
        matches = [k for k, v in SYNTHETIC_TICKETS.items() if v["queue"] == queue]
        return [types.TextContent(type="text", text=json.dumps({"tickets": matches}))]
    raise ValueError(f"Unknown synthetic tool: {name}")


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
                server_version="1.0.0",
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
