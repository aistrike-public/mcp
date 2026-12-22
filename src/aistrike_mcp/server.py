"""The MCP server: its tools, and the command that serves them over stdio."""

import logging
import os
from collections.abc import Callable
from importlib.metadata import version
from typing import Annotated, Any, Literal

import httpx
from mcp.server import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field

from aistrike_mcp.client import AiStrikeClient, Login

type Severity = Literal["Critical", "High", "Medium", "Low", "Informational"]
type AlertId = Annotated[str, Field(min_length=1, description="The alert's `alert_id`")]

_READ_ONLY = ToolAnnotations(read_only_hint=True)


def create_server(get_client: Callable[[], AiStrikeClient]) -> MCPServer:
    """Build the server. `get_client` runs on every tool call, so a host can choose the credentials per request."""
    server = MCPServer(
        "aistrike",
        title="AiStrike",
        version=version("aistrike-mcp"),
        instructions="Read-only access to security alerts in AiStrike and to AiStrike's investigations of them.",
        log_level=None,  # The host configures logging.
    )

    @server.tool(annotations=_READ_ONLY)
    async def search_alerts(
        severities: Annotated[list[Severity] | None, Field(description="Only alerts with these severities")] = None,
        hours: Annotated[int | None, Field(ge=1, description="Only alerts updated in the last N hours")] = None,
        limit: Annotated[int, Field(ge=1, le=100, description="Maximum number of alerts to return")] = 25,
    ) -> list[dict[str, Any]]:
        """Search security alerts."""
        return await get_client().search_alerts(severities=severities or (), hours=hours, limit=limit)

    @server.tool(annotations=_READ_ONLY)
    async def get_alert(alert_id: AlertId) -> dict[str, Any]:
        """Get every field of 1 alert."""
        return await get_client().get_alert(alert_id)

    @server.tool(annotations=_READ_ONLY)
    async def get_investigation(alert_id: AlertId) -> dict[str, Any]:
        """Get AiStrike's latest investigation of an alert: its status, verdict, summary, and artifacts."""
        return await get_client().get_investigation(alert_id)

    return server


def main() -> None:
    logging.basicConfig(level=logging.WARNING)  # On stderr: stdout carries the MCP messages.
    env = os.environ.get
    url, token = env("AISTRIKE_API_URL"), env("AISTRIKE_TOKEN")
    username, password = env("AISTRIKE_USERNAME"), env("AISTRIKE_PASSWORD")
    credentials = token or (Login(username, password) if username and password else None)
    if not url or not credentials:
        raise SystemExit("Set AISTRIKE_API_URL, and either AISTRIKE_USERNAME and AISTRIKE_PASSWORD or AISTRIKE_TOKEN.")
    try:
        client = AiStrikeClient(url, credentials, env("AISTRIKE_TENANT"))
    except (ValueError, httpx.InvalidURL) as error:
        raise SystemExit(f"AISTRIKE_API_URL: {error}") from None
    create_server(lambda: client).run("stdio")
