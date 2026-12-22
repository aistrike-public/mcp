"""The tool that looks up threat intelligence on an artifact."""

from typing import Annotated

from mcp.server import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field

from aistrike_mcp.models.common import AlertType, Text
from aistrike_mcp.models.threat_intelligence import ThreatIntelligence
from aistrike_mcp.tools.common import AnyAlertId, GetClient

# Not read-only: a lookup sends the artifact out, and AiStrike stores the answer. So clients ask the user first.
_LOOKUP = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=True)


def register(server: MCPServer, get_client: GetClient) -> None:
    @server.tool(annotations=_LOOKUP)
    async def get_threat_intelligence(
        alert_id: AnyAlertId,
        artifact: Annotated[
            Text,
            Field(
                description="An IPv4 address, a domain, or an MD5, SHA-1, SHA-256, or SHA-512 hash. For a URL, use its "
                "domain"
            ),
        ],
        alert_type: Annotated[AlertType, Field(description="Which kind of alert `alert_id` is")] = "alert",
    ) -> ThreatIntelligence:
        """Get what threat intelligence sources know about an IP address, domain, or file hash in an alert.

        The sources depend on the organization: for example domain registration data, reputation services, or the
        threats and blocklists of a connected security product. Each report has a verdict, if AiStrike has one, and the
        source's own details.

        No reports, or a verdict of `not_found`, does not mean that the artifact is safe. `internal` means a private
        or reserved address, which is not looked up.

        A lookup can send the artifact to services outside the organization, and it uses their quota. Look up only
        artifacts of the alert, and only if the user agrees.
        """
        return await get_client().threat_intelligence.get(alert_id, artifact, alert_type)
