"""Tools for the investigations of alerts and composite alerts."""

from typing import Annotated, Any

from mcp.server import MCPServer
from pydantic import Field

from aistrike_mcp.models.common import Page, Text
from aistrike_mcp.models.investigations import Evidence, EvidencePage, StepPage
from aistrike_mcp.tools.common import READ_ONLY, AnyAlertId, GetClient, Limit, Offset

InvestigationId = Annotated[Text, Field(description="The `investigation_id`, from `get_investigation`")]


def register(server: MCPServer, get_client: GetClient) -> None:
    @server.tool(annotations=READ_ONLY)
    async def get_investigation(alert_id: AnyAlertId) -> dict[str, Any]:
        """Get AiStrike's latest investigation of an alert or composite alert: its conclusion, verdict, and artifacts.

        `verdict_conclusion` is the short conclusion, and `verdict` is the reasoning. `artifacts` are the hosts, users,
        files, and other things involved. Fails if AiStrike has not investigated the alert.
        """
        return await get_client().investigations.get_latest(alert_id)

    @server.tool(annotations=READ_ONLY)
    async def get_investigation_steps(
        alert_id: AnyAlertId, investigation_id: InvestigationId, limit: Limit = 20, offset: Offset = 0
    ) -> StepPage:
        """Get the steps of an investigation: the question each step asked, its finding, and its risk signal.

        The `evidence_references` of a step point to the evidence for its finding, with at most 10 in each group. When
        the `evidence_count` of a group is higher, `list_evidence` has the others.
        """
        return await get_client().investigations.get_steps(alert_id, investigation_id, Page(limit, offset))

    @server.tool(annotations=READ_ONLY)
    async def list_evidence(
        alert_id: AnyAlertId, investigation_id: InvestigationId, limit: Limit = 100, offset: Offset = 0
    ) -> EvidencePage:
        """List the evidence that an investigation collected: each query AiStrike ran, its source, and its purpose.

        A `status` of `empty` means that the query found nothing. `get_evidence` has the results of a query. The order
        can change between pages, so pages can repeat or miss evidence: use a high `limit`.
        """
        return await get_client().investigations.list_evidence(alert_id, investigation_id, Page(limit, offset))

    @server.tool(annotations=READ_ONLY)
    async def get_evidence(
        investigation_id: Annotated[
            Text, Field(description="The `investigation_id` of the evidence, from `list_evidence`")
        ],
        evidence_call_id: Annotated[Text, Field(description="The `evidence_call_id`, from `list_evidence`")],
        limit: Limit = 25,
        offset: Offset = 0,
    ) -> Evidence:
        """Get 1 piece of evidence: the query AiStrike ran and the results it got."""
        return await get_client().investigations.get_evidence(investigation_id, evidence_call_id, Page(limit, offset))
