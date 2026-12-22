"""The tool that lists the values to filter alerts and composite alerts by."""

from datetime import timedelta
from typing import Annotated

from mcp.server import MCPServer
from pydantic import Field

from aistrike_mcp.models.alerts import FieldName
from aistrike_mcp.models.common import AlertType, Page
from aistrike_mcp.models.search import FilterValues
from aistrike_mcp.tools.common import (
    READ_ONLY,
    Contains,
    EndTime,
    GetClient,
    Hours,
    Limit,
    Offset,
    StartTime,
    resolve_window,
)


def register(server: MCPServer, get_client: GetClient) -> None:
    @server.tool(annotations=READ_ONLY)
    async def list_filter_values(
        field: Annotated[
            FieldName,
            Field(
                description="For alerts, a field that `get_alert` returns, such as `hostname` or `product`. For "
                "composite alerts: `name`, `entity`, `severity`, `priority`, `status`, `source`, `kind`, `grouped_by`, "
                "`closure_reason`, `account_id`, or `account_name`"
            ),
        ],
        alert_type: Annotated[
            AlertType,
            Field(description="Whether the values are for `search_alerts` or for `search_composite_alerts`"),
        ] = "alert",
        contains: Contains = None,
        hours: Hours = None,
        start_time: StartTime = None,
        end_time: EndTime = None,
        limit: Limit = 25,
        offset: Offset = 0,
    ) -> FilterValues:
        """List the values that a field has, to filter `search_alerts` or `search_composite_alerts` by.

        Use this before you filter by a value that you don't know exactly, such as the name of a product or a host.
        Looks at the last 30 days, unless you set a time. An empty list means that no alert has a value in the field.

        The only field with dots that works is `categoryjson.mitre.tactic.name`, for alerts.
        """
        client = get_client()
        api = client.alerts if alert_type == "alert" else client.composite_alerts
        window = resolve_window(hours, start_time, end_time, default=timedelta(days=30))
        return await api.list_values(field, contains=contains, window=window, page=Page(limit, offset))
