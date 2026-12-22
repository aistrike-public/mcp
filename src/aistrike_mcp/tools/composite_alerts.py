"""Tools for composite alerts."""

from datetime import timedelta
from typing import Annotated

from mcp.server import MCPServer
from pydantic import Field

from aistrike_mcp.models.common import Page, Text
from aistrike_mcp.models.composite_alerts import CompositeAlert, CompositeAlertPage, CompositeFilter
from aistrike_mcp.tools.common import (
    READ_ONLY,
    EndTime,
    GetClient,
    Hours,
    Level,
    Limit,
    Offset,
    StartTime,
    Status,
    resolve_window,
)


def register(server: MCPServer, get_client: GetClient) -> None:
    @server.tool(annotations=READ_ONLY)
    async def search_composite_alerts(
        text: Annotated[
            Annotated[Text, Field(max_length=200)] | None,
            Field(
                description="Only composite alerts with this text in their name, entity (the affected host or user), "
                "products, or `number`, in any case"
            ),
        ] = None,
        alert_id: Annotated[
            Text | None, Field(description="Only composite alerts that contain the alert with this `alert_id`")
        ] = None,
        severities: Annotated[
            list[Level] | None,
            Field(description="Only composite alerts that contain an alert with one of these severities"),
        ] = None,
        priorities: Annotated[
            list[Level] | None, Field(description="Only these priorities, as AiStrike rated the composite alert")
        ] = None,
        statuses: Annotated[list[Status] | None, Field(description="Only composite alerts with these statuses")] = None,
        filters: Annotated[
            list[CompositeFilter] | None,
            Field(
                max_length=20,
                description="Conditions on other fields, at most 1 for each field. A composite alert must meet all",
            ),
        ] = None,
        hours: Hours = None,
        start_time: StartTime = None,
        end_time: EndTime = None,
        limit: Limit = 25,
        offset: Offset = 0,
    ) -> CompositeAlertPage:
        """Search composite alerts, most recently updated first.

        A composite alert is a group of alerts that AiStrike linked, because they share a host, user, or file, or form
        an attack chain. Start here to see incidents instead of single alerts, or set `alert_id` to find out whether an
        alert is part of something larger.

        Searches the composite alerts updated in the last 30 days, unless you set a time. Pass the `composite_alert_id`
        to `get_composite_alert` for the alerts in it, and to `get_investigation` for AiStrike's verdict on it.
        """
        return await get_client().composite_alerts.search(
            text=text,
            alert_id=alert_id,
            severities=severities or (),
            priorities=priorities or (),
            statuses=statuses or (),
            filters=filters or (),
            window=resolve_window(hours, start_time, end_time, default=timedelta(days=30)),
            page=Page(limit, offset),
        )

    @server.tool(annotations=READ_ONLY)
    async def get_composite_alert(
        composite_alert_id: Annotated[
            Text, Field(description="The `composite_alert_id`, from `search_composite_alerts`")
        ],
        limit: Limit = 25,
        offset: Offset = 0,
    ) -> CompositeAlert:
        """Get 1 composite alert and a summary of each alert in it.

        `limit` and `offset` page through the alerts. `get_alert` has the details of an alert.
        """
        return await get_client().composite_alerts.get(composite_alert_id, Page(limit, offset))
