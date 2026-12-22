"""Tools for single alerts."""

from datetime import timedelta
from typing import Annotated, Any

from mcp.server import MCPServer
from pydantic import Field

from aistrike_mcp.models.alerts import AlertPage, FieldFilter, RawAlert
from aistrike_mcp.models.common import Page, Text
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

AlertId = Annotated[Text, Field(description="The `alert_id`, from `search_alerts` or `get_composite_alert`")]


def register(server: MCPServer, get_client: GetClient) -> None:
    @server.tool(annotations=READ_ONLY)
    async def search_alerts(
        text: Annotated[
            Text | None,
            Field(
                description="Only alerts with this text in their name, description, product, ID, or main IP addresses. "
                "To look in any other field, such as a host, user, process, or file hash, use `filters`"
            ),
        ] = None,
        severities: Annotated[
            list[Level] | None, Field(description="Only these severities, as the security product rated the alert")
        ] = None,
        priorities: Annotated[
            list[Level] | None, Field(description="Only these priorities, as AiStrike rated the alert")
        ] = None,
        statuses: Annotated[list[Status] | None, Field(description="Only alerts with these statuses")] = None,
        products: Annotated[
            list[Text] | None,
            Field(max_length=50, description="Only alerts from these products, by exact name, like `Microsoft 365`"),
        ] = None,
        filters: Annotated[
            list[FieldFilter] | None,
            Field(max_length=20, description="Conditions on any other fields. An alert must meet all of them"),
        ] = None,
        hours: Hours = None,
        start_time: StartTime = None,
        end_time: EndTime = None,
        limit: Limit = 25,
        offset: Offset = 0,
    ) -> AlertPage:
        """Search security alerts, most recently updated first.

        Searches the alerts updated in the last 30 days, unless you set a time. An alert must match every filter, and
        any one of the values in a filter. Returns the number of matches and a summary of each alert, with the fields
        in `filters`; `get_alert` has the rest.

        `filters` works with every field that `get_alert` returns, not only the ones here. Common fields are:
        `hostname`, `source_user`, `target_user`, `account_name`, `resource_name`, `resource_type`, `resource_id`,
        `ipaddress`, `sourceipaddress_ipaddress`, `target_ipaddress`, `process_name`, `command_line`,
        `parent_process_name`, `parent_command_line`, `file_name`, `file_path`, `file_hash`, `alert_name`,
        `alert_type`, `alert_category`, `vendor`, `device_action`, `ioc_matched`, `alert_createdtime`,
        `categoryjson.mitre.tactic.name`, and `categoryjson.mitre.technique.code`.

        Fields differ between products, so call `get_alert` on a similar alert to see the names. `equals` can depend on
        upper and lower case: `list_filter_values` has the exact values of a field. An alert that lacks a field never
        matches a filter on it, not even with `not_equals`.
        """
        return await get_client().alerts.search(
            text=text,
            severities=severities or (),
            priorities=priorities or (),
            statuses=statuses or (),
            products=products or (),
            filters=filters or (),
            window=resolve_window(hours, start_time, end_time, default=timedelta(days=30)),
            page=Page(limit, offset),
        )

    @server.tool(annotations=READ_ONLY)
    async def get_alert(alert_id: AlertId) -> dict[str, Any]:
        """Get every field of 1 alert, in AiStrike's common format, with the context AiStrike added to it.

        The alert's own `alert_investigation_status` can be out of date. Use `get_investigation` to find out whether
        AiStrike investigated the alert.
        """
        return await get_client().alerts.get(alert_id)

    @server.tool(annotations=READ_ONLY)
    async def get_raw_alert(alert_id: AlertId) -> RawAlert:
        """Get the original alert, as the security product sent it to AiStrike.

        The format depends on the product. Use this for details that `get_alert` doesn't have.
        """
        return await get_client().alerts.get_raw(alert_id)
