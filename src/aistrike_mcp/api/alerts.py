"""Alerts: the indexer API, which searches them, and the raw alert API."""

import asyncio
import re
from collections.abc import Sequence

from aistrike_mcp.api.endpoints import Endpoint
from aistrike_mcp.api.search import (
    all_time,
    any_of,
    any_of_each,
    compare,
    from_epoch_ms,
    list_values,
    search_page,
    search_query,
)
from aistrike_mcp.api.transport import ApiTransport, expect, expect_optional
from aistrike_mcp.errors import AiStrikeError
from aistrike_mcp.models.alerts import AlertPage, FieldFilter, RawAlert
from aistrike_mcp.models.common import Json, Page, TimeWindow
from aistrike_mcp.models.search import FilterValues

# The fields of an alert that a search returns. `get_alert` returns the rest.
_SUMMARY_FIELDS = (
    "alert_id",
    "alert_name",
    "description",
    "alert_severity",
    "alert_priority",
    "alert_type",
    "vendor",
    "product",
    "tenant",
    "hostname",
    "resource_name",
    "resource_type",
    "source_user",
)
_SUMMARY_TIMES = ("alert_starttime", "alert_updatedtime")

# The API answers an unknown field with these statuses.
_FILTER_ERRORS = {400: "AiStrike could not process these arguments. Check the name and type of a field with get_alert."}
_VALUES_ERRORS = {500: "AiStrike could not list the values of this field. Check its name with get_alert."}
# Reserved SQL words. No alert has a field with one of these names, so they are refused before a request is sent.
_RESERVED_NAMES = {
    "current_catalog",
    "current_date",
    "current_role",
    "current_schema",
    "current_time",
    "current_timestamp",
    "current_user",
    "localtime",
    "localtimestamp",
    "session_user",
    "system_user",
    "user",
}
_PATTERN_OPERATORS = ("contains", "not_contains", "starts_with", "ends_with")


class AlertsApi:
    def __init__(self, http: ApiTransport) -> None:
        self._http = http

    async def search(
        self,
        *,
        text: str | None,
        severities: Sequence[str],
        priorities: Sequence[str],
        statuses: Sequence[str],
        products: Sequence[str],
        filters: Sequence[FieldFilter],
        window: TimeWindow,
        page: Page,
    ) -> AlertPage:
        columns = {
            "alert_severity": severities,
            "alert_priority": priorities,
            "__status": statuses,
            "product": products,
        }
        query = _query(
            [*any_of_each(columns), *map(_condition, filters)],
            window=window,
            page=page,
            text=_escape_pattern(text) if text else None,
        )
        found, total = await asyncio.gather(
            self._http.call(Endpoint.SEARCH_ALERTS, body=query, errors=_FILTER_ERRORS),
            self._http.call(Endpoint.COUNT_ALERTS, body=query, errors=_FILTER_ERRORS),
        )
        alerts = [summarize(expect(alert, dict), filters) for alert in expect(found, list)]
        return {**search_page(len(alerts), expect(total, int), window=window, page=page), "alerts": alerts}

    async def list_values(self, field: str, *, contains: str | None, window: TimeWindow, page: Page) -> FilterValues:
        if field.lower() in _RESERVED_NAMES:
            raise AiStrikeError(f"Alerts have no field {field}.")
        return await list_values(
            self._http,
            Endpoint.ALERT_VALUES,
            field,
            contains=_escape_pattern(contains) if contains else None,
            window=window,
            page=page,
            errors=_VALUES_ERRORS,
        )

    async def get(self, alert_id: str) -> Json:
        # IDs can repeat across tenants, so ask for 2 to tell a unique match from an ambiguous one.
        query = _query([compare("alert_id", "equals", alert_id)], window=all_time(), page=Page(limit=2, offset=0))
        alerts = expect(await self._http.call(Endpoint.SEARCH_ALERTS, body=query), list)
        if not alerts:
            raise AiStrikeError(f"No alert has the ID {alert_id}.")
        if len(alerts) > 1:
            raise AiStrikeError(f"More than 1 alert has the ID {alert_id}. Set a tenant to choose between them.")
        return expect(alerts[0], dict)

    async def get_raw(self, alert_id: str) -> RawAlert:
        raw = await self._http.call(Endpoint.RAW_ALERT, path={"alert_id": alert_id})
        if not raw:  # The API answers a missing raw alert with an empty HTTP 200.
            raise AiStrikeError(f"No raw alert is stored for the ID {alert_id}.")
        raw = expect(raw, dict)
        return {
            "alert_id": alert_id,
            "vendor": expect_optional(raw.get("vendor"), str),
            "product": expect_optional(raw.get("product"), str),
            "payload": expect(raw.get("json"), dict),
        }


def _query(conditions: list[Json], *, window: TimeWindow, page: Page, text: str | None = None) -> Json:
    query = search_query(conditions, window=window, page=page, newest_by="alert_updatedtime", text=text)
    return {"classification": "alerts", **query}


def _condition(condition: FieldFilter) -> Json:
    if len(condition.values) > 1:
        return any_of(condition.field, condition.values)
    [value] = condition.values
    if condition.operator in _PATTERN_OPERATORS:
        value = _escape_pattern(value)
    return compare(condition.field, condition.operator, value)


def _escape_pattern(value: str) -> str:
    """Escape the characters that the API reads as wildcards, so that `C:\\Temp` and `svc_admin` match literally."""
    return re.sub(r"([\\%_])", r"\\\1", value)


def summarize(alert: Json, filters: Sequence[FieldFilter] = ()) -> Json:
    filtered = (condition.field.split(".")[0] for condition in filters)
    summary = {name: alert[name] for name in (*_SUMMARY_FIELDS, *filtered) if alert.get(name) not in (None, "")}
    summary["status"] = alert.get("__status") or "Open"  # As in the web app, an alert without a status is open.
    for name in _SUMMARY_TIMES:
        if isinstance(time := alert.get(name), int):
            summary[name] = from_epoch_ms(time)
    return summary
