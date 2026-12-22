"""Composite alerts, which are groups of related alerts: the composite alert API."""

import re
from collections.abc import Sequence

from aistrike_mcp.api.alerts import summarize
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
from aistrike_mcp.api.transport import ApiTransport, expect
from aistrike_mcp.errors import AiStrikeError
from aistrike_mcp.models.common import Json, Page, TimeWindow
from aistrike_mcp.models.composite_alerts import CompositeAlert, CompositeAlertPage, CompositeFilter
from aistrike_mcp.models.search import FilterValues

# The API names some fields differently in searches than in results. The tools use the names on the left for both.
_COLUMNS = {
    "name": "name",
    "entity": "resource_id",
    "severity": "alert_severity",
    "priority": "priority",
    "status": "__status",
    "source": "source",
    "kind": "alert_kind",
    "grouped_by": "feature",
    "closure_reason": "__verdict",
    "account_id": "account_ids",
    "account_name": "account_names",
    "alert_count": "total_alert_count",
}
_VALUE_FIELDS = [field for field in _COLUMNS if field != "alert_count"]  # The API can't list the values of a count.
_RESULT_FIELDS = {
    "composite_alert_id": "uniqueid",
    "number": "id",
    "name": "name",
    "summary": "summary",
    "priority": "priority",
    "priority_reason": "prioritizationText",
    "status": "__status",
    "alert_count": "count",
    "entity": "entity",
    "source": "source",
    "vulnerabilities": "vulnerabilities",
    "tenant": "tenant",
}
_RESULT_TIMES = {"created_at": "createdAt", "updated_at": "lastUpdatedOn"}


class CompositeAlertsApi:
    def __init__(self, http: ApiTransport) -> None:
        self._http = http

    async def search(
        self,
        *,
        text: str | None,
        alert_id: str | None,
        severities: Sequence[str],
        priorities: Sequence[str],
        statuses: Sequence[str],
        filters: Sequence[CompositeFilter],
        window: TimeWindow,
        page: Page,
    ) -> CompositeAlertPage:
        if len({condition.field for condition in filters}) < len(filters):
            raise AiStrikeError("Use at most 1 filter for each field.")  # The API would silently ignore the others.
        columns = {
            "alert_id": [alert_id] if alert_id else [],
            "alert_severity": severities,
            "priority": priorities,
            "__status": statuses,
        }
        conditions = [*any_of_each(columns), *map(_condition, filters)]
        found, total = await self._search(conditions, window=window, page=page, text=text)
        return {
            **search_page(len(found), total, window=window, page=page),
            "composite_alerts": [_summarize(composite) for composite in found],
        }

    async def get(self, composite_alert_id: str, page: Page) -> CompositeAlert:
        """Get a composite alert, and a page of the alerts in it."""
        # Ask for 2 to tell a unique match from an ambiguous one, in case the ID repeats across tenants.
        found, _ = await self._search(
            [compare("uniqueid", "equals", composite_alert_id)], window=all_time(), page=Page(limit=2, offset=0)
        )
        if not found:
            raise AiStrikeError(
                f"No composite alert has the composite_alert_id {composite_alert_id}. "
                "If this is its number, find it with the text of search_composite_alerts."
            )
        if len(found) > 1:
            raise AiStrikeError(
                f"More than 1 composite alert has the composite_alert_id {composite_alert_id}. "
                "Set a tenant to choose between them."
            )
        composite = found[0]
        members = await self._http.call(
            Endpoint.COMPOSITE_ALERT_MEMBERS,
            path={"number": str(expect(composite.get("id"), int))},
            params={"limit": page.limit, "offset": page.offset},
        )
        alerts = [summarize(expect(alert, dict)) for alert in expect(expect(members, dict).get("data"), list)]
        return {
            "composite_alert": _summarize(composite),
            "alerts": alerts,
            "next_offset": page.next_offset(len(alerts), composite.get("count")),
        }

    async def list_values(self, field: str, *, contains: str | None, window: TimeWindow, page: Page) -> FilterValues:
        if field not in _VALUE_FIELDS:
            raise AiStrikeError(f"Composite alerts have values for these fields: {', '.join(_VALUE_FIELDS)}.")
        return await list_values(
            self._http,
            Endpoint.COMPOSITE_ALERT_VALUES,
            _COLUMNS[field],
            contains=contains,
            window=window,
            page=page,
        )

    async def _search(
        self, conditions: list[Json], *, window: TimeWindow, page: Page, text: str | None = None
    ) -> tuple[list[Json], int]:
        query = search_query(conditions, window=window, page=page, newest_by="lastUpdatedOn", text=text)
        result = expect(await self._http.call(Endpoint.SEARCH_COMPOSITE_ALERTS, body=query), dict)
        found = [expect(composite, dict) for composite in expect(result.get("response"), list)]
        return found, expect(result.get("count"), int)


def _condition(condition: CompositeFilter) -> Json:
    column = _COLUMNS[condition.field]
    if condition.field == "alert_count":
        values: list[str | int] = [int(value) for value in condition.values]
    elif condition.operator in ("contains", "not_contains"):
        # The API reads the value as a pattern, and matches it with case.
        values = [f"(?i:{re.escape(value)})" for value in condition.values]
    else:
        values = [*condition.values]
    if condition.operator == "equals":
        return any_of(column, values)
    [value] = values
    return compare(column, condition.operator, value)


def _summarize(composite: Json) -> Json:
    summary = {name: composite[key] for name, key in _RESULT_FIELDS.items() if composite.get(key) not in (None, "", [])}
    if composite.get("__verdict") not in (None, "Open"):  # The API reports `Open` when there is no closure reason.
        summary["closure_reason"] = composite["__verdict"]
    for name, key in _RESULT_TIMES.items():
        if isinstance(time := composite.get(key), int):
            summary[name] = from_epoch_ms(time)
    return summary
