"""The search protocol that the alert API and the composite alert API share."""

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

from aistrike_mcp.api.endpoints import Endpoint
from aistrike_mcp.api.transport import ApiTransport, Params, expect
from aistrike_mcp.models.common import Json, Page, TimeWindow
from aistrike_mcp.models.search import FilterValues, Operator, SearchPage

_EXPRESSIONS: dict[Operator, str] = {
    "equals": "eq",
    "not_equals": "neq",
    "contains": "incl",
    "not_contains": "excl",
    "starts_with": "sw",
    "ends_with": "ew",
    "gt": "gt",
    "gte": "gte",
    "lt": "lt",
    "lte": "lte",
}


def compare(column: str, operator: Operator, value: str | int) -> Json:
    return {"columnName": column, "searchExpression": _EXPRESSIONS[operator], "searchValue": value}


def any_of(column: str, values: Sequence[str | int]) -> Json:
    return {"columnName": column, "searchExpression": "eq", "searchMultiValues": list(values)}


def any_of_each(columns: Mapping[str, Sequence[str]]) -> list[Json]:
    """A condition for each column that has values."""
    return [any_of(column, values) for column, values in columns.items() if values]


def search_query(
    conditions: list[Json], *, window: TimeWindow, page: Page, newest_by: str, text: str | None = None
) -> Json:
    return {
        "textQuery": text,
        "parameters": conditions,
        "starttime": to_epoch_ms(window.start),
        "endtime": to_epoch_ms(window.end),
        "sortcol": newest_by,
        "sortorder": "desc",
        "limit": page.limit,
        "offset": page.offset,
    }


def search_page(count: int, total: int, *, window: TimeWindow, page: Page) -> SearchPage:
    return {
        "total": total,
        "next_offset": page.next_offset(count, total),
        "start_time": window.start.isoformat(),
        "end_time": window.end.isoformat(),
    }


async def list_values(
    http: ApiTransport,
    endpoint: Endpoint,
    column: str,
    *,
    contains: str | None,
    window: TimeWindow,
    page: Page,
    errors: Mapping[int, str] | None = None,
) -> FilterValues:
    params: Params = {
        "column": column,
        "classification": "alerts",
        "startTime": to_epoch_ms(window.start),
        "endTime": to_epoch_ms(window.end),
        "limit": page.limit,
        "offset": page.offset,
    }
    if contains:
        params["searchtext"] = contains
    rows = expect(await http.call(endpoint, params=params, errors=errors), list)
    values = [expect(row, dict).get("filters") for row in rows]
    return {
        "values": [str(value) for value in values if value is not None],
        "next_offset": page.next_offset(len(rows)),  # The offset counts the rows without a value too.
    }


def all_time() -> TimeWindow:
    return TimeWindow(datetime.fromtimestamp(0, UTC), datetime.now(UTC))


def to_epoch_ms(time: datetime) -> int:
    return int(time.timestamp() * 1000)


def from_epoch_ms(milliseconds: int) -> str:
    return datetime.fromtimestamp(milliseconds / 1000, UTC).isoformat()
