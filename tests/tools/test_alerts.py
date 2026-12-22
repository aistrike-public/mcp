import json
from typing import Any

import httpx
import pytest
from support import Handler, call, no_call, output, text

DAY_MS = 24 * 60 * 60 * 1000


def search_api(alerts: list[dict[str, Any]], total: int, bodies: list[dict[str, Any]] | None = None) -> Handler:
    def handler(request: httpx.Request) -> httpx.Response:
        if bodies is not None:
            bodies.append(json.loads(request.content))
        return httpx.Response(200, json=total if request.url.path == "/indexer/v1/total" else alerts)

    return handler


def test_search_alerts_sends_the_filters_and_the_callers_identity() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return search_api([], 0)(request)

    call(
        handler,
        "search_alerts",
        text=" web-1 ",
        severities=["High", "Critical"],
        priorities=["Low"],
        statuses=["In Progress"],
        products=["Microsoft 365"],
        hours=24,
        limit=5,
        offset=10,
    )

    assert {request.url.path for request in requests} == {"/indexer/v1/search", "/indexer/v1/total"}
    for request in requests:
        assert request.method == "POST"
        assert request.headers["Authorization"] == "Bearer secret-key"
        assert request.headers["X-Requested-Tenant"] == "acme"
        body = json.loads(request.content)
        assert body["classification"] == "alerts"
        assert body["textQuery"] == "web-1"
        assert body["endtime"] - body["starttime"] == DAY_MS
        assert (body["sortcol"], body["sortorder"]) == ("alert_updatedtime", "desc")
        assert (body["limit"], body["offset"]) == (5, 10)
        assert body["parameters"] == [
            {"columnName": "alert_severity", "searchExpression": "eq", "searchMultiValues": ["High", "Critical"]},
            {"columnName": "alert_priority", "searchExpression": "eq", "searchMultiValues": ["Low"]},
            {"columnName": "__status", "searchExpression": "eq", "searchMultiValues": ["In Progress"]},
            {"columnName": "product", "searchExpression": "eq", "searchMultiValues": ["Microsoft 365"]},
        ]


@pytest.mark.parametrize(
    ("condition", "parameter"),
    [
        (
            {"field": "hostname", "values": ["web-1"]},
            {"columnName": "hostname", "searchExpression": "eq", "searchValue": "web-1"},
        ),
        (
            {"field": "hostname", "values": ["web-1", "web-2"]},
            {"columnName": "hostname", "searchExpression": "eq", "searchMultiValues": ["web-1", "web-2"]},
        ),
        (
            {"field": "categoryjson.mitre.tactic.name", "values": ["Execution"]},
            {
                "columnName": "categoryjson.mitre.tactic.name",
                "searchExpression": "eq",
                "searchValue": "Execution",
            },
        ),
        (
            {"field": "alert_createdtime", "operator": "gte", "values": ["1796126400000"]},
            {"columnName": "alert_createdtime", "searchExpression": "gte", "searchValue": "1796126400000"},
        ),
        (
            {"field": "command_line", "operator": "contains", "values": [r"C:\Temp\svc_a 100%"]},
            {
                "columnName": "command_line",
                "searchExpression": "incl",
                "searchValue": r"C:\\Temp\\svc\_a 100\%",
            },
        ),
        (
            {"field": "file_name", "operator": "not_equals", "values": ["a_b"]},
            {"columnName": "file_name", "searchExpression": "neq", "searchValue": "a_b"},
        ),
    ],
)
def test_search_alerts_filters_by_any_field(condition: dict[str, Any], parameter: dict[str, Any]) -> None:
    bodies: list[dict[str, Any]] = []
    output(call(search_api([], 0, bodies), "search_alerts", filters=[condition]))

    assert [body["parameters"] for body in bodies] == [[parameter], [parameter]]


def test_search_alerts_returns_the_fields_it_filters_by() -> None:
    alert = {"alert_id": "1", "ioc_matched": False, "categoryjson": {"mitre": []}, "file_name": "a.txt"}
    filters = [
        {"field": "ioc_matched", "values": ["false"]},
        {"field": "categoryjson.mitre.tactic.name", "values": ["Execution"]},
    ]

    [summary] = output(call(search_api([alert], 1), "search_alerts", filters=filters))["alerts"]

    assert summary == {"alert_id": "1", "ioc_matched": False, "categoryjson": {"mitre": []}, "status": "Open"}


def test_search_alerts_escapes_wildcards_in_text() -> None:
    bodies: list[dict[str, Any]] = []
    call(search_api([], 0, bodies), "search_alerts", text="svc_admin")

    assert bodies[0]["textQuery"] == r"svc\_admin"


def test_search_alerts_covers_30_days_by_default() -> None:
    bodies: list[dict[str, Any]] = []
    call(search_api([], 0, bodies), "search_alerts")

    assert bodies[0]["endtime"] - bodies[0]["starttime"] == 30 * DAY_MS


def test_search_alerts_accepts_a_time_range() -> None:
    bodies: list[dict[str, Any]] = []
    times = {"start_time": "2026-12-01T00:00:00Z", "end_time": "2026-12-02T01:00:00+01:00"}
    result = output(call(search_api([], 0, bodies), "search_alerts", **times))

    assert bodies[0]["endtime"] - bodies[0]["starttime"] == DAY_MS
    assert result["start_time"] == "2026-12-01T00:00:00+00:00"


def test_search_alerts_returns_summaries() -> None:
    alert = {
        "alert_id": "1",
        "alert_name": "Example alert",
        "hostname": "",
        "alert_updatedtime": 1_796_126_400_500,
        "__status": None,
        "__contextual_enrichments": {"large": "object"},
    }

    [summary] = output(call(search_api([alert], 1), "search_alerts"))["alerts"]

    assert summary == {
        "alert_id": "1",
        "alert_name": "Example alert",
        "status": "Open",
        "alert_updatedtime": "2026-12-01T12:00:00.500000+00:00",
    }


@pytest.mark.parametrize(("offset", "next_offset"), [(0, 10), (10, 20), (20, None)])
def test_search_alerts_pages_through_all_matches(offset: int, next_offset: int | None) -> None:
    result = output(call(search_api([], 30), "search_alerts", limit=10, offset=offset))

    assert (result["total"], result["next_offset"]) == (30, next_offset)


@pytest.mark.parametrize(
    "arguments",
    [
        {"severities": ["high"]},
        {"statuses": ["Deleted"]},
        {"limit": 0},
        {"limit": 101},
        {"offset": -1},
        {"hours": 0},
        {"text": " "},
        {"text": "a\x00b"},
        {"text": "a" * 513},
        {"start_time": "2026-12-01T00:00:00"},
        {"filters": [{"field": "hostname; DROP TABLE alerts", "values": ["a"]}]},
        {"filters": [{"field": "hostname) OR (1=1", "values": ["a"]}]},
        {"filters": [{"field": "a..b", "values": ["a"]}]},
        {"filters": [{"field": "hostname", "values": []}]},
        {"filters": [{"field": "hostname", "values": ["a"], "operator": "regex"}]},
        {"filters": [{"field": "hostname", "values": ["a"], "unknown": 1}]},
        {"filters": [{"field": "hostname", "values": ["a", "b"], "operator": "contains"}]},
        {"filters": [{"field": "categoryjson.mitre", "values": ["a"], "operator": "contains"}]},
        {"hours": 1, "start_time": "2026-12-01T00:00:00Z"},
        {"start_time": "2026-12-02T00:00:00Z", "end_time": "2026-12-01T00:00:00Z"},
    ],
)
def test_search_alerts_rejects_bad_arguments_before_any_request(arguments: dict[str, Any]) -> None:
    assert call(no_call, "search_alerts", **arguments).is_error


@pytest.mark.parametrize("values", [["a'b"], ['a"b'], ["a\\b"], ["a", "b'"]])
def test_search_alerts_takes_no_quotes_for_a_field_with_dots(values: list[str]) -> None:
    result = call(no_call, "search_alerts", filters=[{"field": "categoryjson.mitre.tactic.name", "values": values}])

    assert result.is_error
    assert "can't contain quotes or backslashes" in text(result)


def test_search_alerts_says_how_to_check_a_filter_that_the_api_refuses() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(400, text="internal detail")

    result = call(handler, "search_alerts", filters=[{"field": "nonsense", "values": ["x"]}])

    assert result.is_error
    assert "with get_alert" in text(result)
    assert "internal detail" not in text(result)
    assert "get_alert" not in text(call(handler, "search_composite_alerts"))


def test_get_alert_returns_the_alert() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/indexer/v1/search"
        body = json.loads(request.content)
        assert body["starttime"] == 0
        assert body["parameters"] == [{"columnName": "alert_id", "searchExpression": "eq", "searchValue": "1"}]
        return httpx.Response(200, json=[{"alert_id": "1"}])

    assert output(call(handler, "get_alert", alert_id="1")) == {"alert_id": "1"}


@pytest.mark.parametrize(
    ("alerts", "message"), [([], "No alert has the ID 1"), ([{}, {}], "More than 1 alert has the ID 1")]
)
def test_get_alert_needs_exactly_1_match(alerts: list[Any], message: str) -> None:
    result = call(lambda _: httpx.Response(200, json=alerts), "get_alert", alert_id="1")

    assert result.is_error
    assert message in text(result)


def test_get_raw_alert_returns_the_payload_without_internal_ids() -> None:
    raw = {"id": 7, "subscriber_id": 32, "vendor": "V", "product": "P", "json": {"severity_id": 4}}

    result = output(call(lambda _: httpx.Response(200, json=raw), "get_raw_alert", alert_id="1"))

    assert result == {"alert_id": "1", "vendor": "V", "product": "P", "payload": {"severity_id": 4}}


def test_get_raw_alert_reports_a_missing_alert() -> None:
    result = call(lambda _: httpx.Response(200), "get_raw_alert", alert_id="1")

    assert result.is_error
    assert "No raw alert is stored for the ID 1" in text(result)


def test_an_alert_id_cannot_change_the_path() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.raw_path == b"/raw/v1/alerts/..%2F..%2Fiam%3Fa%3D1%23%25"
        return httpx.Response(200, json={"json": {}})

    output(call(handler, "get_raw_alert", alert_id="../../iam?a=1#%"))


@pytest.mark.parametrize("alert_id", [".", ".."])
def test_an_alert_id_cannot_be_a_dot_segment(alert_id: str) -> None:
    result = call(no_call, "get_raw_alert", alert_id=alert_id)

    assert result.is_error
    assert "not a valid ID" in text(result)
