import json
from typing import Any

import httpx
import pytest
from support import Handler, call, no_call, output, text

COMPOSITE = {
    "uniqueid": "c-1",
    "id": 7,
    "name": "Attack chain",
    "count": 3,
    "entity": None,
    "vulnerabilities": [],
    "subscriber": "acme",
    "__status": "Open",
    "__verdict": "Open",
    "lastUpdatedOn": 1_796_126_400_500,
}
SUMMARY = {
    "composite_alert_id": "c-1",
    "number": 7,
    "name": "Attack chain",
    "alert_count": 3,
    "status": "Open",
    "updated_at": "2026-12-01T12:00:00.500000+00:00",
}


def composite_api(found: list[dict[str, Any]], total: int = 1, bodies: list[dict[str, Any]] | None = None) -> Handler:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            assert request.url.path == "/composite-alerts/v1/compositePartAlert/7"
            return httpx.Response(200, json={"data": [{"alert_id": "1", "raw": "left out"}]})
        assert request.url.path == "/composite-alerts/v1/search"
        if bodies is not None:
            bodies.append(json.loads(request.content))
        return httpx.Response(200, json={"response": found, "count": total})

    return handler


def test_search_composite_alerts_sends_the_filters() -> None:
    bodies: list[dict[str, Any]] = []
    call(
        composite_api([], 0, bodies),
        "search_composite_alerts",
        text="web-1",
        alert_id="1",
        severities=["Critical"],
        priorities=["High", "Medium"],
        statuses=["Open"],
        hours=1,
        limit=5,
        offset=10,
    )

    [body] = bodies
    assert body["textQuery"] == "web-1"
    assert body["endtime"] - body["starttime"] == 60 * 60 * 1000
    assert (body["sortcol"], body["sortorder"]) == ("lastUpdatedOn", "desc")
    assert (body["limit"], body["offset"]) == (5, 10)
    assert {parameter["columnName"]: parameter["searchMultiValues"] for parameter in body["parameters"]} == {
        "alert_id": ["1"],
        "alert_severity": ["Critical"],
        "priority": ["High", "Medium"],
        "__status": ["Open"],
    }


@pytest.mark.parametrize(
    ("condition", "parameter"),
    [
        (
            {"field": "kind", "values": ["MITRE"]},
            {"columnName": "alert_kind", "searchExpression": "eq", "searchMultiValues": ["MITRE"]},
        ),
        # The API compares the count as a number, and matches nothing with text.
        (
            {"field": "alert_count", "operator": "gte", "values": ["3"]},
            {"columnName": "total_alert_count", "searchExpression": "gte", "searchValue": 3},
        ),
        # The API reads the value as a pattern.
        (
            {"field": "name", "operator": "contains", "values": ["a.b|(c"]},
            {"columnName": "name", "searchExpression": "incl", "searchValue": r"(?i:a\.b\|\(c)"},
        ),
        (
            {"field": "name", "operator": "starts_with", "values": ["a.b"]},
            {"columnName": "name", "searchExpression": "sw", "searchValue": "a.b"},
        ),
    ],
)
def test_search_composite_alerts_filters_by_field(condition: dict[str, Any], parameter: dict[str, Any]) -> None:
    bodies: list[dict[str, Any]] = []
    output(call(composite_api([], 0, bodies), "search_composite_alerts", filters=[condition]))

    assert bodies[0]["parameters"] == [parameter]


@pytest.mark.parametrize(
    "arguments",
    [
        {"text": "a" * 201},
        {"filters": [{"field": "tenant", "values": ["other"]}]},
        {"filters": [{"field": "alert_count", "values": ["many"]}]},
        {"filters": [{"field": "alert_count", "operator": "contains", "values": ["3"]}]},
        {"filters": [{"field": "name", "operator": "gt", "values": ["a"]}]},
        {"filters": [{"field": "account_id", "operator": "contains", "values": ["1"]}]},
        {"filters": [{"field": "name", "operator": "contains", "values": ["a", "b"]}]},
        {"filters": [{"field": "name", "values": ["a"]}, {"field": "name", "values": ["b"]}]},
    ],
)
def test_search_composite_alerts_rejects_bad_arguments_before_any_request(arguments: dict[str, Any]) -> None:
    assert call(no_call, "search_composite_alerts", **arguments).is_error


def test_search_composite_alerts_returns_summaries() -> None:
    closed = {"uniqueid": "c-2", "__status": "Closed", "__verdict": "False Positive"}
    result = output(call(composite_api([COMPOSITE, closed], 3), "search_composite_alerts", limit=2))

    assert (result["total"], result["next_offset"]) == (3, 2)
    assert result["composite_alerts"] == [
        SUMMARY,
        {"composite_alert_id": "c-2", "status": "Closed", "closure_reason": "False Positive"},
    ]


@pytest.mark.parametrize(("offset", "next_offset"), [(0, 2), (2, None)])
def test_get_composite_alert_returns_it_with_its_alerts(offset: int, next_offset: int | None) -> None:
    bodies: list[dict[str, Any]] = []
    result = output(
        call(
            composite_api([COMPOSITE], 1, bodies),
            "get_composite_alert",
            composite_alert_id="c-1",
            limit=2,
            offset=offset,
        )
    )

    assert bodies[0]["starttime"] == 0
    assert bodies[0]["limit"] == 2  # Enough to notice that another tenant has the same ID.
    assert bodies[0]["parameters"] == [{"columnName": "uniqueid", "searchExpression": "eq", "searchValue": "c-1"}]
    assert result == {
        "composite_alert": SUMMARY,
        "alerts": [{"alert_id": "1", "status": "Open"}],
        "next_offset": next_offset,
    }


def test_get_composite_alert_reports_a_missing_one() -> None:
    result = call(composite_api([], 0), "get_composite_alert", composite_alert_id="7")

    assert result.is_error
    assert "No composite alert has the composite_alert_id 7" in text(result)


def test_get_composite_alert_never_guesses_between_tenants() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/composite-alerts/v1/search"  # It must not get the alerts of either one.
        found = [{**COMPOSITE, "tenant": "acme"}, {**COMPOSITE, "id": 8, "tenant": "other"}]
        return httpx.Response(200, json={"response": found, "count": 2})

    result = call(handler, "get_composite_alert", composite_alert_id="c-1")

    assert result.is_error
    assert "More than 1 composite alert has the composite_alert_id c-1. Set a tenant" in text(result)
