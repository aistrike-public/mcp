from typing import Any

import httpx
import pytest
from support import Handler, call, output, text

EVIDENCE_IDS = {"investigation_id": "inv", "evidence_call_id": "call"}


def analytics_api(data: Any, status: int = 200) -> Handler:
    return lambda _: httpx.Response(200, json={"status": status, "data": data})


def test_get_investigation_encodes_the_alert_id() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/analytics/v3/investigations/latest"
        assert dict(request.url.params) == {"alertId": "1&tenant=other"}
        return httpx.Response(200, json={"status": 200, "data": {"verdict": "Benign"}})

    assert output(call(handler, "get_investigation", alert_id="1&tenant=other")) == {"verdict": "Benign"}


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ({"status": 204, "data": None}, "No investigation exists"),
        ({"status": 200}, "unexpected response"),
        ({"status": 500, "data": {}, "message": "internal detail"}, "unexpected response"),
    ],
)
def test_get_investigation_needs_an_investigation(body: dict[str, Any], message: str) -> None:
    result = call(lambda _: httpx.Response(200, json=body), "get_investigation", alert_id="1")

    assert result.is_error
    assert message in text(result)
    assert "internal detail" not in text(result)


def test_get_investigation_steps() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/analytics/v3/investigations/steps"
        assert dict(request.url.params) == {"alertId": "1", "investigationId": "inv", "limit": "1", "offset": "0"}
        data = {"investigationId": "inv", "steps": [{"step_type": "alert_overview"}], "totalCount": 2, "hasMore": True}
        return httpx.Response(200, json={"status": 200, "data": data})

    result = output(call(handler, "get_investigation_steps", alert_id="1", investigation_id="inv", limit=1))

    assert result == {
        "investigation_id": "inv",
        "total": 2,
        "next_offset": 1,
        "steps": [{"step_type": "alert_overview", "evidence_references": []}],
    }


def test_get_investigation_steps_without_steps() -> None:
    result = output(call(analytics_api({}), "get_investigation_steps", alert_id="1", investigation_id="inv"))

    assert result == {"investigation_id": None, "total": None, "next_offset": None, "steps": []}


def test_get_investigation_steps_shortens_long_lists_of_evidence() -> None:
    evidence = {"evidence_call_id": "call", "investigation_id": "inv", "artifact": "a", "status": "results"}
    group = {"label": "Alerts", "evidence_count": 12, "evidences": [{**evidence, "purpose": "Long text"}] * 12}
    api = analytics_api({"steps": [{"evidence_references": [group]}]})

    [step] = output(call(api, "get_investigation_steps", alert_id="1", investigation_id="inv"))["steps"]

    assert step["evidence_references"] == [{"label": "Alerts", "evidence_count": 12, "evidences": [evidence] * 10}]


@pytest.mark.parametrize(
    ("page", "next_offset"),
    [
        # The API reports `hasMore: false` for the evidence of a single alert, even when there is more.
        ({"evidences": [{}, {}], "hasMore": False, "totalCount": 3}, 2),
        ({"evidences": [{}, {}], "hasMore": False, "totalCount": 2}, None),
        ({"evidences": [{}, {}], "hasMore": False}, 2),
        ({"evidences": [{}], "hasMore": False}, None),
        # A page for a grouped alert can hold fewer results than its limit and still not be the last.
        ({"evidences": [{}], "hasMore": True}, 2),
    ],
)
def test_list_evidence_finds_the_next_page(page: dict[str, Any], next_offset: int | None) -> None:
    result = output(call(analytics_api(page), "list_evidence", alert_id="1", investigation_id="inv", limit=2))

    assert result == {"total": page.get("totalCount"), "next_offset": next_offset, "evidence": page["evidences"]}


def test_get_evidence_returns_the_query_and_its_results() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/analytics/v3/investigations/evidences"
        assert dict(request.url.params) == {
            "investigationId": "inv",
            "evidenceCallId": "call",
            "limit": "2",
            "offset": "5",  # The API counts the query as the first result.
        }
        data = {"display_name": "Related alerts", "request": {"q": 1}, "response": [{"n": 1}], "hasMore": True}
        return httpx.Response(200, json={"status": 200, "data": data})

    assert output(call(handler, "get_evidence", **EVIDENCE_IDS, limit=2, offset=4)) == {
        "name": "Related alerts",
        "purpose": None,
        "status": None,
        "request": {"q": 1},
        "results": [{"n": 1}],
        "next_offset": 6,
    }


@pytest.mark.parametrize("limit", [1, 2, 3])
def test_get_evidence_pages_through_all_results(limit: int) -> None:
    rows: list[dict[str, Any]] = [{"request": "query"}, *({"n": n} for n in range(5))]

    def handler(request: httpx.Request) -> httpx.Response:
        start, size = int(request.url.params["offset"]), int(request.url.params["limit"])
        found = rows[start : start + size]
        data = {
            "request": next((row["request"] for row in found if "request" in row), None),
            "response": [row for row in found if "request" not in row],
            "hasMore": len(found) >= size,
        }
        return httpx.Response(200, json={"status": 200, "data": data})

    pages = [output(call(handler, "get_evidence", **EVIDENCE_IDS, limit=limit))]
    while (offset := pages[-1]["next_offset"]) is not None:
        pages.append(output(call(handler, "get_evidence", **EVIDENCE_IDS, limit=limit, offset=offset)))

    assert pages[0]["request"] == "query"
    assert len(pages[0]["results"]) == limit
    assert [result for page in pages for result in page["results"]] == rows[1:]


def test_get_evidence_reports_missing_evidence() -> None:
    result = call(analytics_api({"request": None, "response": [], "hasMore": False}), "get_evidence", **EVIDENCE_IDS)

    assert result.is_error
    assert "no evidence with the ID call" in text(result)


@pytest.mark.parametrize(
    ("tool", "data"),
    [
        ("get_investigation_steps", {"investigationId": 1}),
        ("get_investigation_steps", {"totalCount": "2"}),
        ("get_investigation_steps", {"steps": [{"evidence_references": "text"}]}),
        ("get_investigation_steps", {"steps": [{"evidence_references": ["text"]}]}),
        ("get_investigation_steps", {"steps": [{"evidence_references": [{"evidences": ["text"]}]}]}),
        ("list_evidence", {"evidences": ["text"]}),
        ("list_evidence", {"evidences": [], "totalCount": "2"}),
        ("get_evidence", {"response": [1], "display_name": 1}),
        ("get_evidence", {"response": [1], "purpose": ["a"]}),
        ("get_evidence", {"response": [1], "status": 200}),
    ],
)
def test_investigation_tools_report_an_unexpected_type(tool: str, data: dict[str, Any]) -> None:
    arguments = EVIDENCE_IDS if tool == "get_evidence" else {"alert_id": "1", "investigation_id": "inv"}

    result = call(analytics_api(data), tool, **arguments)

    assert result.is_error
    assert "unexpected response" in text(result)
