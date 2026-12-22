import json
from typing import Any

import httpx
import pytest
from support import Handler, call, list_tools, no_call, output, text

STORES = [
    {
        "id": "store-1",
        "slug": "edr",
        "name": "EDR",
        "type": "example-edr",
        "enabled": True,
        "baseUrl": "https://internal.example",
        "credentialRef": "secret-name",
        "datasources": [
            {"id": "source-1", "slug": "events", "name": "Events", "ocsfClassUid": 1007, "timeField": "time"},
            {"id": "source-2", "slug": "off", "enabled": False},
        ],
    },
    {
        "id": "store-2",
        "slug": "lookup",
        "type": "artifact-reputation-lookup",
        "enabled": True,
        "datasources": [{"id": "source-3", "slug": "ip"}],
    },
    {"id": "store-3", "slug": "disabled", "enabled": False, "datasources": [{"id": "source-4", "slug": "x"}]},
]
FIELDS = [
    {"name": "user.name", "type": "keyword", "label": "user.name", "description": "Who"},
    {"name": "srcUser", "type": "keyword"},
    {"name": "time", "type": "date"},
]


def catalog(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/federated-search/datastores":
        return httpx.Response(200, json=STORES)
    assert request.url.path == "/federated-search/datastores/store-1/fields"
    assert dict(request.url.params) == {"datasourceId": "source-1"}
    return httpx.Response(200, json=FIELDS)


def search_api(result: dict[str, Any], bodies: list[dict[str, Any]] | None = None, status: int = 200) -> Handler:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return catalog(request)
        assert (request.method, request.url.path) == ("POST", "/federated-search/search")
        if bodies is not None:
            bodies.append(json.loads(request.content))
        return httpx.Response(status, json=result)

    return handler


def test_list_data_sources_leaves_out_settings_and_external_sources() -> None:
    assert output(call(catalog, "list_data_sources")) == {
        "total": 1,
        "sources": [
            {
                "name": "edr.events",
                "label": "Events",
                "store": "EDR",
                "store_type": "example-edr",
                "ocsf_class": 1007,
                "telemetry": [],
                "has_time": True,
            },
        ],
    }


def test_list_data_source_fields() -> None:
    result = output(call(catalog, "list_data_source_fields", source="edr.events", contains="USER", limit=1))

    assert result == {"total": 2, "fields": [{"name": "user.name", "type": "keyword", "description": "Who"}]}


@pytest.mark.parametrize("source", ["edr.nothing", "edr.off", "disabled.x", "lookup.ip"])
def test_list_data_source_fields_needs_a_known_source(source: str) -> None:
    result = call(catalog, "list_data_source_fields", source=source)

    assert result.is_error
    assert f"No data source has the name {source}" in text(result)


def test_list_data_source_values_counts_them() -> None:
    bodies: list[dict[str, Any]] = []
    api = search_api({"coverageStatus": "ok", "rows": [{"user.name": "ana", "count": 2}]}, bodies)
    result = output(call(api, "list_data_source_values", source="edr.events", field="user.name", limit=5))

    assert bodies[0]["query"] == "from edr.events | stats count by user.name | sort -count | head 5"
    assert result == {"values": [{"value": "ana", "count": 2}]}


@pytest.mark.parametrize(
    "arguments",
    [
        {"source": "edr.events", "field": "user | head 1"},
        {"source": "edr.events, lookup.ip", "field": "user"},
        {"source": "edr", "field": "user"},
    ],
)
def test_list_data_source_values_takes_only_names(arguments: dict[str, str]) -> None:
    assert call(no_call, "list_data_source_values", **arguments).is_error


def test_search_data_sources() -> None:
    bodies: list[dict[str, Any]] = []
    response = {
        "coverageStatus": "partial",
        "columns": ["time", "user.name"],
        "rows": [{"time": "2026-12-01T00:00:00Z", "user.name": None}],
        "nextCursor": "v1.next",
        "warnings": ["1 source failed"],
        "stores": [
            {"name": "EDR", "datasourceName": "Events", "status": "ok", "rowCount": 1, "compiledQuery": "internal"},
            {"name": "SIEM", "datasourceName": "Logs", "status": "error", "error": "timed out"},
        ],
    }
    times = {"start_time": "2026-12-01T00:00:00Z", "end_time": "2026-12-02T00:00:00Z"}
    result = output(
        call(
            search_api(response, bodies), "search_data_sources", query=" from * err* ", cursor="v1.a", limit=5, **times
        )
    )

    assert bodies == [
        {
            "mode": "fsl",
            "query": "from * err*",
            "timeRange": {"from": "2026-12-01T00:00:00+00:00", "to": "2026-12-02T00:00:00+00:00"},
            "limit": 5,
            "includeStoreRows": False,
            "cursor": "v1.a",
        }
    ]
    assert result == {
        "coverage": "partial",
        "rows": [{"time": "2026-12-01T00:00:00Z"}],
        "next_cursor": "v1.next",
        "sources": [
            {"source": "Events", "store": "EDR", "status": "ok", "row_count": 1},
            {"source": "Logs", "store": "SIEM", "status": "error", "row_count": None, "error": "timed out"},
        ],
        "warnings": ["1 source failed"],
    }


@pytest.mark.parametrize(
    ("status", "response", "message"),
    [
        (400, {"message": "'where' must come before 'stats'"}, "'where' must come before 'stats'"),
        (400, {"unknown": "internal detail"}, "could not process"),
        (500, {"message": "internal detail"}, "HTTP 500"),
        # Without an error, these would look as if nothing matched.
        (200, {"coverageStatus": "none", "rows": [], "warnings": ["All stores failed"]}, "All stores failed"),
        (202, {"queryId": "1", "status": "queued"}, "in a queue"),
    ],
)
def test_search_data_sources_reports_a_failed_query(status: int, response: dict[str, Any], message: str) -> None:
    result = call(search_api(response, status=status), "search_data_sources", query="from edr.events *")

    assert result.is_error
    assert message in text(result)
    assert "internal detail" not in text(result)


def test_search_data_sources_explains_the_query_language() -> None:
    [tool] = [tool for tool in list_tools() if tool.name == "search_data_sources"]

    assert "## Search terms" in (tool.description or "")
    # A search by class leaves out events without a warning, such as failed Windows logons.
    assert "from class:" not in (tool.description or "")


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("search_data_sources", {"query": 'from lookup.ip ip = "203.0.113.7"'}),
        ("search_data_sources", {"query": "from edr.events,lookup.ip *"}),
        ("list_data_source_values", {"source": "lookup.ip", "field": "ip"}),
    ],
)
def test_external_sources_are_never_searched(tool: str, arguments: dict[str, str]) -> None:
    result = call(catalog, tool, **arguments)  # The catalog fails the test on any other request.

    assert result.is_error
    assert "lookup.ip sends data to outside services" in text(result)


@pytest.mark.parametrize(
    "change",
    [
        {"nextCursor": 2},
        {"stores": ["text"]},
        {"stores": [{"datasourceName": 1}]},
        {"stores": [{"rowCount": "many"}]},
        {"stores": [{"error": {"code": 1}}]},
    ],
)
def test_search_data_sources_reports_an_unexpected_type(change: dict[str, Any]) -> None:
    api = search_api({"coverageStatus": "ok", "rows": [], **change})

    result = call(api, "search_data_sources", query="from edr.events *")

    assert result.is_error
    assert "unexpected response" in text(result)


@pytest.mark.parametrize(
    "sources",
    [
        ["text"],
        [{"id": "1", "slug": "events", "ocsfClassUid": "process"}],
        [{"id": "1", "slug": "events", "features": "process"}],
        [{"id": "1", "slug": "events", "features": [1]}],
        [{"id": "1", "slug": "events", "name": 1}],
    ],
)
def test_list_data_sources_reports_an_unexpected_type(sources: list[Any]) -> None:
    stores = [{**STORES[0], "datasources": sources}]

    result = call(lambda _: httpx.Response(200, json=stores), "list_data_sources")

    assert result.is_error
    assert "unexpected response" in text(result)
