import httpx
import pytest
from support import Handler, call, no_call, output, text


def values_api(path: str, column: str, searchtext: str | None) -> Handler:
    def handler(request: httpx.Request) -> httpx.Response:
        params = request.url.params
        assert (request.method, request.url.path) == ("GET", path)
        assert (params["column"], params.get("searchtext")) == (column, searchtext)
        assert int(params["endTime"]) - int(params["startTime"]) == 60 * 60 * 1000
        return httpx.Response(200, json=[{"filters": "a"}, {"filters": "b"}])

    return handler


def test_list_filter_values_of_alerts() -> None:
    # The API reads `_` as a wildcard.
    api = values_api("/indexer/v1/filters", "hostname", r"web\_1")
    result = output(call(api, "list_filter_values", field="hostname", contains="web_1", hours=1, limit=2))

    assert result == {"values": ["a", "b"], "next_offset": 2}


def test_list_filter_values_of_composite_alerts() -> None:
    api = values_api("/composite-alerts/v1/filters", "resource_id", "web_1")
    arguments = {"field": "entity", "alert_type": "composite_alert", "contains": "web_1", "hours": 1}

    assert output(call(api, "list_filter_values", **arguments)) == {"values": ["a", "b"], "next_offset": None}


@pytest.mark.parametrize("field", ["alert_count", "subscriber"])
def test_list_filter_values_knows_the_fields_of_composite_alerts(field: str) -> None:
    result = call(no_call, "list_filter_values", field=field, alert_type="composite_alert")

    assert result.is_error
    assert "name, entity, severity" in text(result)


def test_list_filter_values_takes_only_names() -> None:
    assert call(no_call, "list_filter_values", field="hostname; x").is_error


@pytest.mark.parametrize("status", [400, 500])
def test_list_filter_values_reports_an_unknown_field_without_internal_detail(status: int) -> None:
    result = call(lambda _: httpx.Response(status, text="internal detail"), "list_filter_values", field="nonsense")

    assert result.is_error
    assert "Check its name with get_alert" in text(result)
    assert "internal detail" not in text(result)


@pytest.mark.parametrize(
    "field",
    [
        "user",
        "Current_User",
        "SESSION_USER",
        "system_user",
        "current_role",
        "current_catalog",
        "current_schema",
        "current_date",
        "current_time",
        "current_timestamp",
        "localtime",
        "localtimestamp",
    ],
)
def test_list_filter_values_rejects_reserved_names(field: str) -> None:
    result = call(no_call, "list_filter_values", field=field)

    assert result.is_error
    assert "Alerts have no field" in text(result)


@pytest.mark.parametrize("alert_type", ["alert", "composite_alert"])
def test_list_filter_values_leaves_out_missing_values_but_counts_them(alert_type: str) -> None:
    rows = [{"filters": None}, {"filters": "a"}, {}, {"filters": 0}]
    arguments = {"field": "name", "alert_type": alert_type, "limit": 4}

    result = output(call(lambda _: httpx.Response(200, json=rows), "list_filter_values", **arguments))

    assert result == {"values": ["a", "0"], "next_offset": 4}
