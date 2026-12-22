"""The tools, called through an MCP client against a fake AiStrike API."""

import asyncio
import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from mcp import Client
from mcp.types import CallToolResult, TextContent, ToolAnnotations

from aistrike_mcp import AiStrikeClient, AiStrikeError, Login, create_server
from aistrike_mcp.server import main

type Handler = Callable[[httpx.Request], httpx.Response]


def call(handler: Handler, tool: str, **arguments: Any) -> CallToolResult:
    api = AiStrikeClient("https://api.example.com", "secret-token", "acme", httpx.MockTransport(handler))

    async def run() -> CallToolResult:
        async with Client(create_server(lambda: api)) as client:
            return await client.call_tool(tool, arguments)

    return asyncio.run(run())


def text(result: CallToolResult) -> str:
    [content] = result.content
    assert isinstance(content, TextContent)
    return content.text


def test_tools_are_read_only() -> None:
    async def run() -> dict[str, ToolAnnotations | None]:
        async with Client(create_server(lambda: pytest.fail("no call expected"))) as client:
            tools = (await client.list_tools()).tools
            return {tool.name: tool.annotations for tool in tools}

    read_only = ToolAnnotations(read_only_hint=True)
    assert asyncio.run(run()) == {
        "search_alerts": read_only,
        "get_alert": read_only,
        "get_investigation": read_only,
    }


def test_search_alerts_sends_the_filters_and_the_callers_identity() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=[{"alert_id": "1"}])

    result = call(handler, "search_alerts", severities=["High", "Critical"], hours=24, limit=5)

    assert result.structured_content == {"result": [{"alert_id": "1"}]}
    [request] = requests
    assert request.url.path == "/indexer/v1/search"
    assert request.headers["Authorization"] == "Bearer secret-token"
    assert request.headers["X-Requested-Tenant"] == "acme"
    body = json.loads(request.content)
    assert body["endtime"] - body["starttime"] == 24 * 60 * 60 * 1000
    assert body["limit"] == 5
    assert body["parameters"] == [
        {"columnName": "alert_severity", "searchExpression": "eq", "searchMultiValues": ["High", "Critical"]},
    ]


def test_a_window_of_0_hours_is_empty() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json=[])

    api = AiStrikeClient("https://api.example.com", "secret-token", None, httpx.MockTransport(handler))
    asyncio.run(api.search_alerts(hours=0))

    [body] = bodies
    assert body["starttime"] == body["endtime"]


def test_get_alert_returns_the_alert() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body["starttime"] == 0
        assert body["parameters"] == [{"columnName": "alert_id", "searchExpression": "eq", "searchValue": "1"}]
        return httpx.Response(200, json=[{"alert_id": "1"}])

    assert call(handler, "get_alert", alert_id="1").structured_content == {"alert_id": "1"}


@pytest.mark.parametrize(
    ("alerts", "message"), [([], "No alert has the ID 1"), ([{}, {}], "More than 1 alert has the ID 1")]
)
def test_get_alert_needs_exactly_1_match(alerts: list[Any], message: str) -> None:
    result = call(lambda _: httpx.Response(200, json=alerts), "get_alert", alert_id="1")

    assert result.is_error
    assert message in text(result)


def test_get_investigation_encodes_the_alert_id() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/analytics/v3/investigations/latest"
        assert request.url.params["alertId"] == "1&tenant=other"
        return httpx.Response(200, json={"status": 200, "data": {"verdict": "Benign"}})

    result = call(handler, "get_investigation", alert_id="1&tenant=other")

    assert result.structured_content == {"verdict": "Benign"}


@pytest.mark.parametrize(
    ("body", "message"),
    [({"status": 204, "data": None}, "No investigation exists"), ({"status": 200}, "unexpected response")],
)
def test_get_investigation_needs_an_investigation(body: dict[str, Any], message: str) -> None:
    result = call(lambda _: httpx.Response(200, json=body), "get_investigation", alert_id="1")

    assert result.is_error
    assert message in text(result)


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx.Response(401, text="internal detail"), "invalid or expired"),
        (httpx.Response(403, text="internal detail"), "denied access"),
        (httpx.Response(404, text="internal detail"), "Check the API URL"),
        (httpx.Response(500, text="internal detail"), "HTTP 500"),
        (httpx.Response(200, text="<html>internal detail"), "unexpected response"),
        (httpx.Response(200, json={"error": "internal detail"}), "unexpected response"),
    ],
)
def test_api_failures_are_tool_errors_without_internal_detail(response: httpx.Response, message: str) -> None:
    result = call(lambda _: response, "search_alerts")

    assert result.is_error
    assert message in text(result)
    assert "internal detail" not in text(result)


def test_an_unreachable_api_is_a_tool_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("internal detail", request=request)

    result = call(handler, "search_alerts")

    assert result.is_error
    assert "Could not reach AiStrike (ConnectError)" in text(result)


@pytest.mark.parametrize("url", ["http://api.example.com", "api.example.com"])
def test_the_token_is_only_sent_over_https(url: str) -> None:
    with pytest.raises(ValueError, match="https://"):
        AiStrikeClient(url, "secret-token")


@pytest.mark.parametrize("url", ["", "http://api.example.com", "https://host:port"])
def test_the_command_exits_with_the_setting_to_fix(url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AISTRIKE_API_URL", url)
    monkeypatch.setenv("AISTRIKE_TOKEN", "secret-token")

    with pytest.raises(SystemExit, match="AISTRIKE_API_URL"):
        main()


class FakeLogin:
    """An API that accepts 1 password and only the access token it issued last."""

    def __init__(self) -> None:
        self.logins = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/auth/v1/login":
            self.logins += 1
            assert "Authorization" not in request.headers
            if json.loads(request.content) != {"userName": "ana", "password": "right"}:
                return httpx.Response(400, json={"message": "internal detail"})
            return httpx.Response(200, json={"accessToken": f"token-{self.logins}"})
        valid = request.headers["Authorization"] == f"Bearer token-{self.logins}"
        return httpx.Response(200, json=[]) if valid else httpx.Response(401)

    def client(self, password: str) -> AiStrikeClient:
        return AiStrikeClient("https://api.example.com", Login("ana", password), None, httpx.MockTransport(self))


def test_a_login_is_exchanged_once_for_a_token() -> None:
    api = FakeLogin()
    client = api.client("right")

    async def run() -> None:
        await asyncio.gather(client.search_alerts(), client.search_alerts())
        await client.search_alerts()

    asyncio.run(run())
    assert api.logins == 1


def test_an_expired_token_is_replaced_by_a_new_login() -> None:
    api = FakeLogin()
    client = api.client("right")

    async def run() -> None:
        await client.search_alerts()
        api.logins += 1  # The token issued before is no longer valid.
        assert await client.search_alerts() == []

    asyncio.run(run())
    assert api.logins == 3


def test_a_rejected_password_is_never_sent_again() -> None:
    api = FakeLogin()
    client = api.client("wrong")

    async def run() -> None:
        for _ in range(3):
            with pytest.raises(AiStrikeError, match="rejected the login") as error:
                await client.search_alerts()
            assert "internal detail" not in str(error.value)

    asyncio.run(run())
    assert api.logins == 1


def test_the_password_is_not_in_the_repr() -> None:
    assert "right" not in repr(Login("ana", "right"))


@pytest.mark.parametrize("settings", [{}, {"AISTRIKE_USERNAME": "ana"}, {"AISTRIKE_PASSWORD": "right"}])
def test_the_command_needs_a_token_or_a_whole_login(settings: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("AISTRIKE_TOKEN", "AISTRIKE_USERNAME", "AISTRIKE_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    for name, value in {"AISTRIKE_API_URL": "https://api.example.com", **settings}.items():
        monkeypatch.setenv(name, value)

    with pytest.raises(SystemExit, match="AISTRIKE_USERNAME and AISTRIKE_PASSWORD or AISTRIKE_TOKEN"):
        main()
