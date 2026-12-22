import asyncio
from importlib.metadata import version
from typing import Any

import httpx
import pytest
from support import call, output, text

from aistrike_mcp import Settings
from aistrike_mcp.api.endpoints import Endpoint
from aistrike_mcp.api.transport import ApiTransport


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx.Response(302, headers={"Location": "https://evil.example"}), "HTTP 302"),
        (httpx.Response(400, json={"message": "internal detail"}), "could not process"),
        (httpx.Response(401, text="internal detail"), "invalid or expired"),
        (httpx.Response(403, text="internal detail"), "denied access"),
        (httpx.Response(404, json={"message": "internal detail"}), "Check the API URL"),
        (httpx.Response(429, text="internal detail"), "Try again later"),
        (httpx.Response(500, text="internal detail"), "HTTP 500"),
        (httpx.Response(200, text="<html>internal detail"), "unexpected response"),
        (httpx.Response(200, json={"error": "internal detail"}), "unexpected response"),
    ],
)
def test_api_failures_are_tool_errors_without_internal_detail(response: httpx.Response, message: str) -> None:
    result = call(lambda _: response, "get_alert", alert_id="1")

    assert result.is_error
    assert message in text(result)
    assert "internal detail" not in text(result)
    assert "secret-key" not in text(result)


def test_an_unreachable_api_is_a_tool_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("internal detail", request=request)

    result = call(handler, "search_alerts")

    assert result.is_error
    assert "Could not reach AiStrike (ConnectError)" in text(result)
    assert "internal detail" not in text(result)


def test_a_response_that_is_too_large_is_a_tool_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("aistrike_mcp.api.transport.MAX_RESPONSE_BYTES", 10)

    result = call(lambda _: httpx.Response(200, json=[{"alert_id": "1"}]), "get_alert", alert_id="1")

    assert result.is_error
    assert "too large" in text(result)


def test_requests_say_that_they_come_from_this_server() -> None:
    agents: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        agents.append(request.headers["User-Agent"])
        return httpx.Response(200, json=[{"alert_id": "1"}])

    output(call(handler, "get_alert", alert_id="1"))

    assert agents == [f"aistrike-mcp/{version('aistrike-mcp')}"]


@pytest.mark.parametrize(("url", "uses_proxy"), [("http://localhost:8080", False), ("HTTPS://api.example.com", True)])
def test_the_api_key_does_not_go_to_a_proxy_over_http(
    url: str, uses_proxy: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    options: dict[str, Any] = {}
    client = httpx.AsyncClient

    def create(**arguments: Any) -> httpx.AsyncClient:
        options.update(arguments)
        return client(**arguments)

    monkeypatch.setattr(httpx, "AsyncClient", create)
    api = ApiTransport(Settings(url, "secret-key"), httpx.MockTransport(lambda _: httpx.Response(200, json=[])))
    asyncio.run(api.call(Endpoint.DATA_STORES))

    assert options["trust_env"] is uses_proxy
