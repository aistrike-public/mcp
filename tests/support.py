"""Calls the tools through an MCP client, against a fake AiStrike API."""

import asyncio
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from mcp import Client
from mcp.types import CallToolResult, TextContent, Tool

from aistrike_mcp import AiStrikeClient, Settings, create_server

type Handler = Callable[[httpx.Request], httpx.Response]


def call(handler: Handler, tool: str, **arguments: Any) -> CallToolResult:
    api = AiStrikeClient(Settings("https://api.example.com", "secret-key", "acme"), httpx.MockTransport(handler))

    async def run() -> CallToolResult:
        async with Client(create_server(lambda: api)) as client:
            return await client.call_tool(tool, arguments)

    return asyncio.run(run())


def text(result: CallToolResult) -> str:
    [content] = result.content
    assert isinstance(content, TextContent)
    return content.text


def output(result: CallToolResult) -> dict[str, Any]:
    assert not result.is_error, text(result)
    assert isinstance(result.structured_content, dict)
    return result.structured_content


def no_call(_: httpx.Request) -> httpx.Response:
    pytest.fail("no request expected")


def list_tools() -> list[Tool]:
    async def run() -> list[Tool]:
        async with Client(create_server(lambda: pytest.fail("no call expected"))) as client:
            return (await client.list_tools()).tools

    return asyncio.run(run())
