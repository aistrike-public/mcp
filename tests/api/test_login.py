import asyncio
import json
import logging

import httpx
import pytest

from aistrike_mcp import AiStrikeError, Login, Settings
from aistrike_mcp.api.endpoints import Endpoint
from aistrike_mcp.api.transport import ApiTransport


class FakeAiStrike:
    """An API that accepts 1 password, the access token that it issued last, and 1 API key."""

    def __init__(self) -> None:
        self.accepted = "right"
        self.logins = 0
        self.issued = ""
        self.used: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/auth/v1/login":
            self.logins += 1
            assert "Authorization" not in request.headers
            if json.loads(request.content) != {"userName": "ana", "password": self.accepted}:
                return httpx.Response(400, json={"message": "internal detail"})
            self.issued = f"token-{self.logins}"
            return httpx.Response(200, json={"accessToken": self.issued})
        used = request.headers["Authorization"].removeprefix("Bearer ")
        self.used.append(used)
        return httpx.Response(200, json=[]) if used in (self.issued, "valid-key") else httpx.Response(401)

    def client(self, password: str, api_key: str | None = None) -> ApiTransport:
        settings = Settings("https://api.example.com", api_key, "acme", Login("ana", password))
        return ApiTransport(settings, httpx.MockTransport(self))


def test_requests_share_1_login() -> None:
    api = FakeAiStrike()
    client = api.client("right", api_key="valid-key")

    async def run() -> None:
        await asyncio.gather(client.call(Endpoint.DATA_STORES), client.call(Endpoint.DATA_STORES))
        await client.call(Endpoint.DATA_STORES)

    asyncio.run(run())
    assert api.logins == 1
    assert api.used == ["token-1"] * 3


def test_a_token_that_stops_working_is_replaced_by_1_new_login() -> None:
    api = FakeAiStrike()
    client = api.client("right", api_key="valid-key")

    async def run() -> None:
        await client.call(Endpoint.DATA_STORES)
        api.issued = "revoked"
        results = await asyncio.gather(client.call(Endpoint.DATA_STORES), client.call(Endpoint.DATA_STORES))
        assert list(results) == [[], []]

    asyncio.run(run())
    assert api.logins == 2
    assert api.used[-1] == "token-2"
    assert "valid-key" not in api.used


def test_a_new_token_that_is_also_rejected_is_an_error() -> None:
    logins = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal logins
        if request.url.path == "/auth/v1/login":
            logins += 1
            return httpx.Response(200, json={"accessToken": f"token-{logins}"})
        return httpx.Response(401)

    settings = Settings("https://api.example.com", login=Login("ana", "right"))
    with pytest.raises(AiStrikeError, match="covers several tenants"):
        asyncio.run(ApiTransport(settings, httpx.MockTransport(handler)).call(Endpoint.DATA_STORES))
    assert logins == 2


def test_a_rejected_password_is_never_sent_again() -> None:
    api = FakeAiStrike()
    client = api.client("wrong")

    async def run() -> None:
        for _ in range(3):
            with pytest.raises(AiStrikeError, match="rejected the username and password") as error:
                await client.call(Endpoint.DATA_STORES)
            assert "internal detail" not in str(error.value)
            assert "wrong" not in str(error.value)

    asyncio.run(run())
    assert api.logins == 1
    assert api.used == []


def test_the_api_key_is_used_when_the_login_is_rejected(caplog: pytest.LogCaptureFixture) -> None:
    api = FakeAiStrike()
    client = api.client("wrong", api_key="valid-key")

    async def run() -> None:
        for _ in range(3):
            assert await client.call(Endpoint.DATA_STORES) == []

    with caplog.at_level(logging.WARNING):
        asyncio.run(run())
    assert api.logins == 1
    assert api.used == ["valid-key"] * 3
    assert "using the API key" in caplog.text
    assert "wrong" not in caplog.text
    assert "valid-key" not in caplog.text


def test_the_api_key_takes_over_when_the_password_changes() -> None:
    api = FakeAiStrike()
    client = api.client("right", api_key="valid-key")

    async def run() -> None:
        await client.call(Endpoint.DATA_STORES)
        api.issued, api.accepted = "revoked", "changed"
        assert await client.call(Endpoint.DATA_STORES) == []

    asyncio.run(run())
    assert api.logins == 2
    assert api.used == ["token-1", "token-1", "valid-key"]


@pytest.mark.parametrize("response", [httpx.Response(500), httpx.Response(429), httpx.Response(200, json={})])
def test_a_login_that_fails_for_another_reason_is_tried_again(response: httpx.Response) -> None:
    api = FakeAiStrike()
    failures = [response]

    def handler(request: httpx.Request) -> httpx.Response:
        return failures.pop() if failures else api(request)

    settings = Settings("https://api.example.com", "valid-key", login=Login("ana", "right"))
    client = ApiTransport(settings, httpx.MockTransport(handler))

    async def run() -> None:
        with pytest.raises(AiStrikeError):
            await client.call(Endpoint.DATA_STORES)
        assert await client.call(Endpoint.DATA_STORES) == []

    asyncio.run(run())
    assert api.used == ["token-1"]


def test_an_api_key_alone_never_logs_in() -> None:
    api = FakeAiStrike()
    client = ApiTransport(Settings("https://api.example.com", "expired-key"), httpx.MockTransport(api))

    with pytest.raises(AiStrikeError, match="invalid or expired"):
        asyncio.run(client.call(Endpoint.DATA_STORES))
    assert api.logins == 0
    assert api.used == ["expired-key"]
