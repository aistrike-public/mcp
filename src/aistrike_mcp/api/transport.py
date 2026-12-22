"""Sends requests to AiStrike. Every rule about credentials, limits, and errors is here."""

import asyncio
import json
from collections.abc import Mapping
from importlib.metadata import version
from typing import Any
from urllib.parse import quote

import httpx

from aistrike_mcp.api.endpoints import Endpoint
from aistrike_mcp.config import Settings
from aistrike_mcp.errors import AiStrikeError
from aistrike_mcp.models.common import Json

type Params = dict[str, str | int]

MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_USER_AGENT = f"aistrike-mcp/{version('aistrike-mcp')}"  # Tells AiStrike which requests come from this server.
_REQUEST_SECONDS = 90  # For the whole request. The httpx timeout only limits the wait for each chunk.
_MAX_REASON_CHARACTERS = 500

_ERRORS = {
    400: "AiStrike could not process these arguments.",
    401: "AiStrike rejected the API key: it is invalid or expired, or it covers several tenants and none is set.",
    403: "AiStrike denied access: the API key may not read this data or this tenant.",
    404: "AiStrike has no such endpoint. Check the API URL.",
    429: "AiStrike is limiting requests. Try again later.",
}
_EXPLAINED_STATUSES = (400, 404)


class ApiTransport:
    """Calls the endpoints with an API key, which it sends as a bearer token."""

    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._base_url = settings.api_url
        self._headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {settings.api_key}",
            "User-Agent": _USER_AGENT,
        }
        if settings.tenant is not None:
            self._headers["X-Requested-Tenant"] = settings.tenant
        self._transport = transport

    async def call(
        self,
        endpoint: Endpoint,
        *,
        path: Mapping[str, str] | None = None,
        params: Params | None = None,
        body: Json | None = None,
        errors: Mapping[int, str] | None = None,
        explains_errors: bool = False,
    ) -> Any:
        """Call an endpoint and parse its JSON. An empty response is `None`.

        `errors` says what an HTTP status means for this call. Set `explains_errors` only for an endpoint that writes
        its error messages for the caller: those of the others can contain internal detail, so they are never shown.
        """
        method, template = endpoint.value
        url = template.format_map({name: _path_segment(value) for name, value in (path or {}).items()})
        try:
            async with (
                asyncio.timeout(_REQUEST_SECONDS),
                httpx.AsyncClient(
                    base_url=self._base_url,
                    headers=self._headers,
                    timeout=_REQUEST_SECONDS,
                    trust_env=httpx.URL(self._base_url).scheme == "https",  # Over http, a proxy could read the key.
                    follow_redirects=False,  # A redirect could send the API key to another host.
                    transport=self._transport,
                ) as http,
                http.stream(method, url, params=params, json=body) as response,
            ):
                if not response.is_success:
                    raise await _failure(response, errors or {}, explains_errors)
                content = await _read(response)
        except (httpx.HTTPError, TimeoutError) as error:
            raise AiStrikeError(f"Could not reach AiStrike ({type(error).__name__}).") from error
        if not content:
            return None
        try:
            return json.loads(content)
        except ValueError:
            raise unexpected_response() from None


def unexpected_response() -> AiStrikeError:
    return AiStrikeError("AiStrike sent an unexpected response. Check the API URL.")


def expect[T](value: object, expected: type[T]) -> T:
    if not isinstance(value, expected):
        raise unexpected_response()
    return value


async def _failure(response: httpx.Response, errors: Mapping[int, str], explains_errors: bool) -> AiStrikeError:
    if explains_errors and response.status_code in _EXPLAINED_STATUSES:
        try:
            reason = json.loads(await _read(response)).get("message")
        except ValueError, AttributeError:
            reason = None
        if isinstance(reason, str) and reason:
            return AiStrikeError(f"AiStrike refused the request: {reason[:_MAX_REASON_CHARACTERS]}")
    message = {**_ERRORS, **errors}.get(response.status_code)
    return AiStrikeError(message or f"AiStrike answered with HTTP {response.status_code}.")


async def _read(response: httpx.Response) -> bytes:
    content = bytearray()
    async for chunk in response.aiter_bytes():
        content += chunk
        if len(content) > MAX_RESPONSE_BYTES:
            raise AiStrikeError("The response from AiStrike is too large. Ask for fewer results.")
    return bytes(content)


def _path_segment(value: str) -> str:
    if value in (".", ".."):  # Percent-encoding leaves these as they are, and they would change the path.
        raise AiStrikeError(f"{value} is not a valid ID.")
    return quote(value, safe="")
