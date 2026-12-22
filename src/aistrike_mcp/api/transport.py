"""Sends requests to AiStrike. Every rule about credentials, limits, and errors is here."""

import asyncio
import json
import logging
from collections.abc import Mapping
from importlib.metadata import version
from typing import Any
from urllib.parse import quote

import httpx

from aistrike_mcp.api.endpoints import Endpoint
from aistrike_mcp.config import Login, Settings
from aistrike_mcp.errors import AiStrikeError
from aistrike_mcp.models.common import Json

type Params = dict[str, str | int]

MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_USER_AGENT = f"aistrike-mcp/{version('aistrike-mcp')}"  # Tells AiStrike which requests come from this server.
_REQUEST_SECONDS = 90  # For the whole request. The httpx timeout only limits the wait for each chunk.
_MAX_REASON_CHARACTERS = 500

_ERRORS = {
    400: "AiStrike could not process these arguments.",
    401: "AiStrike rejected the access token or API key: it is invalid or expired, or it covers several tenants and "
    "none is set.",
    403: "AiStrike denied access: this user may not read this data or this tenant.",
    404: "AiStrike has no such endpoint. Check the API URL.",
    429: "AiStrike is limiting requests. Try again later.",
}
_EXPLAINED_STATUSES = (400, 404)
_LOGIN_REJECTED = (
    "AiStrike rejected the username and password. Correct them, then restart the server. An account that signs in "
    "through SSO needs an API key instead."
)

_LOGGER = logging.getLogger(__name__)


class ApiTransport:
    """Calls the endpoints with a bearer token: one that it gets for the login, or else the API key."""

    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._base_url = settings.api_url
        self._headers = {
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
        }
        self._tenant = settings.tenant
        self._login = settings.login
        self._api_key = settings.api_key
        self._access_token: str | None = None
        self._token_lock = asyncio.Lock()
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
        token = await self._get_token()
        status, content = await self._send(method, url, token=token, params=params, body=body)
        if status == 401 and (new_token := await self._get_token(rejected=token)) != token:
            status, content = await self._send(method, url, token=new_token, params=params, body=body)
        if not httpx.codes.is_success(status):
            raise _failure(status, content, errors or {}, explains_errors)
        return _parse(content)

    async def _get_token(self, rejected: str | None = None) -> str:
        """The token for a request. `rejected` is one that just failed, which a new login replaces."""
        async with self._token_lock:  # Requests that run at the same time share 1 login.
            if self._login and self._access_token in (None, rejected):
                self._access_token = await self._log_in(self._login)
                if self._access_token is None:
                    self._login = None  # AiStrike locks an account after 5 failures, so never send the password again.
                    if self._api_key:
                        _LOGGER.warning("AiStrike rejected the username and password, so using the API key.")
            token = self._access_token or self._api_key
            if token is None:
                raise AiStrikeError(_LOGIN_REJECTED)
            return token

    async def _log_in(self, login: Login) -> str | None:
        """Exchange the login for an access token. `None` means that AiStrike rejected it."""
        method, url = Endpoint.LOGIN.value
        status, content = await self._send(method, url, body={"userName": login.username, "password": login.password})
        if status in (400, 401):
            return None
        if not httpx.codes.is_success(status):
            raise _failure(status, content, {}, explains_errors=False)
        token = expect(_parse(content), dict).get("accessToken")
        if not token:
            raise unexpected_response()
        return expect(token, str)

    async def _send(
        self, method: str, url: str, *, token: str | None = None, params: Params | None = None, body: Json | None = None
    ) -> tuple[int, bytes]:
        """Send 1 request, and return its status and content."""
        headers = dict(self._headers)
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
            if self._tenant is not None:
                headers["X-Requested-Tenant"] = self._tenant
        try:
            async with (
                asyncio.timeout(_REQUEST_SECONDS),
                httpx.AsyncClient(
                    base_url=self._base_url,
                    headers=headers,
                    timeout=_REQUEST_SECONDS,
                    trust_env=httpx.URL(self._base_url).scheme == "https",  # Over http, a proxy could read secrets.
                    follow_redirects=False,  # A redirect could send secrets to another host.
                    transport=self._transport,
                ) as http,
                http.stream(method, url, params=params, json=body) as response,
            ):
                return response.status_code, await _read(response)
        except (httpx.HTTPError, TimeoutError) as error:
            raise AiStrikeError(f"Could not reach AiStrike ({type(error).__name__}).") from error


def unexpected_response() -> AiStrikeError:
    return AiStrikeError("AiStrike sent an unexpected response. Check the API URL.")


def expect[T](value: object, expected: type[T] | tuple[type[T], ...]) -> T:
    if not isinstance(value, expected):
        raise unexpected_response()
    return value


def expect_optional[T](value: object, expected: type[T] | tuple[type[T], ...]) -> T | None:
    return None if value is None else expect(value, expected)


def expect_objects(value: object) -> list[Json]:
    """The objects in a list, which can be missing."""
    return [expect(item, dict) for item in expect(value or [], list)]


def _parse(content: bytes) -> Any:
    if not content:
        return None
    try:
        return json.loads(content)
    except ValueError:
        raise unexpected_response() from None


def _failure(status: int, content: bytes, errors: Mapping[int, str], explains_errors: bool) -> AiStrikeError:
    if explains_errors and status in _EXPLAINED_STATUSES:
        try:
            reason = json.loads(content).get("message")
        except ValueError, AttributeError:
            reason = None
        if isinstance(reason, str) and reason:
            return AiStrikeError(f"AiStrike refused the request: {reason[:_MAX_REASON_CHARACTERS]}")
    message = {**_ERRORS, **errors}.get(status)
    return AiStrikeError(message or f"AiStrike answered with HTTP {status}.")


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
