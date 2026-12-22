"""A read-only client for the AiStrike API, acting as the user whose credentials it holds."""

import asyncio
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx
from mcp.server.mcpserver.exceptions import ToolError

type Json = dict[str, Any]

_ERRORS = {
    401: "AiStrike rejected the access token: it is invalid or expired, or it covers several tenants and none is set.",
    403: "AiStrike denied access: the token may not read this data or this tenant.",
    404: "AiStrike has no such endpoint. Check the API URL.",
    429: "AiStrike is limiting requests. Try again later.",
}
_LOGIN_REJECTED = (
    "AiStrike rejected the login. Check the username and password, then restart the server. "
    "An account that signs in through SSO needs an access token instead."
)
_UNEXPECTED = "AiStrike sent an unexpected response. Check the API URL."


class AiStrikeError(ToolError):
    """A failed API call, with a message that is safe to show to the model."""


@dataclass(frozen=True)
class Login:
    username: str
    password: str = field(repr=False)


class AiStrikeClient:
    """Calls the API with an access token, or with a login that it exchanges for access tokens as needed."""

    def __init__(
        self,
        base_url: str,
        credentials: str | Login,
        tenant: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        url = httpx.URL(base_url)
        if url.scheme != "https" and url.host not in ("localhost", "127.0.0.1"):
            raise ValueError("The AiStrike API URL must start with https://")
        self._base_url = url
        self._login = credentials if isinstance(credentials, Login) else None
        self._token = credentials if isinstance(credentials, str) else None
        self._token_lock = asyncio.Lock()
        self._login_rejected = False
        self._headers = {"X-Requested-Tenant": tenant} if tenant else {}
        self._transport = transport

    async def search_alerts(
        self, *, severities: Sequence[str] = (), hours: int | None = None, limit: int = 25
    ) -> list[Json]:
        filters = [_equals("alert_severity", searchMultiValues=list(severities))] if severities else []
        return await self._search(filters, limit=limit, hours=hours)

    async def get_alert(self, alert_id: str) -> Json:
        # IDs can repeat across tenants, so ask for 2 to tell a unique match from an ambiguous one.
        alerts = await self._search([_equals("alert_id", searchValue=alert_id)], limit=2)
        if not alerts:
            raise AiStrikeError(f"No alert has the ID {alert_id}.")
        if len(alerts) > 1:
            raise AiStrikeError(f"More than 1 alert has the ID {alert_id}. Set a tenant to choose between them.")
        return alerts[0]

    async def get_investigation(self, alert_id: str) -> Json:
        response = await self._request("GET", "/analytics/v3/investigations/latest", params={"alertId": alert_id})
        body = _decode(response, dict)
        if body.get("status") == 204:  # The API reports a missing investigation in the body of an HTTP 200.
            raise AiStrikeError(f"No investigation exists for the alert {alert_id}.")
        investigation = body.get("data")
        if not isinstance(investigation, dict):
            raise AiStrikeError(_UNEXPECTED)
        return investigation

    async def _search(self, filters: list[Json], *, limit: int, hours: int | None = None) -> list[Json]:
        now = int(time.time() * 1000)
        body = {
            "classification": "alerts",
            "parameters": filters,
            "starttime": now - hours * 3_600_000 if hours is not None else 0,
            "endtime": now,
            "limit": limit,
        }
        return _decode(await self._request("POST", "/indexer/v1/search", json=body), list)

    async def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        token = await self._get_token()
        response = await self._send(method, path, headers=self._authorize(token), **kwargs)
        if response.status_code == 401 and self._login:
            token = await self._get_token(expired=token)
            response = await self._send(method, path, headers=self._authorize(token), **kwargs)
        return response

    def _authorize(self, token: str) -> dict[str, str]:
        return {**self._headers, "Authorization": f"Bearer {token}"}

    async def _get_token(self, expired: str | None = None) -> str:
        async with self._token_lock:  # Calls that run at the same time share 1 login.
            if self._token is None or self._token == expired:
                self._token = await self._log_in()
            return self._token

    async def _log_in(self) -> str:
        # AiStrike locks an account after repeated failed logins, so never send a rejected password again.
        if self._login is None or self._login_rejected:
            raise AiStrikeError(_LOGIN_REJECTED)
        credentials = {"userName": self._login.username, "password": self._login.password}
        response = await self._send("POST", "/auth/v1/login", json=credentials)
        if response.status_code in (400, 401):
            self._login_rejected = True
            raise AiStrikeError(_LOGIN_REJECTED)
        token = _decode(response, dict).get("accessToken")
        if not isinstance(token, str) or not token:
            raise AiStrikeError(_UNEXPECTED)
        return token

    async def _send(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            async with httpx.AsyncClient(base_url=self._base_url, timeout=60, transport=self._transport) as http:
                return await http.request(method, path, **kwargs)
        except httpx.HTTPError as error:
            raise AiStrikeError(f"Could not reach AiStrike ({type(error).__name__}).") from error


def _decode[T](response: httpx.Response, expected: type[T]) -> T:
    if not response.is_success:
        message = _ERRORS.get(response.status_code, f"AiStrike answered with HTTP {response.status_code}.")
        raise AiStrikeError(message)
    try:
        body = response.json()
    except ValueError:
        body = None
    if not isinstance(body, expected):
        raise AiStrikeError(_UNEXPECTED)
    return body


def _equals(column: str, **value: Any) -> Json:
    return {"columnName": column, "searchExpression": "eq", **value}
