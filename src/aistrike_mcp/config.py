"""The settings of the server, checked before anything uses them."""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Self

import httpx


@dataclass(frozen=True, slots=True)
class Settings:
    """Where AiStrike is, and who is asking. Raises `ValueError` for a setting that is unsafe to use."""

    api_url: str
    api_key: str = field(repr=False)
    tenant: str | None = None

    def __post_init__(self) -> None:
        _check_url(self.api_url)
        # The syntax of a bearer token, from RFC 6750.
        if not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", self.api_key):
            raise ValueError("The AiStrike API key must be the key alone, without quotes, spaces, or the word Bearer")
        if self.tenant is not None and not (
            self.tenant.strip() and self.tenant.isascii() and self.tenant.isprintable()
        ):
            raise ValueError("The AiStrike tenant must be a name in printable ASCII characters")

    @classmethod
    def from_environment(cls, environment: Mapping[str, str]) -> Self:
        url, api_key = environment.get("AISTRIKE_API_URL"), environment.get("AISTRIKE_API_KEY")
        if not url or not api_key:
            raise ValueError("Set AISTRIKE_API_URL and AISTRIKE_API_KEY")
        return cls(url, api_key, environment.get("AISTRIKE_TENANT") or None)


def _check_url(value: str) -> None:
    try:
        url = httpx.URL(value)
    except httpx.InvalidURL as error:
        raise ValueError(f"The AiStrike API URL is not valid: {error}") from None
    if url.scheme != "https" and not (url.scheme == "http" and url.host in ("localhost", "127.0.0.1")):
        raise ValueError("The AiStrike API URL must start with https://")
    if not url.host or url.userinfo or url.query or url.fragment or url.path not in ("", "/"):
        raise ValueError("The AiStrike API URL must be only https:// and a host name, like https://api.example.com")
