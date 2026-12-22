"""Investigations, their steps, and their evidence."""

from typing import Any, TypedDict

from aistrike_mcp.models.common import Json


class StepPage(TypedDict):
    investigation_id: str | None
    total: int | None
    next_offset: int | None
    steps: list[Json]


class EvidencePage(TypedDict):
    total: int | None
    """How many pieces of evidence there are. AiStrike reports it on the first page only."""
    next_offset: int | None
    evidence: list[Json]


class Evidence(TypedDict):
    name: str | None
    purpose: str | None
    status: str | None
    request: Any
    """What AiStrike asked the source. Null after the first page."""
    results: list[Any]
    next_offset: int | None
