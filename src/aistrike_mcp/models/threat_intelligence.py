"""What threat intelligence sources know about an artifact."""

from typing import Literal, TypedDict

from aistrike_mcp.models.common import Json

type ArtifactType = Literal["ip_address", "domain", "file_hash"]


class SourceReport(TypedDict):
    source: str
    verdict: str | None
    """`malicious`, `suspicious`, `clean`, `unknown`, `not_found`, or `internal`. Null when AiStrike derived none."""
    score: float | None
    summary: str | None
    details: Json
    """What the source answered, in its own format."""


class ThreatIntelligence(TypedDict):
    artifact: str
    artifact_type: ArtifactType
    reports: list[SourceReport]
    sources_without_data: list[str]
    """The sources that found nothing or did not answer. AiStrike does not say which."""
