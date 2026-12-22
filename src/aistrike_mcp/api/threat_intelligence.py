"""Threat intelligence on an artifact: the enrichment API."""

import re
from ipaddress import IPv4Address

from aistrike_mcp.api.endpoints import Endpoint
from aistrike_mcp.api.transport import ApiTransport, Params, expect, expect_optional
from aistrike_mcp.errors import AiStrikeError
from aistrike_mcp.models.common import AlertType, Json
from aistrike_mcp.models.threat_intelligence import ArtifactType, SourceReport, ThreatIntelligence

_FILE_HASH = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128}", re.IGNORECASE)
_DOMAIN = re.compile(r"(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]", re.IGNORECASE)
_ALERT_PARAMETERS: dict[AlertType, str] = {"alert": "alertid", "composite_alert": "compositeAlertId"}
# The API answers an unknown alert with HTTP 500.
_ERRORS = {500: "AiStrike could not look up the artifact. Check alert_id and alert_type."}
# A source that has no data still sends the artifact back, under one of these names.
_ARTIFACT_FIELDS = {"ipaddress", "domain_name", "file_hash"}


class ThreatIntelligenceApi:
    def __init__(self, http: ApiTransport) -> None:
        self._http = http

    async def get(self, alert_id: str, artifact: str, alert_type: AlertType) -> ThreatIntelligence:
        artifact_type = _type_of(artifact)
        if re.search("[&#]", alert_id):  # No ID has these, and the API could read them as more parameters.
            raise AiStrikeError(f"{alert_id} is not a valid alert ID.")
        # The API reads every type of artifact from `ipaddress`.
        params: Params = {_ALERT_PARAMETERS[alert_type]: alert_id, "ipaddress": artifact}
        answers = expect(await self._http.call(Endpoint.THREAT_INTELLIGENCE, params=params, errors=_ERRORS), list)
        reports: list[SourceReport] = []
        without_data: list[str] = []
        for answer in answers:
            source = expect(expect(answer, dict).get("integration"), str)
            features = expect_optional(answer.get("extractedfeatures"), dict) or {}
            details = {name: value for name, value in features.items() if name not in _ARTIFACT_FIELDS}
            if details:
                reports.append(_report(source, details, expect_optional(answer.get("normalized"), dict) or {}))
            else:
                without_data.append(source)
        return {
            "artifact": artifact,
            "artifact_type": artifact_type,
            "reports": reports,
            "sources_without_data": without_data,
        }


def _type_of(artifact: str) -> ArtifactType:
    """Tell the type of an artifact.

    The API takes anything else for a domain: it sends it to the sources, which never find it.
    """
    try:
        IPv4Address(artifact)
    except ValueError:
        pass
    else:
        return "ip_address"
    if _FILE_HASH.fullmatch(artifact):
        return "file_hash"
    if _DOMAIN.fullmatch(artifact):
        return "domain"
    raise AiStrikeError(
        "The artifact must be an IPv4 address, a domain, or an MD5, SHA-1, SHA-256, or SHA-512 hash. For a URL, use "
        "its domain."
    )


def _report(source: str, details: Json, normalized: Json) -> SourceReport:
    return {
        "source": source,
        "verdict": expect_optional(normalized.get("verdict"), str),
        "score": expect_optional(normalized.get("score"), (int, float)),
        "summary": expect_optional(normalized.get("summary"), str),
        "details": details,
    }
