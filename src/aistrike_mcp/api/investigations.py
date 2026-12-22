"""Investigations of alerts, and their evidence: the analytics API."""

from aistrike_mcp.api.endpoints import Endpoint
from aistrike_mcp.api.transport import ApiTransport, Params, expect, unexpected_response
from aistrike_mcp.errors import AiStrikeError
from aistrike_mcp.models.common import Json, Page
from aistrike_mcp.models.investigations import Evidence, EvidencePage, StepPage

# A step can refer to more than 100 pieces of evidence, for a composite alert. `list_evidence` has them all.
_MAX_REFERENCES = 10
_REFERENCE_FIELDS = ("evidence_call_id", "investigation_id", "artifact", "status")


class InvestigationsApi:
    def __init__(self, http: ApiTransport) -> None:
        self._http = http

    async def get_latest(self, alert_id: str) -> Json:
        investigation = _unwrap(await self._http.call(Endpoint.LATEST_INVESTIGATION, params={"alertId": alert_id}))
        if investigation is None:
            raise AiStrikeError(f"No investigation exists for the alert {alert_id}.")
        return investigation

    async def get_steps(self, alert_id: str, investigation_id: str, page: Page) -> StepPage:
        params = _params(page, alertId=alert_id, investigationId=investigation_id)
        found = _unwrap(await self._http.call(Endpoint.INVESTIGATION_STEPS, params=params)) or {}
        steps = expect(found.get("steps", []), list)
        return {
            "investigation_id": found.get("investigationId"),
            "total": found.get("totalCount"),
            "next_offset": _next_offset(found, len(steps), page),
            "steps": [_shorten(expect(step, dict)) for step in steps],
        }

    async def list_evidence(self, alert_id: str, investigation_id: str, page: Page) -> EvidencePage:
        params = _params(page, alertId=alert_id, investigationId=investigation_id)
        found = _unwrap(await self._http.call(Endpoint.EVIDENCE_LIST, params=params)) or {}
        evidence = expect(found.get("evidences", []), list)
        return {
            "total": found.get("totalCount"),
            "next_offset": _next_offset(found, len(evidence), page),
            "evidence": evidence,
        }

    async def get_evidence(self, investigation_id: str, evidence_call_id: str, page: Page) -> Evidence:
        params = _params(page, investigationId=investigation_id, evidenceCallId=evidence_call_id)
        evidence = _unwrap(await self._http.call(Endpoint.EVIDENCE, params=params)) or {}
        results = expect(evidence.get("response", []), list)
        if not page.offset and not results and evidence.get("request") is None:
            raise AiStrikeError(f"The investigation {investigation_id} has no evidence with the ID {evidence_call_id}.")
        return {
            "name": evidence.get("display_name"),
            "purpose": evidence.get("purpose"),
            "status": evidence.get("status"),
            "request": evidence.get("request"),
            "results": results,
            "next_offset": page.end if evidence.get("hasMore") else None,
        }


def _params(page: Page, **ids: str) -> Params:
    return {**ids, "limit": page.limit, "offset": page.offset}


def _unwrap(body: object) -> Json | None:
    """Take the data out of an analytics response, which reports its real status in the body of an HTTP 200."""
    envelope = expect(body, dict)
    if envelope.get("status") == 204:
        return None
    if envelope.get("status") != 200:
        raise unexpected_response()
    return expect(envelope.get("data"), dict)


def _shorten(step: Json) -> Json:
    """Keep only the first references to evidence in each group. The group's `evidence_count` has their number."""
    groups = [
        {
            **group,
            "evidences": [
                {name: evidence.get(name) for name in _REFERENCE_FIELDS}
                for evidence in (group.get("evidences") or [])[:_MAX_REFERENCES]
            ],
        }
        for group in step.get("evidence_references") or []
    ]
    return {**step, "evidence_references": groups}


def _next_offset(found: Json, count: int, page: Page) -> int | None:
    # The API can report `hasMore: false` when there is more, so check the total too, which only the first page has.
    return page.end if found.get("hasMore") else page.next_offset(count, found.get("totalCount"))
