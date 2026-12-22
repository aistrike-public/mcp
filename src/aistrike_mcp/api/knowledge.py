"""The organization's knowledge base: its catalog, and the search that AiStrike's investigations use."""

from aistrike_mcp.api.endpoints import Endpoint
from aistrike_mcp.api.transport import ApiTransport, Params, expect, expect_objects, expect_optional
from aistrike_mcp.errors import AiStrikeError
from aistrike_mcp.models.common import Json
from aistrike_mcp.models.knowledge import Knowledge, KnowledgeEntry, KnowledgeList, KnowledgeResult


class KnowledgeApi:
    def __init__(self, http: ApiTransport) -> None:
        self._http = http

    async def list_all(self, *, contains: str | None, limit: int, cursor: str | None) -> KnowledgeList:
        # This use leaves out the knowledge that the search doesn't read, such as the rules for alert priority.
        params: Params = {"use": "investigation", "limit": limit}
        if contains:
            params["q"] = contains
        if cursor:
            params["cursor"] = cursor
        errors = {422: "AiStrike rejected `contains` or `cursor`. List again without a cursor."}
        page = expect(await self._http.call(Endpoint.LIST_KNOWLEDGE, params=params, errors=errors), dict)
        return {
            "knowledge": [_knowledge(expect(item, dict)) for item in expect(page.get("items"), list)],
            "next_cursor": expect_optional(page.get("nextCursor"), str),
        }

    async def search(self, question: str | None, values: list[str] | None, *, limit: int) -> KnowledgeResult:
        body: Json = {"size": limit}
        if question:
            body["embeddingSearch"] = question
        if values:
            body["deterministicSearch"] = values
        if len(body) == 1:
            raise AiStrikeError("Set question, values, or both.")
        result = expect(await self._http.call(Endpoint.SEARCH_KNOWLEDGE, body=body), dict)
        return {
            "entries": [_entry(expect(entry, dict)) for entry in expect(result.get("results"), list)],
            "complete": result.get("embeddingSearch") != "unavailable",
        }


def _knowledge(item: Json) -> Knowledge:
    current = expect(item.get("current"), dict)
    description = expect(current.get("description"), dict)
    return {
        "name": expect(current.get("name"), str),
        "kind": expect(item.get("kind"), str),
        "meaning": expect(description.get("meaning"), str),
        "applies_when": expect(description.get("appliesWhen"), str),
        "how_to_use": expect(description.get("howToUse"), str),
        "entry_count": expect(item.get("entryCount"), int),
    }


def _entry(entry: Json) -> KnowledgeEntry:
    return {
        "knowledge": expect(entry.get("knowledgeName"), str),
        "kind": expect(entry.get("knowledgeKind"), str),
        "content": expect(entry.get("value"), str),
        "matched_values": [
            expect(match.get("matched"), str) for match in expect_objects(entry.get("deterministicMatches"))
        ],
        "score": expect_optional(entry.get("score"), (int, float)),
        "sources": [
            {
                "document": expect(passage.get("documentTitle"), str),
                "section": expect(passage.get("locator"), str),
                "excerpt": expect(passage["excerpt"], str),
            }
            for passage in expect_objects(entry.get("basis"))
            if passage.get("excerpt")  # Without one, another passage of the same document already quotes it.
        ],
    }
