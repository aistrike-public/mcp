import json
from typing import Any

import httpx
import pytest
from support import call, no_call, output, text

RESULT = {
    "knowledgeName": "Corporate networks",
    "knowledgeKind": "list",
    "value": "10.0.0.0/8 is the office network.",
    "summary": None,
    "deterministicMatches": [{"value": "10.1.2.3", "matched": "10.0.0.0/8", "type": "ip", "relation": "within"}],
    "score": None,
    "basis": [
        {"documentTitle": "Network guide", "locator": "page 2", "excerpt": "Offices use 10.0.0.0/8."},
        {"documentTitle": "Network guide", "locator": "page 2", "sameExcerptAs": "another-id"},
    ],
}


ITEM = {
    "id": "6f1c2a9e-3b4d-4e5f-8a7b-1c2d3e4f5a6b",
    "kind": "list",
    "current": {
        "name": "Office ranges",
        "description": {
            "meaning": "Address ranges of the offices.",
            "appliesWhen": "An alert names an internal address.",
            "howToUse": "Treat them as office traffic.",
            "uses": ["investigation"],
        },
        "owner": {"id": "u-ana", "name": "Ana"},
    },
    "entryCount": 2,
    "pendingChanges": 1,
}


@pytest.mark.parametrize(
    ("arguments", "params"),
    [
        ({}, {"use": "investigation", "limit": "50"}),
        (
            {"contains": "office", "limit": 1, "cursor": "abc"},
            {"use": "investigation", "limit": "1", "q": "office", "cursor": "abc"},
        ),
    ],
)
def test_list_knowledge(arguments: dict[str, Any], params: dict[str, str]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert (request.method, request.url.path) == ("GET", "/knowledge/v1/knowledge-sets")
        assert dict(request.url.params) == params
        return httpx.Response(200, json={"items": [ITEM], "nextCursor": "next"})

    assert output(call(handler, "list_knowledge", **arguments)) == {
        "knowledge": [
            {
                "name": "Office ranges",
                "kind": "list",
                "meaning": "Address ranges of the offices.",
                "applies_when": "An alert names an internal address.",
                "how_to_use": "Treat them as office traffic.",
                "entry_count": 2,
            }
        ],
        "next_cursor": "next",
    }


def test_list_knowledge_explains_a_rejected_cursor() -> None:
    result = call(lambda _: httpx.Response(422, json={"message": "internal"}), "list_knowledge", cursor="bad")

    assert result.is_error
    assert "List again without a cursor" in text(result)


@pytest.mark.parametrize(
    ("arguments", "body"),
    [
        ({"question": "who owns this address"}, {"size": 5, "embeddingSearch": "who owns this address"}),
        ({"values": ["10.1.2.3"], "limit": 1}, {"size": 1, "deterministicSearch": ["10.1.2.3"]}),
    ],
)
def test_search_knowledge(arguments: dict[str, Any], body: dict[str, Any]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert (request.method, request.url.path) == ("POST", "/knowledge/v1/agent-search")
        assert json.loads(request.content) == body
        return httpx.Response(200, json={"embeddingSearch": "ok", "results": [RESULT]})

    assert output(call(handler, "search_knowledge", **arguments)) == {
        "entries": [
            {
                "knowledge": "Corporate networks",
                "kind": "list",
                "content": "10.0.0.0/8 is the office network.",
                "matched_values": ["10.0.0.0/8"],
                "score": None,
                "sources": [{"document": "Network guide", "section": "page 2", "excerpt": "Offices use 10.0.0.0/8."}],
            }
        ],
        "complete": True,
    }


def test_search_knowledge_reports_an_incomplete_search() -> None:
    response = httpx.Response(200, json={"embeddingSearch": "unavailable", "results": []})

    result = output(call(lambda _: response, "search_knowledge", question="phishing"))

    assert result == {"entries": [], "complete": False}


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        ({}, "Set question, values, or both"),
        ({"values": []}, "at least 1 item"),
        ({"values": ["a" * 301]}, "not 301"),
        ({"question": "phishing", "limit": 11}, "less than or equal to 10"),
    ],
)
def test_search_knowledge_checks_its_arguments_before_any_request(arguments: dict[str, Any], message: str) -> None:
    result = call(no_call, "search_knowledge", **arguments)

    assert result.is_error
    assert message in text(result)


@pytest.mark.parametrize(
    "change",
    [
        {"score": "high"},
        {"deterministicMatches": ["text"]},
        {"basis": "text"},
        {"basis": [{"documentTitle": "Network guide", "locator": "page 2", "excerpt": 1}]},
    ],
)
def test_search_knowledge_reports_an_unexpected_type(change: dict[str, Any]) -> None:
    response = httpx.Response(200, json={"embeddingSearch": "ok", "results": [{**RESULT, **change}]})

    result = call(lambda _: response, "search_knowledge", question="phishing")

    assert result.is_error
    assert "unexpected response" in text(result)


def test_list_knowledge_reports_an_unexpected_cursor() -> None:
    result = call(lambda _: httpx.Response(200, json={"items": [], "nextCursor": 2}), "list_knowledge")

    assert result.is_error
    assert "unexpected response" in text(result)
