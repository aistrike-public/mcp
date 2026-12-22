from typing import Any

import httpx
import pytest
from support import call, no_call, output, text


@pytest.mark.parametrize(("alert_type", "parameter"), [("alert", "alertid"), ("composite_alert", "compositeAlertId")])
def test_get_threat_intelligence(alert_type: str, parameter: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert (request.method, request.url.path) == ("GET", "/enrichment/v1/get")
        assert dict(request.url.params) == {parameter: "1/a b", "ipaddress": "203.0.113.7"}
        return httpx.Response(
            200,
            json=[
                {
                    "integration": "example-edr",
                    "extractedfeatures": {"ipaddress": "203.0.113.7", "threat_count": 1},
                    "normalized": {"verdict": "malicious", "score": 100, "summary": "On the blocklist"},
                },
                {"integration": "whois", "extractedfeatures": {"ipaddress": "203.0.113.7", "asn": "64500"}},
                {"integration": "reputation-a", "extractedfeatures": {"ipaddress": "203.0.113.7"}},
                {"integration": "reputation-b", "extractedfeatures": None},
            ],
        )

    arguments = {"alert_id": "1/a b", "artifact": "203.0.113.7", "alert_type": alert_type}

    assert output(call(handler, "get_threat_intelligence", **arguments)) == {
        "artifact": "203.0.113.7",
        "artifact_type": "ip_address",
        "reports": [
            {
                "source": "example-edr",
                "verdict": "malicious",
                "score": 100,
                "summary": "On the blocklist",
                "details": {"threat_count": 1},
            },
            {"source": "whois", "verdict": None, "score": None, "summary": None, "details": {"asn": "64500"}},
        ],
        "sources_without_data": ["reputation-a", "reputation-b"],
    }


@pytest.mark.parametrize(
    ("artifact", "artifact_type"),
    [
        ("evil.example.com", "domain"),
        ("xn--bcher-kva.example", "domain"),
        ("a" * 32, "file_hash"),
        ("A" * 40, "file_hash"),
        ("0" * 64, "file_hash"),
        ("0" * 128, "file_hash"),
    ],
)
def test_get_threat_intelligence_knows_the_type_of_an_artifact(artifact: str, artifact_type: str) -> None:
    api = lambda _: httpx.Response(200, json=[])  # noqa: E731

    result = output(call(api, "get_threat_intelligence", alert_id="1", artifact=artifact))

    assert result["artifact_type"] == artifact_type


@pytest.mark.parametrize(
    "artifact",
    ["2001:db8::1", "https://evil.example.com/a", "ana@example.com", "web-1", "10.0.0.0/8", "999.1.1.1", "a" * 33],
)
def test_get_threat_intelligence_sends_only_supported_artifacts(artifact: str) -> None:
    result = call(no_call, "get_threat_intelligence", alert_id="1", artifact=artifact)

    assert result.is_error
    assert "must be an IPv4 address, a domain" in text(result)


def test_get_threat_intelligence_explains_an_unknown_alert() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        body: dict[str, Any] = {"message": "internal detail"}
        return httpx.Response(500, json=body)

    result = call(handler, "get_threat_intelligence", alert_id="1", artifact="203.0.113.7")

    assert result.is_error
    assert "Check alert_id and alert_type" in text(result)
    assert "internal detail" not in text(result)


@pytest.mark.parametrize("alert_id", ["1&type=other", "1#"])
def test_get_threat_intelligence_rejects_an_id_that_could_add_parameters(alert_id: str) -> None:
    result = call(no_call, "get_threat_intelligence", alert_id=alert_id, artifact="203.0.113.7")

    assert result.is_error
    assert "not a valid alert ID" in text(result)


@pytest.mark.parametrize(
    "answer",
    [
        {"extractedfeatures": ["a"]},
        {"extractedfeatures": {"a": 1}, "normalized": "malicious"},
        {"extractedfeatures": {"a": 1}, "normalized": {"verdict": 1}},
        {"extractedfeatures": {"a": 1}, "normalized": {"score": "high"}},
        {"extractedfeatures": {"a": 1}, "normalized": {"summary": ["a"]}},
    ],
)
def test_get_threat_intelligence_reports_an_unexpected_type(answer: dict[str, Any]) -> None:
    response = httpx.Response(200, json=[{"integration": "example-edr", **answer}])

    result = call(lambda _: response, "get_threat_intelligence", alert_id="1", artifact="203.0.113.7")

    assert result.is_error
    assert "unexpected response" in text(result)
