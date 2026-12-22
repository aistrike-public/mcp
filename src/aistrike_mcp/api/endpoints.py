"""The allowlist of API endpoints."""

from enum import Enum


class Endpoint(Enum):
    """Every endpoint this server can call. All but the login only read; their POST endpoints are searches."""

    LOGIN = ("POST", "/auth/v1/login")

    SEARCH_ALERTS = ("POST", "/indexer/v1/search")
    COUNT_ALERTS = ("POST", "/indexer/v1/total")
    ALERT_VALUES = ("GET", "/indexer/v1/filters")
    RAW_ALERT = ("GET", "/raw/v1/alerts/{alert_id}")

    SEARCH_COMPOSITE_ALERTS = ("POST", "/composite-alerts/v1/search")
    COMPOSITE_ALERT_VALUES = ("GET", "/composite-alerts/v1/filters")
    COMPOSITE_ALERT_MEMBERS = ("GET", "/composite-alerts/v1/compositePartAlert/{number}")

    LATEST_INVESTIGATION = ("GET", "/analytics/v3/investigations/latest")
    INVESTIGATION_STEPS = ("GET", "/analytics/v3/investigations/steps")
    EVIDENCE_LIST = ("GET", "/analytics/v3/investigations/evidences/list")
    EVIDENCE = ("GET", "/analytics/v3/investigations/evidences")

    THREAT_INTELLIGENCE = ("GET", "/enrichment/v1/get")
    LIST_KNOWLEDGE = ("GET", "/knowledge/v1/knowledge-sets")
    SEARCH_KNOWLEDGE = ("POST", "/knowledge/v1/agent-search")

    DATA_STORES = ("GET", "/federated-search/datastores")
    DATA_SOURCE_FIELDS = ("GET", "/federated-search/datastores/{store_id}/fields")
    FEDERATED_SEARCH = ("POST", "/federated-search/search")
