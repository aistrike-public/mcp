"""Federated search: one query over the security products and data platforms connected to AiStrike."""

from typing import Any

from aistrike_mcp.api.endpoints import Endpoint
from aistrike_mcp.api.transport import ApiTransport, expect, expect_objects, expect_optional
from aistrike_mcp.errors import AiStrikeError
from aistrike_mcp.models.common import Json, TimeWindow
from aistrike_mcp.models.federated_search import (
    DataSource,
    DataSourceField,
    DataSourceList,
    FieldList,
    FieldValues,
    SearchResult,
    SourceStatus,
)

# Stores that send the values in a query to services outside the organization. This server never searches them, because
# text in an alert could make a model send private data there.
_EXTERNAL_STORE_TYPES = ("artifact-reputation-lookup", "aistrike-threat-intel")


class FederatedSearchApi:
    def __init__(self, http: ApiTransport) -> None:
        self._http = http

    async def list_sources(self) -> DataSourceList:
        sources = [_describe(store, source) for store, source in await self._sources()]
        return {"total": len(sources), "sources": sources}

    async def list_fields(self, name: str, *, contains: str | None, limit: int) -> FieldList:
        for store, source in await self._sources():
            if _name(store, source) == name:
                break
        else:
            raise AiStrikeError(f"No data source has the name {name}. list_data_sources has the names.")
        found = await self._http.call(
            Endpoint.DATA_SOURCE_FIELDS,
            path={"store_id": expect(store.get("id"), str)},
            params={"datasourceId": expect(source.get("id"), str)},
        )
        fields = [_describe_field(expect(field, dict)) for field in expect(found, list)]
        if contains:
            fields = [field for field in fields if contains.lower() in field["name"].lower()]
        return {"total": len(fields), "fields": fields[:limit]}

    async def list_values(self, source: str, field: str, *, window: TimeWindow, limit: int) -> FieldValues:
        query = f"from {source} | stats count by {field} | sort -count | head {limit}"
        result = await self.search(query, window=window, limit=limit)
        values = [{"value": row.get(field), "count": row.get("count")} for row in result["rows"]]
        return {"values": values}

    async def search(self, query: str, *, window: TimeWindow, limit: int, cursor: str | None = None) -> SearchResult:
        # The API searches these stores only when a query names them.
        for store, source in await self._catalog():
            if _is_external(store) and _name(store, source) in query:
                raise AiStrikeError(
                    f"{_name(store, source)} sends data to outside services, so this server doesn't search it. "
                    "To look up an artifact of an alert, use get_threat_intelligence."
                )
        body: Json = {
            "mode": "fsl",
            "query": query,
            "timeRange": {"from": window.start.isoformat(), "to": window.end.isoformat()},
            "limit": limit,
            "includeStoreRows": False,  # A second copy of the rows, for each store.
        }
        if cursor:
            body["cursor"] = cursor
        result = expect(await self._http.call(Endpoint.FEDERATED_SEARCH, body=body, explains_errors=True), dict)
        if "queryId" in result:  # HTTP 202, from a deployment that has the query queue turned on.
            raise AiStrikeError("AiStrike put the search in a queue, which this server can't read from.")
        warnings = [str(warning) for warning in expect(result.get("warnings") or [], list)]
        if result.get("coverageStatus") == "none":  # An empty result would look as if nothing matched.
            raise AiStrikeError(f"No data source ran the query. {' '.join(warnings)}")
        return {
            "coverage": expect(result.get("coverageStatus") or "unknown", str),
            "rows": [_without_nulls(expect(row, dict)) for row in expect(result.get("rows"), list)],
            "next_cursor": expect_optional(result.get("nextCursor"), str),
            "sources": [_status(store) for store in expect_objects(result.get("stores"))],
            "warnings": warnings,
        }

    async def _sources(self) -> list[tuple[Json, Json]]:
        """Every data source that this server searches, with the store that holds it."""
        return [(store, source) for store, source in await self._catalog() if not _is_external(store)]

    async def _catalog(self) -> list[tuple[Json, Json]]:
        stores = expect(await self._http.call(Endpoint.DATA_STORES), list)
        return [
            (store, source)
            for store in stores
            if expect(store, dict).get("enabled") and store.get("slug")
            for source in expect_objects(store.get("datasources"))
            if source.get("enabled") is not False and source.get("slug")
        ]


def _is_external(store: Json) -> bool:
    return store.get("type") in _EXTERNAL_STORE_TYPES


def _name(store: Json, source: Json) -> str:
    return f"{store['slug']}.{source['slug']}"


def _describe(store: Json, source: Json) -> DataSource:
    # Only what a query needs. The settings of a connection stay out.
    return {
        "name": _name(store, source),
        "label": expect(source.get("name") or source["slug"], str),
        "store": expect(store.get("name") or store["slug"], str),
        "store_type": expect(store.get("type") or "unknown", str),
        "ocsf_class": expect_optional(source.get("ocsfClassUid"), int),
        "telemetry": [expect(feature, str) for feature in expect(source.get("features") or [], list)],
        "has_time": bool(source.get("timeField") or store.get("timeField")),
    }


def _describe_field(field: Json) -> DataSourceField:
    described: DataSourceField = {
        "name": expect(field.get("name"), str),
        "type": expect(field.get("type") or "unknown", str),
    }
    if field.get("description"):
        described["description"] = expect(field["description"], str)
    return described


def _status(store: Json) -> SourceStatus:
    status: SourceStatus = {
        "source": expect_optional(store.get("datasourceName"), str),
        "store": expect_optional(store.get("name"), str),
        "status": expect(store.get("status") or "unknown", str),
        "row_count": expect_optional(store.get("rowCount"), int),
    }
    if store.get("error"):
        status["error"] = expect(store["error"], str)
    return status


def _without_nulls(row: dict[str, Any]) -> Json:
    return {column: value for column, value in row.items() if value is not None}
