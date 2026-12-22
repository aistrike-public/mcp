"""Tools that search the security products and data platforms connected to AiStrike."""

from datetime import timedelta
from importlib.resources import files
from typing import Annotated

from mcp.server import MCPServer
from pydantic import Field, StringConstraints

from aistrike_mcp.models.common import Text
from aistrike_mcp.models.federated_search import DataSourceList, FieldList, FieldValues, SearchResult
from aistrike_mcp.tools.common import (
    READ_ONLY,
    EndTime,
    GetClient,
    Hours,
    Limit,
    StartTime,
    resolve_window,
)

SourceName = Annotated[
    str,
    StringConstraints(max_length=200, pattern=r"^[A-Za-z0-9_]+\.[A-Za-z0-9_]+$"),
    Field(description="The `name` of a data source, from `list_data_sources`"),
]

_DEFAULT_WINDOW = timedelta(hours=24)
_SEARCH_DESCRIPTION = f"""\
Search the security products and data platforms connected to AiStrike, such as an EDR, a SIEM, or a data lake.

Use this for activity that is not in an alert, such as logins, processes, and network connections. Searches the last \
24 hours, unless you set a time. Before you write a query, get the source names from `list_data_sources` and the field \
names from `list_data_source_fields`: both differ between organizations. Prefer `stats` over reading many events, and \
use `fields` to keep only the columns you need, because events can have hundreds.

Searches use the quota of the connected products, so don't repeat a query that you already ran.

{files("aistrike_mcp").joinpath("reference/query_language.md").read_text(encoding="utf-8")}"""


def register(server: MCPServer, get_client: GetClient) -> None:
    @server.tool(annotations=READ_ONLY)
    async def list_data_sources() -> DataSourceList:
        """List the data sources that `search_data_sources` can search, with the product that holds each one."""
        return await get_client().federated_search.list_sources()

    @server.tool(annotations=READ_ONLY)
    async def list_data_source_fields(
        source: SourceName,
        contains: Annotated[
            Text | None, Field(description="Only fields with this text in their name, in any case, such as `user`")
        ] = None,
        limit: Annotated[int, Field(ge=1, le=500, description="Maximum number of fields to return")] = 100,
    ) -> FieldList:
        """List the fields of a data source, by the names that its product uses.

        A source can have hundreds of fields. Set `contains` to find the ones you need. A source that has an
        `ocsf_class` also takes the common names in the description of `search_data_sources`.
        """
        return await get_client().federated_search.list_fields(source, contains=contains, limit=limit)

    @server.tool(annotations=READ_ONLY)
    async def list_data_source_values(
        source: SourceName,
        field: Annotated[
            str,
            StringConstraints(max_length=200, pattern=r"^[A-Za-z_@][A-Za-z0-9_@.-]*$"),
            Field(description="A field, from `list_data_source_fields` or the common names in `search_data_sources`"),
        ],
        hours: Hours = None,
        start_time: StartTime = None,
        end_time: EndTime = None,
        limit: Limit = 25,
    ) -> FieldValues:
        """List the most common values of a field in a data source, with the number of events that have each one.

        Use this to learn the values of a field, such as a severity or an action, before you filter by it. Looks at the
        last 24 hours, unless you set a time.

        Some sources store a value in another case than they show: if a filter by `High` finds nothing, try `HIGH`.
        """
        window = resolve_window(hours, start_time, end_time, default=_DEFAULT_WINDOW)
        return await get_client().federated_search.list_values(source, field, window=window, limit=limit)

    @server.tool(annotations=READ_ONLY, description=_SEARCH_DESCRIPTION)
    async def search_data_sources(
        query: Annotated[
            str,
            StringConstraints(strip_whitespace=True, min_length=1, max_length=8000),
            Field(description="The query, in the Federated Search Language that this tool's description explains"),
        ],
        hours: Hours = None,
        start_time: StartTime = None,
        end_time: EndTime = None,
        limit: Limit = 20,
        cursor: Annotated[
            Annotated[str, StringConstraints(max_length=20_000)] | None,
            Field(
                description="The `next_cursor` of the previous page. Repeat the same `query` with it. The time stays "
                "that of the first page"
            ),
        ] = None,
    ) -> SearchResult:
        window = resolve_window(hours, start_time, end_time, default=_DEFAULT_WINDOW)
        return await get_client().federated_search.search(query, window=window, limit=limit, cursor=cursor)
