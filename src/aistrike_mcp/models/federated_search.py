"""The connected data sources, and the results of searching them."""

from typing import NotRequired, TypedDict

from aistrike_mcp.models.common import Json


class DataSource(TypedDict):
    name: str
    """The name to use after `from` in a query."""
    label: str
    store: str
    """The security product or data platform that holds the source."""
    store_type: str
    ocsf_class: int | None
    """The class of its events in the Open Cybersecurity Schema Framework. Without one, search the source alone."""
    telemetry: list[str]
    """The kinds of activity it records, if AiStrike knows them."""
    has_time: bool
    """Whether its rows have a `time`."""


class DataSourceList(TypedDict):
    total: int
    sources: list[DataSource]


class DataSourceField(TypedDict):
    name: str
    type: str
    description: NotRequired[str]


class FieldList(TypedDict):
    total: int
    """How many fields match. When it is more than the number of `fields`, use `contains` to see the others."""
    fields: list[DataSourceField]


class FieldValues(TypedDict):
    values: list[Json]
    """Each `value` with its `count` of rows, the most common first."""


class SourceStatus(TypedDict):
    source: str | None
    store: str | None
    status: str
    """`ok`, or the reason why the source did not answer."""
    row_count: int | None
    error: NotRequired[str]


class SearchResult(TypedDict):
    coverage: str
    """`ok` when every source answered. With `partial`, rows can be missing: `sources` and `warnings` say why."""
    rows: list[Json]
    """The results. A row leaves out the columns that have no value in it."""
    next_cursor: str | None
    """The `cursor` of the next page, or null on the last page."""
    sources: list[SourceStatus]
    warnings: list[str]
