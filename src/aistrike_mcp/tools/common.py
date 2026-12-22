"""Parameters and rules that several tools share."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from mcp.types import ToolAnnotations
from pydantic import AwareDatetime, Field

from aistrike_mcp.api.client import AiStrikeClient
from aistrike_mcp.errors import AiStrikeError
from aistrike_mcp.models.common import Text, TimeWindow

type GetClient = Callable[[], AiStrikeClient]

READ_ONLY = ToolAnnotations(read_only_hint=True)

# Plain assignments, not `type` statements: those would hide the descriptions behind references in the tool schemas.
Level = Literal["Critical", "High", "Medium", "Low", "Informational"]
Status = Literal["Open", "In Progress", "Closed"]
AnyAlertId = Annotated[
    Text,
    Field(
        description="The `alert_id` of an alert, from `search_alerts`, or the `composite_alert_id` of a composite "
        "alert, from `search_composite_alerts`"
    ),
]
Limit = Annotated[int, Field(ge=1, le=100, description="Maximum number of results to return")]
Offset = Annotated[
    int, Field(ge=0, le=1_000_000, description="Results to skip: the `next_offset` of the previous page")
]
Contains = Annotated[Text | None, Field(description="Only results that contain this text, in any case")]
Hours = Annotated[int | None, Field(ge=1, le=8760, description="Look only at the last N hours")]
StartTime = Annotated[
    AwareDatetime | None,
    Field(description="Look only after this time, in ISO 8601 with a time zone. Not together with `hours`"),
]
EndTime = Annotated[
    AwareDatetime | None,
    Field(description="Look only before this time, in ISO 8601 with a time zone. Not together with `hours`"),
]


def resolve_window(
    hours: int | None, start: datetime | None, end: datetime | None, *, default: timedelta
) -> TimeWindow:
    """Turn the time parameters of a tool into a window. Without a start, it is `default` long."""
    if hours is not None:
        if start or end:
            raise AiStrikeError("Set either hours, or start_time and end_time.")
        default = timedelta(hours=hours)
    end = end or datetime.now(UTC)
    start = start or end - default
    if start >= end:
        raise AiStrikeError("start_time must be before end_time, and not in the future.")
    return TimeWindow(start, end)
