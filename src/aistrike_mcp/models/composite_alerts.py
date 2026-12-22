"""Composite alerts, and the conditions to search them by."""

from typing import Annotated, Literal, Self, TypedDict

from pydantic import Field, model_validator

from aistrike_mcp.models.common import Json
from aistrike_mcp.models.search import Condition, SearchPage

CompositeField = Literal[
    "name", "source", "kind", "grouped_by", "closure_reason", "alert_count", "account_id", "account_name"
]


class CompositeFilter(Condition):
    """A condition on a field of a composite alert."""

    field: Annotated[
        CompositeField,
        Field(
            description="`source` has the names of all its products in 1 text, so use `contains`. `kind` and "
            "`grouped_by` are how AiStrike grouped the alerts. `account_id` and `account_name` are cloud accounts"
        ),
    ]

    @model_validator(mode="after")
    def _check_field(self) -> Self:
        if self.field in ("account_id", "account_name") and self.operator != "equals":
            raise ValueError(f"{self.field} works only with equals")
        if self.field == "alert_count":
            if self.operator not in ("equals", "not_equals", "gt", "gte", "lt", "lte"):
                raise ValueError("alert_count is a number, so it doesn't work with text operators")
            if not all(value.isdecimal() for value in self.values):
                raise ValueError("alert_count takes whole numbers")
        elif self.operator in ("gt", "gte", "lt", "lte"):
            raise ValueError(f"{self.field} is text, so it doesn't work with {self.operator}")
        return self


class CompositeAlertPage(SearchPage):
    composite_alerts: list[Json]


class CompositeAlert(TypedDict):
    composite_alert: Json
    alerts: list[Json]
    next_offset: int | None
    """The offset of the next page of `alerts`, or null on the last page."""
