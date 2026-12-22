"""What the searches of alerts and of composite alerts take and return."""

from typing import Annotated, Literal, Self, TypedDict

from pydantic import BaseModel, ConfigDict, Field, model_validator

from aistrike_mcp.models.common import Text

Operator = Literal[
    "equals", "not_equals", "contains", "not_contains", "starts_with", "ends_with", "gt", "gte", "lt", "lte"
]


class Condition(BaseModel):
    """How to compare a field, and with what."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    operator: Annotated[
        Operator, Field(description="How to compare. `gt`, `gte`, `lt`, and `lte` are for numbers and numeric times")
    ] = "equals"
    values: Annotated[
        list[Text],
        Field(
            min_length=1,
            max_length=100,
            description="The value to compare with. `equals` also takes several, and matches any one of them",
        ),
    ]

    @model_validator(mode="after")
    def _check_values(self) -> Self:
        # The API ignores the operator when there are several values, and would silently search for something else.
        if self.operator != "equals" and len(self.values) > 1:
            raise ValueError(f"{self.operator} takes exactly 1 value; add 1 filter for each value")
        return self


class SearchPage(TypedDict):
    total: int
    """How many results match the search, on all pages together."""
    next_offset: int | None
    """The offset of the next page, or null on the last page."""
    start_time: str
    end_time: str


class FilterValues(TypedDict):
    values: list[str]
    next_offset: int | None
    """The offset of the next page, or null on the last page."""
