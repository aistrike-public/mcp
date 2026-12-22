"""Alerts, and the conditions to search them by."""

from typing import Annotated, Self, TypedDict

from pydantic import Field, StringConstraints, model_validator

from aistrike_mcp.models.common import Json
from aistrike_mcp.models.search import Condition, SearchPage

FieldName = Annotated[str, StringConstraints(max_length=200, pattern=r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)*$")]


class FieldFilter(Condition):
    """A condition on any field of an alert."""

    field: Annotated[
        FieldName,
        Field(
            description="A field that `get_alert` returns. Dots reach into an object: `categoryjson.mitre.tactic.name`"
        ),
    ]

    @model_validator(mode="after")
    def _check_field(self) -> Self:
        if "." in self.field:
            if self.operator != "equals":  # The API ignores the operator here too.
                raise ValueError("a field with dots works only with equals")
            if any(character in value for value in self.values for character in "'\"\\"):
                raise ValueError("a value for a field with dots can't contain quotes or backslashes")
        return self


class AlertPage(SearchPage):
    alerts: list[Json]


class RawAlert(TypedDict):
    alert_id: str
    vendor: str | None
    product: str | None
    payload: Json
    """The alert as the security product sent it."""
