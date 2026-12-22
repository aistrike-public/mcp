"""Types that several domains use."""

from datetime import datetime
from typing import Annotated, Any, Literal, NamedTuple

from pydantic import AfterValidator, StringConstraints

type Json = dict[str, Any]

# Plain assignments, not `type` statements: those would hide the constraints behind references in the tool schemas.
AlertType = Literal["alert", "composite_alert"]


class TimeWindow(NamedTuple):
    start: datetime
    end: datetime


class Page(NamedTuple):
    limit: int
    offset: int

    @property
    def end(self) -> int:
        return self.offset + self.limit

    def next_offset(self, count: int, total: object = None) -> int | None:
        """The offset of the next page, or `None` on the last one. `count` is the number of results on this page.

        Without a total, which the API does not always report, a full page means that there may be more.
        """
        more = self.end < total if isinstance(total, int) else count >= self.limit
        return self.end if more else None


def _printable(value: str) -> str:
    if not value.isprintable():
        raise ValueError("must not contain control characters")
    return value


Text = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=512), AfterValidator(_printable)
]
