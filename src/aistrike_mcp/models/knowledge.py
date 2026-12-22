"""The organization's knowledge base."""

from typing import TypedDict


class Knowledge(TypedDict):
    name: str
    kind: str
    """`playbook`, `guidance`, or `list`."""
    meaning: str
    """What it covers."""
    applies_when: str
    how_to_use: str
    entry_count: int
    """How many approved entries it has. With 0, a search finds nothing in it."""


class KnowledgeList(TypedDict):
    knowledge: list[Knowledge]
    next_cursor: str | None
    """The `cursor` of the next page, or null on the last page."""


class KnowledgeSource(TypedDict):
    document: str
    section: str
    excerpt: str


class KnowledgeEntry(TypedDict):
    knowledge: str
    """The name of the playbook, guidance, or list that holds the entry."""
    kind: str
    """`playbook`, `guidance`, or `list`."""
    content: str
    matched_values: list[str]
    """The entries of a list that match your `values`. A range of addresses matches the addresses in it."""
    score: float | None
    """How well the entry matches the `question`. Null for an entry that only matches `values`."""
    sources: list[KnowledgeSource]
    """The passages of the organization's documents that the entry comes from."""


class KnowledgeResult(TypedDict):
    entries: list[KnowledgeEntry]
    complete: bool
    """False when AiStrike could only match the words of the question, not its meaning, so entries can be missing."""
