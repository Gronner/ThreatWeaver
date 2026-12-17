"""Rules: declarative conditions that generate threats."""

from __future__ import annotations

from collections.abc import Sequence
from enum import Enum
from typing import Any

from threatweaver._expr import Expr, ListExpr
from threatweaver.model import Element

__all__ = ["Expr", "ListExpr", "Rule", "Stride"]


class Stride(Enum):
    """The STRIDE categories. The value is the letter used in rule IDs."""

    SPOOFING = "S"
    TAMPERING = "T"
    REPUDIATION = "R"
    INFORMATION_DISCLOSURE = "I"
    DENIAL_OF_SERVICE = "D"
    ELEVATION_OF_PRIVILEGE = "E"


class Rule[E: Element[Any]]:
    """A rule produces at most one threat per matching element (ADR-0008).

    `target` is the element type the rule applies to. It must be the type that
    declares every property `when` uses (ADR-0023). `title` and `description`
    are templates that the core renders.
    """

    def __init__(
        self,
        *,
        id: str,
        target: type[E],
        title: str,
        when: Expr[bool] | None = None,
        category: Enum | None = None,
        description: str = "",
        references: Sequence[str] = (),
    ) -> None:
        self.id = id
        self.target = target
        self.title = title
        self.when = when
        self.category = category
        self.description = description
        # A plain string is kept as given, so lowering can report it.
        self.references: Sequence[str] = (
            references if isinstance(references, str) else list(references)
        )

    def __repr__(self) -> str:
        return f"Rule({self.id!r})"
