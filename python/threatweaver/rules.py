"""Rules: declarative conditions that generate threats."""

from __future__ import annotations

from collections.abc import Sequence
from enum import Enum
from typing import Any

from threatweaver._expr import Expr, ListExpr, PairExpr
from threatweaver._fields import as_items
from threatweaver.model import Element

__all__ = ["Expr", "ListExpr", "ManualThreat", "PairExpr", "Rule", "Stride"]


class Stride(Enum):
    """The STRIDE categories. The value is the letter used in rule IDs."""

    SPOOFING = "S"
    TAMPERING = "T"
    REPUDIATION = "R"
    INFORMATION_DISCLOSURE = "I"
    DENIAL_OF_SERVICE = "D"
    ELEVATION_OF_PRIVILEGE = "E"


class ManualThreat:
    """A threat the user identified by hand, passed with `Model(threats=[...])`.

    It has one target `element`, which must be part of the model (also one
    inside a component), and the threat ID `<id>@<full element ID>`. Several
    manual threats may target one element. The ID is unique among manual
    threats and is not the ID of a rule of the profile. `title` and
    `description` are plain text, not templates. `references` are plain
    strings, e.g. CAPEC or CWE IDs: `Sequence[str]` accepts a `str`, which
    lowering rejects. `addressed_by` is as for rules (the default comes from the
    category).
    """

    def __init__(
        self,
        id: str,
        title: str,
        *,
        element: Element[Any],
        description: str = "",
        category: Enum | None = None,
        addressed_by: Sequence[Enum] | None = None,
        references: Sequence[str] = (),
    ) -> None:
        self.id = id
        self.title = title
        self.element = element
        self.description = description
        self.category = category
        self.addressed_by = None if addressed_by is None else as_items(addressed_by)
        # A plain string is kept as given, so lowering can report it.
        self.references: Sequence[str] = (
            references if isinstance(references, str) else list(references)
        )

    def __repr__(self) -> str:
        return f"ManualThreat({self.id!r})"


class Rule[E: Element[Any]]:
    """A rule produces at most one threat per matching element (ADR-0008).

    `addressed_by` are the control kinds that address its threats. Without it, a
    STRIDE category addresses the kind of the violated property, and any other
    category none. An empty list means none, too.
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
        addressed_by: Sequence[Enum] | None = None,
        references: Sequence[str] = (),
    ) -> None:
        self.id = id
        self.target = target
        self.title = title
        self.when = when
        self.category = category
        self.addressed_by = None if addressed_by is None else as_items(addressed_by)
        self.description = description
        # A plain string is kept as given, so lowering can report it.
        self.references: Sequence[str] = (
            references if isinstance(references, str) else list(references)
        )

    def __repr__(self) -> str:
        return f"Rule({self.id!r})"
