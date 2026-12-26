"""Rules: declarative conditions that generate threats."""

from __future__ import annotations

from collections.abc import Sequence
from enum import Enum
from typing import Any

from threatweaver._expr import Expr, ListExpr, PairExpr
from threatweaver._fields import as_items, as_strings
from threatweaver.model import Element

__all__ = ["Expr", "ListExpr", "ManualThreat", "PairExpr", "Rule", "Stride"]


class Stride(Enum):
    """The STRIDE categories. The built-in rules have the value in their IDs."""

    SPOOFING = "S"
    TAMPERING = "T"
    REPUDIATION = "R"
    INFORMATION_DISCLOSURE = "I"
    DENIAL_OF_SERVICE = "D"
    ELEVATION_OF_PRIVILEGE = "E"


class ManualThreat:
    """A threat that you identified by hand. Pass it to the model:
    `Model(threats=[...])`.

    The threat has the ID ``<id>@<element-id>``. For an element inside a component,
    the path of the component is in front of both parts, e.g.
    ``ota-eu/supply-chain@ota-eu/api``. Several manual threats can be about the same
    element.
    """

    id: str
    """The ID without the path of a component. With the path, it must differ from the
    IDs of the other manual threats and of the rules of the profile."""
    title: str
    """The title. Plain text, not a template."""
    element: Element[Any]
    """The element with the threat, which can be a flow. It must be a part of the
    model."""
    description: str
    """The description. Plain text, not a template."""
    category: Enum | None
    """The category: a member of `Stride` or of an enum of your own."""
    addressed_by: list[Enum] | None
    """The kinds of the controls that address the threat, as `Rule.addressed_by`."""
    references: Sequence[str]
    """References such as CAPEC or CWE IDs, as a list of strings."""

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
        self.references = as_strings(references)

    def __repr__(self) -> str:
        return f"ManualThreat({self.id!r})"


class Rule[E: Element[Any]]:
    """A rule finds threats. Each element of its target type gets one threat, unless
    the condition is false for it.

    >>> from threatweaver import Asset, Flow, FlowProps, Level, Rule, Stride
    >>> clear_text = Rule(
    ...     id="SHOP.I.clear-text",
    ...     target=Flow,
    ...     when=~FlowProps.encrypted
    ...     & Flow.data.any(Asset.confidentiality >= Level.HIGH),
    ...     category=Stride.INFORMATION_DISCLOSURE,
    ...     title="Data on {{ target.name }} can be read",
    ... )

    If the condition depends on a property that is unset, there is a threat, too. It
    is marked as undecided (`Threat.undecided`).

    `title` and `description` are templates in the syntax of Jinja. They can use
    `target`, `affected_assets`, `controls` and `relevant_controls`, for a flow or a
    data store `data`, and for a flow `source`, `destination` and `pair`.
    Expressions, filters, `if` and `for` work. `analyze` reports an unknown name, but
    only if the template uses it for an element. It doesn't find one inside of an
    `if` that is false.

    Profiles share their rules, so don't change the attributes of a rule. Write a
    new one with the same ID and pass it to `Profile.derive`.
    """

    id: str
    """The ID, which is the first part of the IDs of its threats."""
    target: type[E]
    """The element type. The rule is also for the types derived from it. It must be
    the type that declares the properties in the condition."""
    title: str
    """The template of the title."""
    when: Expr[bool] | None
    """The condition. Without one, every element of the target type gets a threat."""
    category: Enum | None
    """The category: a member of `Stride` or of an enum of your own."""
    addressed_by: list[Enum] | None
    """The kinds of the controls that address the threats, for
    `Threat.relevant_controls`.

    With `None`, they follow from a category of `Stride`: it is the security property
    that the threat violates, e.g. `ControlKind.INTEGRITY` for `Stride.TAMPERING`.
    Any other category has none then.
    """
    description: str
    """The template of the description."""
    references: Sequence[str]
    """References such as CAPEC or CWE IDs, as a list of strings."""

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
        self.references = as_strings(references)

    def __repr__(self) -> str:
        return f"Rule({self.id!r})"
