"""Typed rule expressions.

An expression is a tree of `Node` objects. Building one evaluates nothing. The
tree is lowered to the IR (`threatweaver._lower`) and evaluated in the core.
"""

from __future__ import annotations

import contextlib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Never

if TYPE_CHECKING:
    from threatweaver.model import Asset


@dataclass(frozen=True, eq=False)
class Node:
    """One node of an expression tree.

    `eq=False` on purpose: the arguments can hold values whose `==` builds an
    expression.
    """

    op: str
    args: tuple[Any, ...] = ()


def lit(value: object) -> Node:
    """The node of a plain value."""
    return Node("lit", (value,))


def condition(value: object) -> Node:
    """The node of a condition or predicate.

    Anything but an expression becomes a `wrong` node, so that lowering can
    report it with its rule. A relation is an expression in the wrong place,
    which lowering and the core report.
    """
    if isinstance(value, (Expr, ListExpr, PairExpr)):
        return value.node
    return Node("wrong", (value,))


def _operand(value: object) -> Node:
    """The node of an operand, which is an expression or a plain value."""
    if isinstance(value, Expr):
        return value.node
    return lit(value)


def _compared(value: object) -> Node:
    """The right side of ``==`` and ``!=``. A relation raises, as on the left side."""
    if isinstance(value, _Related):
        raise TypeError(value._misuse)  # pyright: ignore[reportPrivateUsage]
    return _operand(value)


class Expr[T]:
    """A typed expression for the conditions of rules. `T` is the type of its value.

    A property on its class is one, e.g. `FlowProps.encrypted`. Comparisons and the
    operators ``&``, ``|`` and ``~`` make new ones:

    >>> from threatweaver import Asset, Flow, FlowProps, Level
    >>> secret = Flow.data.any(Asset.confidentiality >= Level.HIGH)
    >>> condition = ~FlowProps.encrypted & secret

    An expression has no value in Python. Using it with `and`, `or`, `not` or `if`
    raises `TypeError`.

    An expression about a property that is unset is *unknown*, and ``~`` keeps
    it unknown. A rule finds a threat unless its condition is false, so an unknown one
    finds a threat, too.
    """

    __slots__ = ("node",)

    def __init__(self, node: Node) -> None:
        self.node = node

    def __repr__(self) -> str:
        return f"Expr({self.node.op}, {self.node.args!r})"

    def __bool__(self) -> Never:
        # `if expr:` and `a and b` would silently drop the expression.
        raise TypeError("rule expressions have no truth value, use & | ~")

    # `==` yields an expression, so it can't keep the signature of `object`.
    # Static checkers don't check the operand of `==` (see ADR-0004).
    def __eq__(self, other: T) -> Expr[bool]:  # pyright: ignore[reportIncompatibleMethodOverride]
        """Whether the value is equal to `other`.

        Type checkers don't check the type of `other`. `is_` is the same with that
        check. Comparing with `Flow.pair` or a relation raises `TypeError`.
        """
        return Expr(Node("eq", (self.node, _compared(other))))

    def __ne__(self, other: T) -> Expr[bool]:  # pyright: ignore[reportIncompatibleMethodOverride]
        """Whether the value isn't equal to `other`.

        Type checkers don't check the type of `other`. Comparing with `Flow.pair` or
        a relation raises `TypeError`.
        """
        return Expr(Node("ne", (self.node, _compared(other))))

    __hash__ = None  # pyright: ignore[reportAssignmentType]

    def __lt__(self, other: T) -> Expr[bool]:
        """Whether the value is lower than `other`.

        The members of an enum are compared by their values if these are integers,
        else by the order in which the enum declares them.
        """
        return Expr(Node("lt", (self.node, _operand(other))))

    def __le__(self, other: T) -> Expr[bool]:
        """Whether the value is lower than `other` or equal to it."""
        return Expr(Node("le", (self.node, _operand(other))))

    def __gt__(self, other: T) -> Expr[bool]:
        """Whether the value is higher than `other`."""
        return Expr(Node("gt", (self.node, _operand(other))))

    def __ge__(self, other: T) -> Expr[bool]:
        """Whether the value is higher than `other` or equal to it."""
        return Expr(Node("ge", (self.node, _operand(other))))

    def is_(self, value: T) -> Expr[bool]:
        """Like ``==``, but type checkers check the type of `value`."""
        return Expr(Node("eq", (self.node, _operand(value))))

    def in_(self, values: Sequence[T]) -> Expr[bool]:
        """Whether the value is one of `values`."""
        # Lowering reports anything but a tuple with the rule. A string would
        # give its characters, although it is a `Sequence[str]` for pyright.
        items: object = values
        if not isinstance(values, str):
            with contextlib.suppress(TypeError):
                items = tuple(values)
        return Expr(Node("in", (self.node, lit(items))))

    def is_set(self) -> Expr[bool]:
        """Whether the property has a value or a default. Never unknown.

        Only a property has this, e.g. `FlowProps.encrypted.is_set()`.
        """
        return Expr(Node("is_set", (self.node,)))

    # Boolean logic is only available on boolean expressions.
    def __and__(self: Expr[bool], other: Expr[bool]) -> Expr[bool]:
        """Whether both conditions are true."""
        return Expr(Node("and", (self.node, _operand(other))))

    def __or__(self: Expr[bool], other: Expr[bool]) -> Expr[bool]:
        """Whether at least one of the conditions is true."""
        return Expr(Node("or", (self.node, _operand(other))))

    def __invert__(self: Expr[bool]) -> Expr[bool]:
        """Whether the condition is false. Unknown if the condition is unknown."""
        return Expr(Node("not", (self.node,)))


class _Related:
    """Base of the expressions for related objects, which aren't values."""

    __slots__ = ("node",)

    _misuse = ""
    """The message for a use as a value."""

    def __init__(self, node: Node) -> None:
        self.node = node

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.node.op}, {self.node.args!r})"

    def __bool__(self) -> Never:
        # `Flow.pair and b` would silently drop the left side.
        raise TypeError(self._misuse)

    # `Flow.pair == None` would be `False`, and the rule never match. pyright
    # reports such a comparison, but not if it sees an `__eq__`.
    if not TYPE_CHECKING:

        def __eq__(self, other: object) -> Never:
            raise TypeError(self._misuse)

        def __ne__(self, other: object) -> Never:
            raise TypeError(self._misuse)

    __hash__ = None  # pyright: ignore[reportAssignmentType]


class PairExpr(_Related):
    """The counterpart of a flow in the conditions of rules. `Flow.pair` is one.

    `is_set` asks whether the flow is paired, and `where` asks something about its
    counterpart. It has no value of its own: ``==``, ``!=``, `and`, `or`, `not` and
    `if` raise `TypeError`.
    """

    __slots__ = ()

    _misuse = "a pair has no value of its own, use is_set() or where()"

    def where(self, predicate: Expr[bool]) -> Expr[bool]:
        """Whether the predicate holds for the counterpart.

        The result is unknown for a flow without a counterpart, and a rule finds a
        threat then. So ask first whether there is one:

        >>> from threatweaver import Flow, FlowProps
        >>> condition = Flow.pair.is_set() & Flow.pair.where(~FlowProps.encrypted)
        """
        return Expr(Node("pair", (self.node, condition(predicate))))

    def is_set(self) -> Expr[bool]:
        """Whether the flow has a counterpart. Never unknown."""
        return Expr(Node("is_set", (self.node,)))


class ListExpr[T](_Related):
    """The related objects of an element in the conditions of rules.

    `T` is the type of the objects. A relation on its class is one, e.g.
    `Flow.data`. `any` and `all` ask something about the objects. It has no value of
    its own: ``==``, ``!=``, `and`, `or`, `not` and `if` raise `TypeError`.
    """

    __slots__ = ()

    _misuse = "a relation has no value of its own, use any() or all()"

    def any(self, predicate: Expr[bool]) -> Expr[bool]:
        """Whether the predicate holds for at least one of the objects.

        It is false if there are none.
        """
        return Expr(Node("any", (self.node, condition(predicate))))

    def all(self, predicate: Expr[bool]) -> Expr[bool]:
        """Whether the predicate holds for every one of the objects.

        It is true if there are none.
        """
        return Expr(Node("all", (self.node, condition(predicate))))

    def of_type[A: Asset](self, cls: type[A]) -> ListExpr[A]:
        """Only the assets of the type `cls` or of a type derived from it.

        The predicate of `any` and `all` can then use the properties of `cls`.
        """
        return ListExpr(Node("of_type", (self.node, cls)))
