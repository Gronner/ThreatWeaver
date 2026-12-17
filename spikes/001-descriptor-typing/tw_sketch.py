"""Throwaway sketch of the typed property and expression API (ADR-0004).

Runtime behavior is minimal: expressions record a tree, nothing is evaluated.
The point is what pyright makes of the signatures.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any, Generic, Never, dataclass_transform, overload

from typing_extensions import TypeVar

T = TypeVar("T")


# --------------------------------------------------------------------------
# Expressions
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class _Node:
    op: str
    args: tuple[object, ...] = ()


class Expr(Generic[T]):
    """A typed rule expression. `T` is the type of the value it yields."""

    def __init__(self, node: _Node) -> None:
        self.node = node

    def __repr__(self) -> str:
        return f"Expr({self.node.op}{self.node.args})"

    def __bool__(self) -> Never:
        # `if expr:` and `a and b` would silently drop the expression.
        raise TypeError("Rule expressions have no truth value, use & | ~")

    # `==` yields an expression, so it can't keep object's signature.
    def __eq__(self, other: T) -> Expr[bool]:  # pyright: ignore[reportIncompatibleMethodOverride]
        return Expr(_Node("eq", (self, other)))

    def __ne__(self, other: T) -> Expr[bool]:  # pyright: ignore[reportIncompatibleMethodOverride]
        return Expr(_Node("ne", (self, other)))

    __hash__ = None  # pyright: ignore[reportAssignmentType]

    def __lt__(self, other: T) -> Expr[bool]:
        return Expr(_Node("lt", (self, other)))

    def __le__(self, other: T) -> Expr[bool]:
        return Expr(_Node("le", (self, other)))

    def __gt__(self, other: T) -> Expr[bool]:
        return Expr(_Node("gt", (self, other)))

    def __ge__(self, other: T) -> Expr[bool]:
        return Expr(_Node("ge", (self, other)))

    def is_(self, value: T) -> Expr[bool]:
        return Expr(_Node("is", (self, value)))

    def is_set(self) -> Expr[bool]:
        return Expr(_Node("is_set", (self,)))

    def in_(self, values: Sequence[T]) -> Expr[bool]:
        return Expr(_Node("in", (self, tuple(values))))

    # Boolean logic is only available on boolean expressions.
    def __and__(self: Expr[bool], other: Expr[bool]) -> Expr[bool]:
        return Expr(_Node("and", (self, other)))

    def __or__(self: Expr[bool], other: Expr[bool]) -> Expr[bool]:
        return Expr(_Node("or", (self, other)))

    def __invert__(self: Expr[bool]) -> Expr[bool]:
        return Expr(_Node("not", (self,)))


class ListExpr(Generic[T]):
    """An expression yielding a collection of `T`, e.g. the data of a flow."""

    def __init__(self, node: _Node) -> None:
        self.node = node

    def any(self, predicate: Expr[bool]) -> Expr[bool]:
        return Expr(_Node("any", (self, predicate)))

    def all(self, predicate: Expr[bool]) -> Expr[bool]:
        return Expr(_Node("all", (self, predicate)))


# --------------------------------------------------------------------------
# Property descriptor
# --------------------------------------------------------------------------

_MISSING: Any = object()


class Prop(Generic[T]):
    """Class access yields an `Expr[T]`, instance access the plain `T`."""

    def __init__(self, *, default: T = _MISSING, required: bool = False) -> None:
        self.default = default
        self.required = required
        self.name = ""
        self.owner = ""

    def __set_name__(self, owner: type, name: str) -> None:
        self.name = name
        self.owner = owner.__qualname__

    @overload
    def __get__(self, obj: None, owner: type[object]) -> Expr[T]: ...
    @overload
    def __get__(self, obj: object, owner: type[object]) -> T: ...
    def __get__(self, obj: object | None, owner: type[object]) -> Expr[T] | T:
        if obj is None:
            return Expr(_Node("prop", (self.owner, self.name)))
        try:
            return obj.__dict__[self.name]
        except KeyError:
            if self.default is _MISSING:
                raise AttributeError(f"{self.name} is unset") from None
            return self.default

    def __set__(self, obj: object, value: T) -> None:
        obj.__dict__[self.name] = value


def prop(*, default: T = _MISSING, required: bool = False) -> Prop[T]:
    return Prop(default=default, required=required)


class Rel(Generic[T]):
    """A relation to other model objects, e.g. the data carried by a flow."""

    def __init__(self) -> None:
        self.name = ""

    def __set_name__(self, owner: type, name: str) -> None:
        self.name = name

    @overload
    def __get__(self, obj: None, owner: type[object]) -> ListExpr[T]: ...
    @overload
    def __get__(self, obj: object, owner: type[object]) -> list[T]: ...
    def __get__(self, obj: object | None, owner: type[object]) -> ListExpr[T] | list[T]:
        if obj is None:
            return ListExpr(_Node("rel", (owner.__qualname__, self.name)))
        return obj.__dict__.get(self.name, [])

    def __set__(self, obj: object, value: Sequence[T]) -> None:
        obj.__dict__[self.name] = list(value)


# --------------------------------------------------------------------------
# Property schemas
# --------------------------------------------------------------------------


@dataclass_transform(kw_only_default=True, field_specifiers=(prop,))
class Props:
    """Base class of property schemas. Subclasses get a keyword-only `__init__`."""

    def __init__(self, **values: Any) -> None:
        for name, value in values.items():
            setattr(self, name, value)

    def __iter__(self) -> Iterator[str]:
        return iter(self.__dict__)


PropsT = TypeVar("PropsT", bound=Props, covariant=True, default=Props)


# --------------------------------------------------------------------------
# Elements
# --------------------------------------------------------------------------


class Element(Generic[PropsT]):
    def __init__(self, id: str, name: str, props: PropsT | None = None) -> None:
        self.id = id
        self.name = name
        self._props = props

    @property
    def props(self) -> PropsT:
        assert self._props is not None
        return self._props
