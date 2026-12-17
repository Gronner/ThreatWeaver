"""Stretch: can the type of an expression record which schema it belongs to?

`Prop.__get__` sees the owner class, so `FlowProps.encrypted` could be
`Expr[bool, FlowProps]`. With the scope contravariant, an expression over
`FlowProps` is valid for rules on `MyFlow` (subclass), but not for rules on a
type with an unrelated schema (ADR-0023, checked statically).
"""

from __future__ import annotations

from typing import Any, Generic, assert_type, overload

from typing_extensions import TypeVar

T = TypeVar("T")
S_contra = TypeVar("S_contra", contravariant=True)
S = TypeVar("S")
P = TypeVar("P", covariant=True)
P2 = TypeVar("P2")
O = TypeVar("O")  # noqa: E741


class Expr(Generic[T, S_contra]):
    def is_(self, value: T) -> Expr[bool, S_contra]: ...

    def __ge__(self, other: T) -> Expr[bool, S_contra]: ...

    # Combining two expressions needs a common scope.
    def __and__(self: Expr[bool, S], other: Expr[bool, S]) -> Expr[bool, S]: ...

    # Never called at runtime (`__and__` always works there). It lets pyright
    # solve the scope when the right operand is the narrower one.
    def __rand__(self: Expr[bool, S], other: Expr[bool, S]) -> Expr[bool, S]: ...


class Prop(Generic[T]):
    @overload
    def __get__(self, obj: None, owner: type[O]) -> Expr[T, O]: ...
    @overload
    def __get__(self, obj: object, owner: type[object]) -> T: ...
    def __get__(self, obj: object | None, owner: type[Any]) -> Any: ...


class Props: ...


class FlowProps(Props):
    encrypted: Prop[bool] = Prop()
    protocol: Prop[str] = Prop()


class MyFlowProps(FlowProps):
    retries: Prop[int] = Prop()


class WebAppProps(Props):
    audit_logging: Prop[bool] = Prop()


class Element(Generic[P]): ...


class ListExpr(Generic[T, S_contra]):
    # The predicate is about the related objects, it has its own scope.
    def any(self, predicate: Expr[bool, Any]) -> Expr[bool, S_contra]: ...


class Rel(Generic[T]):
    @overload
    def __get__(self, obj: None, owner: type[Element[P2]]) -> ListExpr[T, P2]: ...
    @overload
    def __get__(self, obj: object, owner: type[object]) -> list[T]: ...
    def __get__(self, obj: object | None, owner: type[Any]) -> Any: ...


class Asset:
    confidentiality: Prop[int] = Prop()


class Flow(Element[FlowProps]):
    data: Rel[Asset] = Rel()
    crosses_boundary: Prop[bool] = Prop()


class MyFlow(Element[MyFlowProps]):
    data: Rel[Asset] = Rel()


class WebApp(Element[WebAppProps]): ...


class ExternalEntity(Element[Props]): ...


PP = TypeVar("PP")


class Rule(Generic[PP]):
    def __init__(self, *, target: type[Element[PP]], when: Expr[bool, PP]) -> None: ...


assert_type(FlowProps.encrypted, Expr[bool, FlowProps])
assert_type(MyFlowProps.encrypted, Expr[bool, MyFlowProps])  # owner is the class used

Rule(target=Flow, when=FlowProps.encrypted.is_(False))  # fine
Rule(target=MyFlow, when=FlowProps.encrypted.is_(False))  # parent schema, fine
Rule(target=MyFlow, when=MyFlowProps.retries >= 3)  # fine
Rule(target=WebApp, when=WebAppProps.audit_logging.is_(False))  # fine
Rule(target=Flow, when=FlowProps.encrypted.is_(False) & FlowProps.protocol.is_("x"))
Rule(target=MyFlow, when=FlowProps.encrypted.is_(False) & (MyFlowProps.retries >= 3))

Rule(target=ExternalEntity, when=WebAppProps.audit_logging.is_(False))  # pyright: ignore  # X1 other schema
Rule(target=Flow, when=WebAppProps.audit_logging.is_(False))  # pyright: ignore  # X2
Rule(target=Flow, when=MyFlowProps.retries >= 3)  # pyright: ignore  # X3 child schema on parent type

# Element-level terms join the props scope through the owner's schema.
assert_type(Flow.data, ListExpr[Asset, FlowProps])
Rule(target=Flow, when=FlowProps.encrypted.is_(False) & Flow.data.any(Asset.confidentiality >= 3))
Rule(target=MyFlow, when=MyFlowProps.retries >= 3)
Rule(target=MyFlow, when=FlowProps.encrypted.is_(False) & MyFlow.data.any(Asset.confidentiality >= 3))
Rule(target=WebApp, when=FlowProps.encrypted.is_(False) & Flow.data.any(Asset.confidentiality >= 3))  # pyright: ignore  # X4
