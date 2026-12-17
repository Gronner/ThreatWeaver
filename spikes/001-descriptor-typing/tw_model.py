"""Built-in element types and schemas on top of `tw_sketch` (sketch of ch. 8)."""

from __future__ import annotations

from collections.abc import Sequence
from enum import IntEnum
from typing import Any, Generic

from tw_sketch import Element, Expr, Prop, Props, Rel, prop
from typing_extensions import TypeVar


class Level(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3


class DataAsset:
    confidentiality: Prop[Level] = prop(default=Level.LOW)

    def __init__(self, id: str, name: str, confidentiality: Level = Level.LOW) -> None:
        self.id = id
        self.name = name
        self.confidentiality = confidentiality


# -- schemas ----------------------------------------------------------------


class ProcessProps(Props):
    pass


class DataStoreProps(Props):
    pass


class FlowProps(Props):
    protocol: Prop[str] = prop(default="")
    encrypted: Prop[bool] = prop(default=False)
    authenticated: Prop[bool] = prop(default=False)


# -- element types ----------------------------------------------------------

ProcessPropsT = TypeVar(
    "ProcessPropsT", bound=ProcessProps, covariant=True, default=ProcessProps
)
FlowPropsT = TypeVar("FlowPropsT", bound=FlowProps, covariant=True, default=FlowProps)


class ExternalEntity(Element[Props]):
    pass


class Process(Element[ProcessPropsT]):
    pass


class DataStore(Element[DataStoreProps]):
    pass


class Flow(Element[FlowPropsT]):
    data: Rel[DataAsset] = Rel()
    # Derived from the boundary tree in the real design. A plain flag here.
    crosses_boundary: Prop[bool] = prop(default=False)

    def __init__(
        self,
        id: str,
        name: str,
        source: Element[Any],
        destination: Element[Any],
        *,
        data: Sequence[DataAsset] = (),
        props: FlowPropsT | None = None,
    ) -> None:
        super().__init__(id, name, props)
        self.source = source
        self.destination = destination
        self.data = data


# -- rules ------------------------------------------------------------------

E = TypeVar("E", bound=Element[Any])


class Rule(Generic[E]):
    def __init__(
        self, *, id: str, target: type[E], title: str, when: Expr[bool] | None = None
    ) -> None:
        self.id = id
        self.target = target
        self.when = when
        self.title = title
