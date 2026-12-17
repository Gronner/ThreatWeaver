"""The model: elements, assets, boundaries, components and the model itself."""

from __future__ import annotations

import builtins
import typing
from collections.abc import Iterator, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Generic, cast

import typing_extensions
from typing_extensions import TypeVar

from threatweaver._fields import Derived, Prop, Rel, Schema, prop
from threatweaver.errors import ModelError
from threatweaver.props import (
    DataStoreProps,
    ExternalEntityProps,
    FlowProps,
    Level,
    ProcessProps,
    Props,
)

if TYPE_CHECKING:
    from threatweaver.profiles import Profile

PropsT = TypeVar("PropsT", bound=Props, covariant=True, default=Props)
ExternalEntityPropsT = TypeVar(
    "ExternalEntityPropsT",
    bound=ExternalEntityProps,
    covariant=True,
    default=ExternalEntityProps,
)
ProcessPropsT = TypeVar(
    "ProcessPropsT", bound=ProcessProps, covariant=True, default=ProcessProps
)
DataStorePropsT = TypeVar(
    "DataStorePropsT", bound=DataStoreProps, covariant=True, default=DataStoreProps
)
FlowPropsT = TypeVar("FlowPropsT", bound=FlowProps, covariant=True, default=FlowProps)

_TYPE_VARS = (typing.TypeVar, typing_extensions.TypeVar)

# Constructors take a parameter named `id`, which shadows the builtin.
_oid = builtins.id


# --------------------------------------------------------------------------
# Assets
# --------------------------------------------------------------------------


class Asset(Schema):
    """Something worth protecting. Assets are model elements with an ID."""

    def __init__(self, id: str, name: str, *, description: str = "") -> None:
        self.id = id
        self.name = name
        self.description = description

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.id!r})"


class DataAsset(Asset):
    """Data that flows carry and data stores hold."""

    confidentiality: Prop[Level] = prop()

    def __init__(
        self,
        id: str,
        name: str,
        *,
        confidentiality: Level | None = None,
        description: str = "",
    ) -> None:
        super().__init__(id, name, description=description)
        if confidentiality is not None:
            self.confidentiality = confidentiality


# --------------------------------------------------------------------------
# DFD elements
# --------------------------------------------------------------------------


class Element(Generic[PropsT]):
    """A DFD element. Generic over its property schema (ADR-0004)."""

    def __init__(
        self,
        id: str,
        name: str,
        props: PropsT | None = None,
        *,
        description: str = "",
    ) -> None:
        self.id = id
        self.name = name
        self.description = description
        self._props = props
        self._component: Component | None = None

    @property
    def props(self) -> PropsT:
        if self._props is None:
            self._props = cast("PropsT", element_schema(type(self))())
        return self._props

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.id!r})"


class ExternalEntity(Element[ExternalEntityPropsT]):
    """An actor or system outside the control of the model."""


class Process(Element[ProcessPropsT]):
    """Something that transforms or routes data."""


class DataStore(Element[DataStorePropsT]):
    """Something that holds data at rest."""


class Flow(Element[FlowPropsT]):
    """A one-way flow of data from a source to a destination (ADR-0019)."""

    data: Rel[DataAsset] = Rel(DataAsset)
    crosses_boundary: Derived[bool] = Derived()

    def __init__(
        self,
        id: str,
        name: str,
        source: Element[Any],
        destination: Element[Any],
        *,
        data: Sequence[DataAsset] = (),
        props: FlowPropsT | None = None,
        pair: Flow[Any] | None = None,
        description: str = "",
    ) -> None:
        super().__init__(id, name, props, description=description)
        self.source = source
        self.destination = destination
        self.data = data
        self._pair: Flow[Any] | None = None
        if pair is not None:
            self.pair_with(pair)

    @property
    def pair(self) -> Flow[Any] | None:
        """The counterpart of a request/response pair."""
        return self._pair

    def pair_with(self, other: Flow[Any]) -> None:
        """Link this flow and `other` as request and response."""
        for flow, counterpart in ((self, other), (other, self)):
            if flow._pair is not None and flow._pair is not counterpart:
                raise ModelError(
                    [f"flow '{flow.id}' is already paired with '{flow._pair.id}'"]
                )
        self._pair = other
        other._pair = self


def element_schema(cls: type[Element[Any]]) -> type[Props]:
    """The property schema bound to an element type.

    It is the type argument given to the generic base (`Process[WebAppProps]`),
    or the default of the type variable (`Flow` means `Flow[FlowProps]`).
    """
    fallback: type[Props] | None = None
    for klass in cls.__mro__:
        for base in getattr(klass, "__orig_bases__", ()):
            origin = typing.get_origin(base)
            if not (isinstance(origin, type) and issubclass(origin, Element)):
                continue
            (arg,) = typing.get_args(base) or (None,)
            if isinstance(arg, type) and issubclass(arg, Props):
                return arg
            if isinstance(arg, _TYPE_VARS) and fallback is None:
                default = getattr(arg, "__default__", None)
                if isinstance(default, type) and issubclass(default, Props):
                    fallback = default
    return fallback or Props


# --------------------------------------------------------------------------
# Components and boundaries
# --------------------------------------------------------------------------


class Component:
    """A namespaced, reusable group of elements and flows.

    Element IDs inside a component are prefixed with the component's ID
    (`ota-eu/api`). An element that is a flow endpoint of the component belongs
    to it, unless it already belongs to another component. Connections to
    elements outside are made by flows outside, through ports.
    """

    def __init__(
        self,
        id: str,
        name: str,
        *,
        elements: Sequence[Element[Any]] = (),
        flows: Sequence[Flow[Any]] = (),
        components: Sequence[Component] = (),
        ports: Mapping[str, Element[Any]] | None = None,
        description: str = "",
    ) -> None:
        self.id = id
        self.name = name
        self.description = description
        self._parent: Component | None = None
        self._elements: list[Element[Any]] = []
        self._flows: list[Flow[Any]] = []
        self._components: list[Component] = []
        self._ports: dict[str, Element[Any]] = dict(ports or {})
        problems: list[str] = []
        for flow in flows:
            self._adopt(flow, problems)
            self._flows.append(flow)
        for element in elements:
            self._adopt(element, problems)
        for flow in flows:
            for endpoint in (flow.source, flow.destination):
                if endpoint._component is None:  # pyright: ignore[reportPrivateUsage]
                    self._adopt(endpoint, problems)
        for component in components:
            if component._parent is not None and component._parent is not self:
                problems.append(
                    f"component '{component.id}' already belongs to"
                    f" '{component._parent.id}'"
                )
            else:
                component._parent = self
                self._components.append(component)
        members = {_oid(e) for e in self._elements}
        nested = {_oid(e) for c in self._components for e in c.all_elements()}
        for port_name, port in self._ports.items():
            if _oid(port) not in members and _oid(port) not in nested:
                problems.append(
                    f"port '{port_name}' of component '{id}' exposes '{port.id}',"
                    " which isn't part of the component"
                )
        if problems:
            raise ModelError(problems)

    def _adopt(self, element: Element[Any], problems: list[str]) -> None:
        owner = element._component  # pyright: ignore[reportPrivateUsage]
        if owner is not None and owner is not self:
            problems.append(
                f"'{element.id}' already belongs to component '{owner.id}'"
                f" and can't also belong to '{self.id}'"
            )
            return
        element._component = self  # pyright: ignore[reportPrivateUsage]
        if not isinstance(element, Flow) and element not in self._elements:
            self._elements.append(element)

    def port(self, name: str) -> Element[Any]:
        """The element exposed under `name`, to connect outer flows to it."""
        try:
            return self._ports[name]
        except KeyError:
            raise KeyError(f"component '{self.id}' has no port '{name}'") from None

    def all_elements(self) -> Iterator[Element[Any]]:
        """DFD elements (without flows) of this component and nested ones."""
        yield from self._elements
        for component in self._components:
            yield from component.all_elements()

    def __repr__(self) -> str:
        return f"Component({self.id!r})"


class Boundary:
    """A trust boundary. Boundaries nest (ADR-0018)."""

    def __init__(
        self,
        id: str,
        name: str,
        children: Sequence[Element[Any] | Component | Boundary] = (),
        *,
        description: str = "",
    ) -> None:
        self.id = id
        self.name = name
        self.description = description
        self.children = list(children)

    def __repr__(self) -> str:
        return f"Boundary({self.id!r})"


# --------------------------------------------------------------------------
# Model
# --------------------------------------------------------------------------


class Model:
    """A threat model, built from explicitly passed values (ADR-0003).

    Everything reachable from the given flows, elements, components and
    boundaries is part of the model: flow endpoints, carried data assets,
    boundary children and complete components.
    """

    def __init__(
        self,
        id: str,
        name: str,
        *,
        profile: Profile | None = None,
        flows: Sequence[Flow[Any]] = (),
        elements: Sequence[Element[Any]] = (),
        components: Sequence[Component] = (),
        boundaries: Sequence[Boundary] = (),
        description: str = "",
    ) -> None:
        self.id = id
        self.name = name
        self.description = description
        self.profile = profile
        self.flows = list(flows)
        self.elements = list(elements)
        self.components = list(components)
        self.boundaries = list(boundaries)
