"""The model: elements, assets, boundaries, components and the model itself."""

from __future__ import annotations

import contextlib
import inspect
import typing
from collections.abc import Iterable, Iterator, Mapping, Sequence
from enum import Enum
from typing import (
    TYPE_CHECKING,
    Any,
    Generic,
    NamedTuple,
    cast,
    dataclass_transform,
    overload,
)

import typing_extensions
from typing_extensions import TypeVar

from threatweaver._fields import (
    Affected,
    Counterpart,
    Derived,
    Prop,
    Rel,
    Schema,
    as_items,
    as_strings,
    id_text,
    object_id,
    prop,
    shown,
    wrong_item,
)
from threatweaver.errors import ModelError
from threatweaver.lints import LintConfig
from threatweaver.props import (
    DataStoreProps,
    ExternalEntityProps,
    FlowProps,
    Level,
    ProcessProps,
    Props,
)
from threatweaver.rating import RatingScheme, RatingT, SchemeRatingT, SimpleRating

if TYPE_CHECKING:
    from threatweaver.profiles import Profile
    from threatweaver.rules import ManualThreat

__all__ = [
    "Asset",
    "Assumption",
    "AssumptionStatus",
    "Boundary",
    "Component",
    "Control",
    "ControlKind",
    "DataStore",
    "Element",
    "ExternalEntity",
    "Flow",
    "Model",
    "Process",
    "RequestResponse",
    "request_response",
]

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


# --------------------------------------------------------------------------
# Assets
# --------------------------------------------------------------------------


def _positional(*, kw_only: bool) -> Any:
    """Field specifier for the type checkers: `id` and `name` are positional.

    It is never called. It only appears in the `dataclass_transform` of
    `AssetBase`, so pyright gives the subclasses of `Asset` a constructor
    `(id, name, *, description, <typed properties>)`.
    """
    raise NotImplementedError


@dataclass_transform(kw_only_default=True, field_specifiers=(_positional,))
class AssetBase(Schema):
    """Base of `Asset`, so that its subclasses get a typed constructor.

    `prop` is not a field specifier here, as for `Props`: the properties of a
    subclass are keyword-only arguments typed by their `Prop[T]`. `required`
    isn't checked statically.
    """

    def __init_subclass__(cls, **options: Any) -> None:
        super().__init_subclass__(**options)
        # The property would replace the owner of the asset, which its ID needs.
        # Lowering couldn't report it with a correct ID, so it raises here.
        if isinstance(inspect.getattr_static(cls, "component"), Prop):
            raise TypeError(
                f"the property 'component' of {cls.__qualname__} hides an attribute"
                " of Asset, use another name"
            )

    def __init__(
        self, id: str, name: str, *, description: str = "", **values: Any
    ) -> None:
        self.id = id
        self.name = name
        self.description = description
        self._component: Component | None = None
        self._store(values)

    @property
    def component(self) -> Component | None:
        """The component that owns this asset, set by `Component(assets=[...])`."""
        return self._component

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.id!r})"


class Asset(AssetBase):
    """Something worth protecting: data, user safety, firmware IP, reputation.

    Flows carry assets and data stores hold them (`data=[...]`). Any element can
    name the assets it affects with `assets=[...]`, and `Model(assets=[...])`
    adds assets that no element names.

    The levels `confidentiality`, `integrity` and `availability` say how much this
    security property matters for the asset. They are optional. Rules can't tell the
    value of one that is unset.

    A subclass adds typed properties, as `Props` does. Its constructor takes them as
    keyword arguments, too:

    >>> from enum import Enum
    >>> from threatweaver import Asset, Prop, prop
    >>> class Severity(Enum):
    ...     MINOR = 1
    ...     SEVERE = 2
    >>> class SafetyAsset(Asset):
    ...     severity: Prop[Severity] = prop()
    >>> injury = SafetyAsset("injury", "Injury", severity=Severity.SEVERE)
    >>> injury.severity.name
    'SEVERE'

    A property can't have the name `component`: defining such a class raises
    `TypeError`.
    """

    if TYPE_CHECKING:
        id: str = _positional(kw_only=False)
        """The ID without the path of the component that owns the asset."""
        name: str = _positional(kw_only=False)
        """The name in threats and reports."""
    description: str = ""
    """The description in reports."""
    confidentiality: Prop[Level] = prop()
    """How much it matters that nobody reads it without permission."""
    integrity: Prop[Level] = prop()
    """How much it matters that nobody changes it without permission."""
    availability: Prop[Level] = prop()
    """How much it matters that it is there when it is needed."""


ASSET_ATTRIBUTES = ("id", "name", "description")
"""What every asset has besides its properties."""


# --------------------------------------------------------------------------
# Controls
# --------------------------------------------------------------------------


class ControlKind(Enum):
    """The security property that a control provides.

    The members are the six properties that STRIDE threats violate. They are coarse
    on purpose. What a control does exactly is said by its name, description and
    evidence. A control can also have members of an enum of your own as kinds.
    """

    AUTHENTICATION = "authentication"
    INTEGRITY = "integrity"
    NON_REPUDIATION = "non-repudiation"
    CONFIDENTIALITY = "confidentiality"
    AVAILABILITY = "availability"
    AUTHORIZATION = "authorization"


class Control:
    """A security measure. Attach it to elements with `controls=[...]`.

    A control never removes a threat. The threats of its elements list it, and a
    `Mitigate` can refer to it.

    A component can own a control (`Component(controls=[...])`). The path of the
    component is then in front of its ID. The ID of a control without an owner must
    be unique in the model.
    """

    id: str
    """The ID without the path of the component that owns the control."""
    name: str
    """The name in reports."""
    description: str
    """The description in reports."""
    kinds: list[Enum]
    """The security properties it provides: members of `ControlKind` or of an enum
    of your own. A threat shows the controls whose kinds address it."""
    evidence: Sequence[str]
    """References to documents, tickets or test reports, as a list of strings."""

    def __init__(
        self,
        id: str,
        name: str,
        *,
        description: str = "",
        kinds: Sequence[Enum] = (),
        evidence: Sequence[str] = (),
    ) -> None:
        self.id = id
        self.name = name
        self.description = description
        self.kinds = as_items(kinds)
        self.evidence = as_strings(evidence)
        self._component: Component | None = None

    @property
    def component(self) -> Component | None:
        """The component that owns this control, set by `Component(controls=[...])`."""
        return self._component

    def __repr__(self) -> str:
        return f"Control({self.id!r})"


# --------------------------------------------------------------------------
# DFD elements
# --------------------------------------------------------------------------


class Element(Generic[PropsT]):
    """An element of the data flow diagram.

    It is the base of `ExternalEntity`, `Process`, `DataStore` and `Flow`. To add
    properties, derive a type from one of these four and give it a schema, as `Props`
    shows. The type parameter is the property schema.
    """

    id: str
    """The ID without the path of its component. It has lower case letters, digits and
    `-`."""
    name: str
    """The name in threats and reports."""
    description: str
    """The description in reports."""
    controls: list[Control]
    """The controls that protect it."""
    assets: Rel[Asset] = Rel(Asset)
    """The assets that it affects without carrying or holding them.

    On the class, as `Element.assets`, it is a `ListExpr` for rules.
    """
    affected_assets: Affected[Asset] = Affected(Asset)
    """All assets that it carries, holds or affects, each once.

    On the class, as `Element.affected_assets`, it is a `ListExpr` for rules. It
    can't be set, which raises `AttributeError`.
    """

    def __init__(
        self,
        id: str,
        name: str,
        props: PropsT | None = None,
        *,
        description: str = "",
        assets: Sequence[Asset] = (),
        controls: Sequence[Control] = (),
    ) -> None:
        self.id = id
        self.name = name
        self.description = description
        self.assets = as_items(assets)
        self.controls = as_items(controls)
        self._props = props
        self._component: Component | None = None

    @property
    def props(self) -> PropsT:
        """The properties. Without `props` in the constructor, only those with a default
        in the schema have a value."""
        if self._props is None:
            self._props = cast("PropsT", element_schema(type(self))())
        return self._props

    @property
    def component(self) -> Component | None:
        """The component that this element belongs to."""
        return self._component

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.id!r})"


class ExternalEntity(Element[ExternalEntityPropsT]):
    """A person or a system outside of the system that you model."""


class Process(Element[ProcessPropsT]):
    """Something that processes or routes data, e.g. a service."""


class DataStore(Element[DataStorePropsT]):
    """Something that keeps data, e.g. a database."""

    data: Rel[Asset] = Rel(Asset)
    """The assets that it holds. A flow into it doesn't add any.

    On the class, as `DataStore.data`, it is a `ListExpr` for rules.
    """

    def __init__(
        self,
        id: str,
        name: str,
        props: DataStorePropsT | None = None,
        *,
        data: Sequence[Asset] = (),
        description: str = "",
        assets: Sequence[Asset] = (),
        controls: Sequence[Control] = (),
    ) -> None:
        super().__init__(
            id, name, props, description=description, assets=assets, controls=controls
        )
        self.data = as_items(data)


class Flow(Element[FlowPropsT]):
    """A flow of data in one direction, from a source to a destination.

    `request_response` creates two flows for a request and its response. The argument
    `pair` and `pair_with` pair two flows that exist already. Both raise `ModelError`
    if the other one isn't a flow, is the flow itself, or if one of the two already
    has another counterpart.
    """

    source: Element[Any]
    """The element that sends the data."""
    destination: Element[Any]
    """The element that receives the data."""
    data: Rel[Asset] = Rel(Asset)
    """The assets that it carries.

    On the class, as `Flow.data`, it is a `ListExpr` for rules.
    """
    crosses_boundary: Derived[bool] = Derived()
    """Whether the flow leaves or enters a trust boundary.

    Only the conditions of rules can use it, as `Flow.crosses_boundary`. Reading it
    on an instance raises `AttributeError`.
    """
    pair: Counterpart[Flow[Any]] = Counterpart()
    """The counterpart in a pair of request and response, or `None`.

    On the class, as `Flow.pair`, it is a `PairExpr` for rules. Setting it raises
    `AttributeError`, use `pair_with`.
    """

    def __init__(
        self,
        id: str,
        name: str,
        source: Element[Any],
        destination: Element[Any],
        *,
        data: Sequence[Asset] = (),
        props: FlowPropsT | None = None,
        pair: Flow[Any] | None = None,
        description: str = "",
        assets: Sequence[Asset] = (),
        controls: Sequence[Control] = (),
    ) -> None:
        super().__init__(
            id, name, props, description=description, assets=assets, controls=controls
        )
        self.source = source
        self.destination = destination
        self.data = as_items(data)
        self._pair: Flow[Any] | None = None
        if pair is not None:
            self.pair_with(pair)

    def pair_with(self, other: Flow[Any]) -> None:
        """Make this flow and `other` a pair of request and response.

        Raises `ModelError` if `other` isn't a flow or is this flow, or if one of the
        two already has another counterpart.
        """
        if not isinstance(cast("object", other), Flow):
            raise ModelError(
                [f"flow '{id_text(self.id)}': the pair {shown(other)} is not a flow"]
            )
        if other is self:
            raise ModelError([f"flow '{id_text(self.id)}' can't be paired with itself"])
        for flow, counterpart in ((self, other), (other, self)):
            if flow._pair is not None and flow._pair is not counterpart:
                raise ModelError(
                    [
                        f"flow '{id_text(flow.id)}' is already paired with"
                        f" '{id_text(flow._pair.id)}'"
                    ]
                )
        self._pair = other
        other._pair = self


class RequestResponse(NamedTuple):
    """The two flows of a request and its response. `request_response` returns it."""

    request: Flow[Any]
    """The flow from the source to the destination."""
    response: Flow[Any]
    """The flow back, from the destination to the source."""


def _with_suffix(text: str, suffix: str) -> str:
    """The text with a suffix. Anything but a string stays, for lowering to report."""
    return text + suffix if isinstance(cast("object", text), str) else text


def request_response(
    id: str,
    name: str,
    source: Element[Any],
    destination: Element[Any],
    *,
    data: Sequence[Asset] = (),
    response_data: Sequence[Asset] = (),
    props: FlowProps | None = None,
    response_props: FlowProps | None = None,
    assets: Sequence[Asset] = (),
    response_assets: Sequence[Asset] = (),
    controls: Sequence[Control] = (),
    response_controls: Sequence[Control] = (),
    description: str = "",
) -> RequestResponse:
    """Create the flows of a request and its response, as a pair.

    >>> from threatweaver import ExternalEntity, Process, request_response
    >>> customer = ExternalEntity("customer", "Customer")
    >>> api = Process("api", "API")
    >>> request, response = request_response("order", "Order", customer, api)
    >>> request.id, response.id
    ('order-request', 'order-response')
    >>> response.name
    'Order (response)'

    The request runs from `source` to `destination`, the response back. Pass both to
    the model or to a component. Each has its own properties and threats.

    `response_data`, `response_props`, `response_assets` and `response_controls` are
    for the response, `data`, `props`, `assets` and `controls` only for the request.
    So the response doesn't get the properties of the request. The description is
    for both.
    """
    request = Flow(
        _with_suffix(id, "-request"),
        _with_suffix(name, " (request)"),
        source,
        destination,
        data=data,
        props=props,
        description=description,
        assets=assets,
        controls=controls,
    )
    response = Flow(
        _with_suffix(id, "-response"),
        _with_suffix(name, " (response)"),
        destination,
        source,
        data=response_data,
        props=response_props,
        description=description,
        assets=response_assets,
        controls=response_controls,
        pair=request,
    )
    return RequestResponse(request, response)


def element_schema(cls: type[Element[Any]]) -> type[Props]:
    """The property schema bound to an element type.

    It is the type argument that reaches `Element` (`Process[WebAppProps]`), also
    through the type parameters of the classes in between. A parameter that is
    still open counts as its default (`Flow` means `Flow[FlowProps]`), else as its
    bound.
    """
    fallback: type[Props] | None = None
    for klass in cls.__mro__:
        for base in getattr(klass, "__orig_bases__", ()):
            argument = _schema_argument(base)
            if (schema := _as_schema(argument)) is not None:
                return schema
            if isinstance(argument, _TYPE_VARS) and fallback is None:
                fallback = _schema_of_parameter(argument)
    return fallback or Props


def _as_schema(value: object) -> type[Props] | None:
    return value if isinstance(value, type) and issubclass(value, Props) else None


def _schema_argument(base: object) -> object:
    """What a generic base passes on to `Element`: a schema or a type parameter.

    `AuditProps` for `Worker[AuditProps, str]` with `class Worker[P, J](Process[P])`.
    `None` if the base is no element type or has no type arguments.
    """
    origin: Any = typing.get_origin(base)
    if not (isinstance(origin, type) and issubclass(origin, Element)):
        return None
    arguments = typing.get_args(base)
    if origin is Element:
        return arguments[0]
    generic = cast("Any", origin)
    for parent in generic.__orig_bases__:
        argument = _schema_argument(parent)
        if isinstance(argument, _TYPE_VARS):
            return _argument_of(argument, generic.__parameters__, arguments)
        if argument is not None:
            return argument
    return None


def _argument_of(
    parameter: object, parameters: Sequence[object], arguments: Sequence[object]
) -> object:
    """The argument a type parameter is given, or the parameter if it has none."""
    index = next(i for i, other in enumerate(parameters) if other is parameter)
    if any(isinstance(other, typing.TypeVarTuple) for other in parameters[:index]):
        # A variadic parameter takes any number of arguments, and a class has at
        # most one. So the ones after it are counted from the end.
        index += len(arguments) - len(parameters)
    return arguments[index] if index < len(arguments) else parameter


def _schema_of_parameter(parameter: Any) -> type[Props] | None:
    """The default of a type parameter, else its bound, if that is a schema."""
    for name in ("__default__", "__bound__"):
        # Python evaluates them on access. A name that is only imported for the
        # type checkers doesn't exist then.
        with contextlib.suppress(NameError):
            schema = _as_schema(getattr(parameter, name, None))
            if schema is not None:
                return schema
    return None


# --------------------------------------------------------------------------
# Components and boundaries
# --------------------------------------------------------------------------


def _distinct[T](items: Iterable[T]) -> list[T]:
    """The items without repeats of the same object, in their order."""
    found: list[T] = []
    for item in items:
        if not any(item is other for other in found):
            found.append(item)
    return found


class Component:
    """A group of elements and flows that can be used several times.

    The ID of the component is in front of the IDs of its elements, e.g.
    ``ota-eu/api``. So a function that creates a component can be called twice in one
    model. Components can be nested.

    The elements of a component are those in `elements` and `flows`, and the ends of
    these flows that don't belong to another component. An element belongs to one
    component only.

    A flow to an element outside is created outside of the component, too. It
    connects to a port:

    >>> from threatweaver import Component, ExternalEntity, Flow, Process
    >>> api, worker = Process("api", "API"), Process("worker", "Worker")
    >>> jobs = Flow("jobs", "Jobs", api, worker)
    >>> backend = Component("backend", "Backend", flows=[jobs], ports={"api": api})
    >>> customer = ExternalEntity("customer", "Customer")
    >>> order = Flow("order", "Order", customer, backend.port("api"))

    A component owns the `controls` and `assets` that it is given, and its ID is in
    front of theirs, too. A control or an asset that an element only uses doesn't
    belong to the component.

    Raises `ModelError` with all problems if an argument isn't a list of the right
    objects, if one of them already belongs to another component, or if a port isn't
    an element of the component. The objects stay free then.
    """

    id: str
    """The ID without the path of the enclosing component."""
    name: str
    """The name in reports."""
    description: str
    """The description in reports."""

    def __init__(
        self,
        id: str,
        name: str,
        *,
        elements: Sequence[Element[Any]] = (),
        flows: Sequence[Flow[Any]] = (),
        components: Sequence[Component] = (),
        ports: Mapping[str, Element[Any]] | None = None,
        controls: Sequence[Control] = (),
        assets: Sequence[Asset] = (),
        description: str = "",
    ) -> None:
        self.id = id
        self.name = name
        self.description = description
        self._parent: Component | None = None
        self._elements: list[Element[Any]] = []
        self._flows: list[Flow[Any]] = []
        self._components: list[Component] = []
        self._ports: dict[str, Element[Any]] = {}
        self._controls: list[Control] = []
        self._assets: list[Asset] = []

        # First pass: decide what belongs to this component, assign nothing.
        problems: list[str] = []
        claimed: list[Element[Any]] = []
        try:
            self._ports = {} if ports is None else dict(ports)
        except (TypeError, ValueError):
            problems.append(
                f"component '{id_text(id)}': the ports must be a mapping of names to"
                " elements,"
                f" got {shown(ports)}"
            )

        def checked[T](items: Iterable[Any], cls: type[T], kind: str) -> list[T]:
            """The items of the right type. Each wrong one is a problem."""
            right: list[T] = []
            for item in as_items(items):
                if isinstance(item, cls):
                    right.append(item)
                else:
                    problems.append(
                        f"component '{id_text(id)}': {wrong_item(item, kind)}"
                    )
            return right

        elements = checked(elements, Element, "an element")
        flows = checked(flows, Flow, "a flow")
        components = checked(components, Component, "a component")
        controls = _distinct(checked(controls, Control, "a control"))
        assets = _distinct(checked(assets, Asset, "an asset"))
        for kind, owned in (("control", controls), ("asset", assets)):
            for item in owned:
                if item.component is not None:
                    problems.append(
                        f"{kind} '{id_text(item.id)}' already belongs to component"
                        f" '{id_text(item.component.id)}' and can't also belong to"
                        f" '{id_text(id)}'"
                    )

        def claim(element: Element[Any], explicit: bool) -> None:
            if any(element is other for other in claimed):
                return
            owner = element.component
            if owner is None:
                claimed.append(element)
            elif explicit:
                problems.append(
                    f"'{id_text(element.id)}' already belongs to component"
                    f" '{id_text(owner.id)}'"
                    f" and can't also belong to '{id_text(id)}'"
                )

        own_flows: list[Flow[Any]] = []
        for item in [
            *flows,
            *(element for element in elements if isinstance(element, Flow)),
        ]:
            if not any(item is other for other in own_flows):
                own_flows.append(item)
        for flow in own_flows:
            claim(flow, explicit=True)
        for element in elements:
            if not isinstance(element, Flow):
                claim(element, explicit=True)
        for flow in own_flows:
            for endpoint in (flow.source, flow.destination):
                # Lowering reports an endpoint that isn't an element.
                if isinstance(cast("object", endpoint), Element) and not isinstance(
                    endpoint, Flow
                ):
                    claim(endpoint, explicit=False)
        for component in components:
            if component._parent is not None:
                problems.append(
                    f"component '{id_text(component.id)}' already belongs to"
                    f" '{id_text(component._parent.id)}'"
                )
        members = {
            object_id(element) for element in claimed if not isinstance(element, Flow)
        }
        nested = {
            object_id(element)
            for component in components
            for element in component.all_elements()
        }
        for port_name, port in self._ports.items():
            if not isinstance(cast("object", port_name), str):
                problems.append(
                    f"component '{id_text(id)}': the name of a port must be a string,"
                    f" got {shown(port_name)}"
                )
            if not isinstance(cast("object", port), Element):
                problems.append(
                    f"component '{id_text(id)}': the port '{id_text(port_name)}'"
                    f" exposes {shown(port)},"
                    " which is not an element"
                )
            elif isinstance(port, Flow):
                problems.append(
                    f"port '{id_text(port_name)}' of component '{id_text(id)}'"
                    f" exposes the flow '{id_text(port.id)}'"
                    " (a port is an element that flows connect to)"
                )
            elif object_id(port) not in members and object_id(port) not in nested:
                problems.append(
                    f"port '{id_text(port_name)}' of component '{id_text(id)}'"
                    f" exposes '{id_text(port.id)}',"
                    " which isn't part of the component"
                )
        if problems:
            # Each once, also if a wrong item is listed twice.
            raise ModelError(list(dict.fromkeys(problems)))

        # Second pass: assign.
        for element in claimed:
            element._component = self  # pyright: ignore[reportPrivateUsage]
            if not isinstance(element, Flow):
                self._elements.append(element)
        self._flows = own_flows
        for control in controls:
            control._component = self  # pyright: ignore[reportPrivateUsage]
        for asset in assets:
            asset._component = self  # pyright: ignore[reportPrivateUsage]
        self._controls = controls
        self._assets = assets
        for component in components:
            component._parent = self
            self._components.append(component)

    @property
    def parent(self) -> Component | None:
        """The component that this one is nested in."""
        return self._parent

    @property
    def elements(self) -> tuple[Element[Any], ...]:
        """The elements that belong to this component, without flows and without those
        of nested components."""
        return tuple(self._elements)

    @property
    def flows(self) -> tuple[Flow[Any], ...]:
        """The flows that belong to this component, without those of nested ones."""
        return tuple(self._flows)

    @property
    def components(self) -> tuple[Component, ...]:
        """The nested components."""
        return tuple(self._components)

    @property
    def controls(self) -> tuple[Control, ...]:
        """The controls that this component owns."""
        return tuple(self._controls)

    @property
    def assets(self) -> tuple[Asset, ...]:
        """The assets that this component owns."""
        return tuple(self._assets)

    @property
    def ports(self) -> dict[str, Element[Any]]:
        """The elements that flows from outside can connect to, by the name of the
        port."""
        return dict(self._ports)

    def port(self, name: str) -> Element[Any]:
        """The element with this port, as an end of a flow from outside.

        Raises `KeyError` if there is no such port.
        """
        try:
            return self._ports[name]
        except KeyError:
            raise KeyError(
                f"component '{id_text(self.id)}' has no port '{name}'"
            ) from None

    def all_elements(self) -> Iterator[Element[Any]]:
        """DFD elements (without flows) of this component and nested ones."""
        yield from self._elements
        for component in self._components:
            yield from component.all_elements()

    def __repr__(self) -> str:
        return f"Component({self.id!r})"


class Boundary:
    """A trust boundary around elements, components and other boundaries.

    An element is in one boundary only, apart from the boundaries around that one.
    """

    id: str
    """The ID, which must be unique in the model. Unlike the ID of an element, it
    doesn't get the path of a component."""
    name: str
    """The name in reports."""
    description: str
    """The description in reports."""
    children: list[Element[Any] | Component | Boundary]
    """What is inside. A component stands for all of its elements."""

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
        self.children = as_items(children)

    def __repr__(self) -> str:
        return f"Boundary({self.id!r})"


# --------------------------------------------------------------------------
# Assumptions
# --------------------------------------------------------------------------


class AssumptionStatus(Enum):
    """Whether an assumption has been checked, and what the check found."""

    UNVALIDATED = "unvalidated"
    """Nobody has checked it yet."""
    VALIDATED = "validated"
    """It has been checked and is true."""
    INVALID = "invalid"
    """It has been checked and is wrong."""


type Related = Element[Any] | Component | Boundary | Asset | Control
"""A model element an assumption can relate to."""


class Assumption:
    """Something that the model takes for granted. Pass it to the model:
    `Model(assumptions=[...])`.

    A treatment can say that it relies on an assumption, e.g.
    `Mitigate(..., assumptions=[...])`.
    """

    id: str
    """The ID, which must be unique in the model. Unlike the ID of an element, it
    doesn't get the path of a component."""
    name: str
    """The assumption in a few words."""
    status: AssumptionStatus
    """Whether it has been checked."""
    description: str
    """The description in reports."""
    relates_to: list[Related]
    """What it is about. These objects must be a part of the model already, since the
    assumption doesn't add them."""
    evidence: Sequence[str]
    """References to tickets or documents, as a list of strings."""

    def __init__(
        self,
        id: str,
        name: str,
        *,
        status: AssumptionStatus = AssumptionStatus.UNVALIDATED,
        description: str = "",
        relates_to: Sequence[Related] = (),
        evidence: Sequence[str] = (),
    ) -> None:
        self.id = id
        self.name = name
        self.status = status
        self.description = description
        self.relates_to = as_items(relates_to)
        self.evidence = as_strings(evidence)

    def __repr__(self) -> str:
        return f"Assumption({self.id!r})"


# --------------------------------------------------------------------------
# Model
# --------------------------------------------------------------------------


class Model(Generic[RatingT]):
    """A threat model. Pass it to `analyze` to find its threats.

    The model has everything that its flows, elements, components and boundaries lead
    to: the ends of the flows, the assets and controls of the elements, what is inside
    of the boundaries and the complete components. So `elements`, `components` and
    `assets` are only needed for what nothing else names. Assumptions and manual
    threats always have to be passed.

    An element brings the component that owns it into the model, but an asset or a
    control doesn't. If the model uses one and nothing else leads to its component,
    pass the component in `components`. Otherwise `analyze` raises `ModelError`.

    The ratings of its threats use one scheme: `rating_scheme` if it is given, else the
    one of the profile, else the simple scheme (`threatweaver.rating.simple`). The
    type parameter `RatingT` is the rating class of that scheme.

    Creating a model checks nothing. `analyze` does, and raises `ModelError` with the
    problems that it found.
    """

    id: str
    """The ID: any text that isn't empty."""
    name: str
    """The name in reports."""
    description: str
    """The description in reports."""
    profile: Profile[Any] | None
    """The profile. Without one, the model only has its manual threats."""
    rating_scheme: RatingScheme[Any, Any] | None
    """The scheme that replaces the one of the profile, or `None`."""
    lints: LintConfig
    """The levels of lints that the model sets."""
    flows: list[Flow[Any]]
    """The flows that were passed, without those of components."""
    elements: list[Element[Any]]
    """The elements that were passed."""
    components: list[Component]
    """The components that were passed."""
    boundaries: list[Boundary]
    """The trust boundaries that were passed, without nested ones."""
    assumptions: list[Assumption]
    """The assumptions."""
    threats: list[ManualThreat]
    """The manual threats. `Analysis.threats` has these and those of the rules."""
    assets: list[Asset]
    """The assets that were passed."""

    @overload
    def __init__(
        self: Model[SimpleRating],
        id: str,
        name: str,
        *,
        profile: None = None,
        rating_scheme: None = None,
        flows: Sequence[Flow[Any]] = (),
        elements: Sequence[Element[Any]] = (),
        components: Sequence[Component] = (),
        boundaries: Sequence[Boundary] = (),
        assumptions: Sequence[Assumption] = (),
        threats: Sequence[ManualThreat] = (),
        assets: Sequence[Asset] = (),
        description: str = "",
        lints: LintConfig | None = None,
    ) -> None: ...
    @overload
    def __init__(
        self: Model[SchemeRatingT],
        id: str,
        name: str,
        *,
        profile: Profile[SchemeRatingT],
        rating_scheme: None = None,
        flows: Sequence[Flow[Any]] = (),
        elements: Sequence[Element[Any]] = (),
        components: Sequence[Component] = (),
        boundaries: Sequence[Boundary] = (),
        assumptions: Sequence[Assumption] = (),
        threats: Sequence[ManualThreat] = (),
        assets: Sequence[Asset] = (),
        description: str = "",
        lints: LintConfig | None = None,
    ) -> None: ...
    @overload
    def __init__(
        self: Model[SchemeRatingT],
        id: str,
        name: str,
        *,
        profile: Profile[Any] | None = None,
        rating_scheme: RatingScheme[SchemeRatingT, Any],
        flows: Sequence[Flow[Any]] = (),
        elements: Sequence[Element[Any]] = (),
        components: Sequence[Component] = (),
        boundaries: Sequence[Boundary] = (),
        assumptions: Sequence[Assumption] = (),
        threats: Sequence[ManualThreat] = (),
        assets: Sequence[Asset] = (),
        description: str = "",
        lints: LintConfig | None = None,
    ) -> None: ...
    def __init__(
        self,
        id: str,
        name: str,
        *,
        profile: Profile[Any] | None = None,
        rating_scheme: RatingScheme[Any, Any] | None = None,
        flows: Sequence[Flow[Any]] = (),
        elements: Sequence[Element[Any]] = (),
        components: Sequence[Component] = (),
        boundaries: Sequence[Boundary] = (),
        assumptions: Sequence[Assumption] = (),
        threats: Sequence[ManualThreat] = (),
        assets: Sequence[Asset] = (),
        description: str = "",
        lints: LintConfig | None = None,
    ) -> None:
        self.id = id
        self.name = name
        self.description = description
        self.profile = profile
        self.rating_scheme = rating_scheme
        self.lints = LintConfig() if lints is None else lints
        self.flows = as_items(flows)
        self.elements = as_items(elements)
        self.components = as_items(components)
        self.boundaries = as_items(boundaries)
        self.assumptions = as_items(assumptions)
        self.threats = as_items(threats)
        self.assets = as_items(assets)

    def __repr__(self) -> str:
        return f"Model({self.id!r})"
