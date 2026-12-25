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
        """The component that owns this asset (`Component(assets=[...])`)."""
        return self._component

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.id!r})"


class Asset(AssetBase):
    """Something worth protecting: data, user safety, firmware IP, reputation.

    The three levels say how much the security property matters for the asset.
    They are optional, and an unset one is unknown in rules (ADR-0005). A
    subclass adds typed properties, like a property schema does:

        class SafetyAsset(Asset):
            severity: Prop[Severity] = prop()

        SafetyAsset("injury", "Injury to a person", severity=Severity.SEVERE)

    Flows carry assets and data stores hold them (`data=[...]`). Any element can
    name the assets it affects with `assets=[...]`, and `Model(assets=[...])`
    adds assets that no element names.
    """

    if TYPE_CHECKING:
        id: str = _positional(kw_only=False)
        name: str = _positional(kw_only=False)
    description: str = ""
    confidentiality: Prop[Level] = prop()
    integrity: Prop[Level] = prop()
    availability: Prop[Level] = prop()


ASSET_ATTRIBUTES = ("id", "name", "description")
"""What every asset has besides its properties."""


# --------------------------------------------------------------------------
# Controls
# --------------------------------------------------------------------------


class ControlKind(Enum):
    """The security property a control provides: the six that STRIDE threats
    violate. They are coarse on purpose. What a control exactly does goes in its
    name, description and evidence. A profile with a finer taxonomy may use any
    other `Enum` for the kinds of its controls."""

    AUTHENTICATION = "authentication"
    INTEGRITY = "integrity"
    NON_REPUDIATION = "non-repudiation"
    CONFIDENTIALITY = "confidentiality"
    AVAILABILITY = "availability"
    AUTHORIZATION = "authorization"


class Control:
    """A security measure attached to elements with `controls=[...]`.

    A control never suppresses a threat (ADR-0010). A component can own it
    (`Component(controls=[...])`), which puts the component path in front of its
    ID. The ID of a control without an owner must be unique in the whole model.

    `kinds` say which security properties it provides (any number, members of
    `ControlKind` or of an enum of a profile). A rule shows the controls of its
    element whose kinds it addresses next to its threat. `evidence` are plain
    strings (documents, tickets, test reports) in the user's order.
    """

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
        """The component that owns this control."""
        return self._component

    def __repr__(self) -> str:
        return f"Control({self.id!r})"


# --------------------------------------------------------------------------
# DFD elements
# --------------------------------------------------------------------------


class Element(Generic[PropsT]):
    """A DFD element. Generic over its property schema (ADR-0004).

    `assets` are the assets it affects without carrying or holding them.
    `affected_assets` on an instance lists the carried, held and named assets
    without duplicates. On the class, both are relations for rules.
    """

    assets: Rel[Asset] = Rel(Asset)
    affected_assets: Affected[Asset] = Affected(Asset)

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
        if self._props is None:
            self._props = cast("PropsT", element_schema(type(self))())
        return self._props

    @property
    def component(self) -> Component | None:
        """The component this element belongs to."""
        return self._component

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.id!r})"


class ExternalEntity(Element[ExternalEntityPropsT]):
    """An actor or system outside the control of the model."""


class Process(Element[ProcessPropsT]):
    """Something that transforms or routes data."""


class DataStore(Element[DataStorePropsT]):
    """Something that holds data at rest."""

    data: Rel[Asset] = Rel(Asset)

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
    """A one-way flow of data from a source to a destination (ADR-0019)."""

    data: Rel[Asset] = Rel(Asset)
    crosses_boundary: Derived[bool] = Derived()
    pair: Counterpart[Flow[Any]] = Counterpart()
    """The counterpart of a request/response pair. On the class, `where` and
    `is_set` build rule conditions (8.4)."""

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
        """Link this flow and `other` as request and response."""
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
    """The two paired flows of an interaction, as `request_response` creates them."""

    request: Flow[Any]
    response: Flow[Any]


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
    """Create the request and the response flow of an interaction, paired.

    The request runs from `source` to `destination` and has the ID
    `<id>-request` and the name `<name> (request)`. The response runs the
    other way, with `<id>-response` and `<name> (response)`. The parameters
    with the prefix `response_` are for the response, `data`, `props`, `assets`
    and `controls` for the request, and the description is for both. The flows
    keep their own IDs, properties and threats (ADR-0019).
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
    """A namespaced, reusable group of elements and flows.

    Element IDs inside a component are prefixed with the component's ID
    (`ota-eu/api`). The elements of a component are the ones passed as
    `elements`, the flows passed as `flows`, and the endpoints of those flows,
    unless an endpoint already belongs to another component. An element belongs
    to one component. Connections to elements outside are made by flows outside,
    through ports.

    A component owns the `controls` and `assets` it is given, which puts its
    path in front of their IDs. Ownership is explicit: using a control in an
    element of the component doesn't make it the component's.

    Nothing is assigned if the constructor raises, so the elements stay free.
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
        """The enclosing component."""
        return self._parent

    @property
    def elements(self) -> tuple[Element[Any], ...]:
        """The DFD elements (without flows) that belong directly to this one."""
        return tuple(self._elements)

    @property
    def flows(self) -> tuple[Flow[Any], ...]:
        """The flows that belong directly to this component."""
        return tuple(self._flows)

    @property
    def components(self) -> tuple[Component, ...]:
        """The nested components."""
        return tuple(self._components)

    @property
    def controls(self) -> tuple[Control, ...]:
        """The controls this component owns."""
        return tuple(self._controls)

    @property
    def assets(self) -> tuple[Asset, ...]:
        """The assets this component owns."""
        return tuple(self._assets)

    @property
    def ports(self) -> dict[str, Element[Any]]:
        """The exposed elements by port name."""
        return dict(self._ports)

    def port(self, name: str) -> Element[Any]:
        """The element exposed under `name`, to connect outer flows to it."""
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
    """A trust boundary. Boundaries nest (ADR-0018).

    The ID must be unique in the model, since it isn't namespaced by component.
    """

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
    VALIDATED = "validated"
    INVALID = "invalid"


type Related = Element[Any] | Component | Boundary | Asset | Control
"""A model element an assumption can relate to."""


class Assumption:
    """A premise the model relies on, passed with `Model(assumptions=[...])`.

    The status is part of the model: it is a statement about the system, not a
    decision about a threat (ADR-0009). `relates_to` names model elements of
    the model, it doesn't add them. `evidence` are plain strings, e.g. ticket or
    document IDs. `Sequence[str]` accepts a `str`, which lowering rejects. The
    ID must be unique in the model, since it isn't namespaced by component.
    """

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
    """A threat model, built from explicitly passed values (ADR-0003).

    Everything reachable from the given flows, elements, components and
    boundaries is part of the model: flow endpoints, carried, held and named
    assets, boundary children and complete components. Assets that no element
    names are part of it only if they are passed in `assets`, and assumptions
    and manual threats only if they are passed in `assumptions` and `threats`.

    The model rates with one scheme: `rating_scheme` if given, otherwise the
    scheme of its profile, otherwise the simple scheme (8.6). Its type
    parameter is the rating class of that scheme.
    """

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
