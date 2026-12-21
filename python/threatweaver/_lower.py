# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false, reportUnknownArgumentType=false, reportUnnecessaryIsInstance=false
"""Lowering: converts a `Model` into the intermediate representation (IR).

The IR is a JSON-compatible dict. It is the only data that crosses from Python
to the core, and the core never calls back into Python (ADR-0002, ADR-0005).
Python object references are resolved to IDs here, so everything that needs
object identity happens in this module: collecting what the model reaches,
namespacing IDs by component, detecting two different objects with the same ID,
checking ports and boundary membership, and checking that a rule only uses
properties of its target type (ADR-0023). Validating values against schemas
and everything else is up to the core.

The format is documented in chapter 8.10 of the design documentation.
"""

from __future__ import annotations

import contextlib
import datetime
import json
import math
import sys
import types
import typing
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from threatweaver._expr import Node
from threatweaver._fields import (
    Prop,
    Rel,
    Schema,
    all_fields,
    as_items,
    object_id,
    own_fields,
    try_items,
)
from threatweaver.assessment import (
    Accept,
    Assessment,
    Eliminate,
    Entry,
    Mitigate,
    ThreatReference,
    Transfer,
    Triage,
    Verification,
)
from threatweaver.errors import ModelError
from threatweaver.lints import LintConfig, LintLevel
from threatweaver.model import (
    Asset,
    AssetBase,
    Assumption,
    AssumptionStatus,
    Boundary,
    Component,
    Control,
    ControlKind,
    DataStore,
    Element,
    Flow,
    Model,
    element_schema,
)
from threatweaver.props import FlowProps
from threatweaver.rating import (
    Lookup,
    Matrix,
    Max,
    Min,
    Rated,
    Rating,
    RatingScheme,
    Residual,
    Scale,
    Sum,
    Thresholds,
    simple,
)
from threatweaver.rules import ManualThreat, Rule, Stride

if TYPE_CHECKING:
    from threatweaver.profiles import Profile

IR_VERSION = 7

IR = dict[str, Any]


def module_name(cls: type[Any]) -> str:
    """The module of a class, the same whether it runs as a script or is imported.

    A script has the module name `__main__`. Its IDs would change when the file
    is imported instead, so the name of the module or of the file is used.
    """
    module = cls.__module__
    if module != "__main__":
        return module
    main = sys.modules.get("__main__")
    spec = getattr(main, "__spec__", None)
    if spec is not None and spec.name:
        return spec.name
    path = getattr(main, "__file__", None)
    return Path(path).stem if path else module


def type_id(cls: type[Any]) -> str:
    """The fully qualified ID of a class: `module.QualName`.

    Two different classes can have the same ID, e.g. classes defined in a
    function. Lowering reports that.
    """
    return f"{module_name(cls)}.{cls.__qualname__}"


def lower(
    model: Model,
    assessment: Assessment | None = None,
    lints: LintConfig | None = None,
) -> IR:
    """Lower `model`, its assessment and the lint levels to the IR.

    `lints` is layered over the lint configuration of the profile and the
    model. Raises `ModelError` listing all problems.
    """
    return lower_with_scales(model, assessment, lints)[0]


def lower_with_scales(
    model: Model,
    assessment: Assessment | None = None,
    lints: LintConfig | None = None,
) -> tuple[IR, dict[str, type[Scale]]]:
    """Like `lower`, and the rating scales the IR refers to by enum ID.

    The front end needs them to turn the enum IDs of a result back into the
    members it lowered.
    """
    lowering = _Lowering(model, assessment, lints)
    ir = lowering.run()
    return ir, {
        enum["id"]: cls
        for cls, enum in lowering.enums.items()
        if issubclass(cls, Scale)
    }


@dataclass(frozen=True)
class _Scope:
    """What a rule expression may refer to: the target type and its schema."""

    element: type[Any]
    schema: type[Any]
    in_pair: bool = False
    """Whether the expression is the predicate of a pair, where every leaf
    refers to the counterpart and `pair` can't be nested."""


@dataclass
class _Collected:
    elements: dict[int, Element[Any]] = field(default_factory=lambda: {})
    components: dict[int, Component] = field(default_factory=lambda: {})
    boundaries: dict[int, Boundary] = field(default_factory=lambda: {})
    assets: dict[int, Asset] = field(default_factory=lambda: {})
    controls: dict[int, Control] = field(default_factory=lambda: {})
    assumptions: dict[int, Assumption] = field(default_factory=lambda: {})
    manual_threats: dict[int, ManualThreat] = field(default_factory=lambda: {})


class _Lowering:
    def __init__(
        self,
        model: Model,
        assessment: Assessment | None,
        lints: LintConfig | None = None,
    ) -> None:
        self.model = model
        self.assessment = assessment
        self.lint_config = lints
        self.problems: list[str] = []
        self.scheme_reported = False
        self.profile_scheme_reported = False
        self.collected = _Collected()
        # object id -> full ID
        self.element_ids: dict[int, str] = {}
        self.component_ids: dict[int, str] = {}
        self.asset_ids: dict[int, str] = {}
        self.boundary_ids: dict[int, str] = {}
        self.control_ids: dict[int, str] = {}
        self.assumption_ids: dict[int, str] = {}
        self.manual_threat_ids: dict[int, str] = {}
        self.schemas: dict[type[Any], IR | None] = {}
        self.enums: dict[type[Enum], IR] = {}
        self._hints: dict[type[Any], dict[str, Any]] = {}
        self._type_ids: dict[str, type[Any]] = {}
        self._clashes: set[str] = set()
        self._chain_checked: set[type[Any]] = set()

    def _type_id_of(self, cls: type[Any]) -> str:
        """`type_id`, and a problem if another class has the same ID."""
        identifier = type_id(cls)
        other = self._type_ids.setdefault(identifier, cls)
        if other is not cls and identifier not in self._clashes:
            self._clashes.add(identifier)
            self.problems.append(
                f"two different classes have the type ID '{identifier}'."
                " Define classes at"
                " module level, with distinct names."
            )
        return identifier

    # ------------------------------------------------------------------ run

    def run(self) -> IR:
        self._collect()
        self._assign_ids()
        self._check_ports()
        boundary_of, boundary_parent = self._boundaries()
        elements = [
            self._element(element, boundary_of)
            for element in self.collected.elements.values()
        ]
        assets = [self._asset(asset) for asset in self.collected.assets.values()]
        components = [
            self._component(component)
            for component in self.collected.components.values()
        ]
        boundaries = [
            self._boundary(boundary, boundary_parent)
            for boundary in self.collected.boundaries.values()
        ]
        controls = [
            self._control(control) for control in self.collected.controls.values()
        ]
        assumptions = [
            self._assumption(assumption)
            for assumption in self.collected.assumptions.values()
        ]
        rules = self._rules()
        manual_threats = [
            self._manual_threat(threat)
            for threat in self.collected.manual_threats.values()
        ]
        scheme = self._rating_scheme()
        entries = self._assessment()
        lints = self._lints()
        if self.problems:
            raise ModelError(self.problems)
        profile = self.model.profile
        return {
            "ir_version": IR_VERSION,
            "model": {
                "id": self.model.id,
                "name": self.model.name,
                "description": self.model.description,
            },
            "profile": None if profile is None else {"id": profile.id},
            "enums": sorted(self.enums.values(), key=lambda enum: enum["id"]),
            "schemas": sorted(
                (schema for schema in self.schemas.values() if schema is not None),
                key=lambda schema: schema["id"],
            ),
            "components": sorted(components, key=lambda component: component["id"]),
            "boundaries": sorted(boundaries, key=lambda boundary: boundary["id"]),
            "assets": sorted(assets, key=lambda asset: asset["id"]),
            "controls": sorted(controls, key=lambda control: control["id"]),
            "assumptions": sorted(assumptions, key=lambda assumption: assumption["id"]),
            "elements": sorted(elements, key=lambda element: element["id"]),
            "rules": rules,
            "manual_threats": sorted(manual_threats, key=lambda threat: threat["id"]),
            "rating_scheme": scheme,
            "assessment": entries,
            "lints": lints,
        }

    # -------------------------------------------------------------- collect

    def _collect(self) -> None:
        collected = self.collected
        pending: list[Any] = [
            *self.model.flows,
            *self.model.elements,
            *self.model.components,
            *self.model.boundaries,
        ]
        while pending:
            obj = pending.pop()
            if isinstance(obj, Boundary):
                if object_id(obj) in collected.boundaries:
                    continue
                collected.boundaries[object_id(obj)] = obj
                pending.extend(obj.children)
            elif isinstance(obj, Component):
                root = obj
                while root.parent is not None:
                    root = root.parent
                if object_id(root) in collected.components:
                    continue
                self._add_component_tree(root, pending)
            elif isinstance(obj, Element):
                if object_id(obj) in collected.elements:
                    continue
                collected.elements[object_id(obj)] = obj
                if obj.component is not None:
                    pending.append(obj.component)
                # Wrong items are reported once the element has its ID.
                for asset in _element_assets(obj):
                    if isinstance(asset, Asset):
                        collected.assets[object_id(asset)] = asset
                if isinstance(obj, Flow):
                    pending.extend((obj.source, obj.destination))
                    if obj.pair is not None:
                        pending.append(obj.pair)
            else:
                self.problems.append(f"{obj!r} is not a model element")
        reported_assets: set[str] = set()
        for asset in self.model.assets:
            if isinstance(asset, Asset):
                collected.assets[object_id(asset)] = asset
                continue
            problem = f"{asset!r} is not an asset"
            if problem not in reported_assets:
                reported_assets.add(problem)
                self.problems.append(problem)
        for assumption in self.model.assumptions:
            if isinstance(assumption, Assumption):
                collected.assumptions[object_id(assumption)] = assumption
            else:
                self.problems.append(f"{assumption!r} is not an assumption")
        # By message, so a wrong item's own `__eq__` never runs.
        reported: set[str] = set()
        for threat in self.model.threats:
            if isinstance(threat, ManualThreat):
                collected.manual_threats[object_id(threat)] = threat
                continue
            problem = f"{threat!r} is not a manual threat"
            if problem not in reported:
                reported.add(problem)
                self.problems.append(problem)

    def _add_component_tree(self, root: Component, pending: list[Any]) -> None:
        self.collected.components[object_id(root)] = root
        # An owned asset belongs to the model with its component, also if no
        # element names it.
        for asset in root.assets:
            self.collected.assets[object_id(asset)] = asset
        pending.extend(root.elements)
        pending.extend(root.flows)
        for nested in root.components:
            self._add_component_tree(nested, pending)

    # ------------------------------------------------------------------ IDs

    @staticmethod
    def _component_path(component: Component | None) -> list[Component]:
        path: list[Component] = []
        while component is not None:
            path.append(component)
            component = component.parent
        path.reverse()
        return path

    def _local_id(self, obj: Any) -> str:
        """The ID of `obj`. Anything but a string is a problem."""
        if not isinstance(obj.id, str):
            self.problems.append(f"{obj!r} has an ID that is not a string: {obj.id!r}")
            return str(obj.id)
        return obj.id

    def _assign_ids(self) -> None:
        seen: dict[tuple[str, str], Any] = {}

        def register(kind: str, full_id: str, obj: Any, target: dict[int, str]) -> None:
            target[object_id(obj)] = full_id
            other = seen.setdefault((kind, full_id), obj)
            if other is not obj:
                self.problems.append(f"duplicate {kind} ID '{full_id}'")

        for component in self.collected.components.values():
            full = "/".join(
                self._local_id(part) for part in self._component_path(component)
            )
            register("element", full, component, self.component_ids)
        for element in self.collected.elements.values():
            path = [
                self._local_id(part) for part in self._component_path(element.component)
            ]
            full = "/".join([*path, self._local_id(element)])
            register("element", full, element, self.element_ids)
        for element in self.collected.elements.values():
            for control in element.controls:
                if isinstance(control, Control):
                    self.collected.controls[object_id(control)] = control
                else:
                    self.problems.append(
                        f"'{self.element_ids[object_id(element)]}': {control!r}"
                        " is not a control"
                    )
        for element in self.collected.elements.values():
            for asset in _element_assets(element):
                if not isinstance(asset, Asset):
                    problem = (
                        f"'{self.element_ids[object_id(element)]}': {asset!r}"
                        " is not an asset"
                    )
                    if problem not in self.problems:
                        self.problems.append(problem)
        for kind, owned, target in (
            ("control", self.collected.controls, self.control_ids),
            ("asset", self.collected.assets, self.asset_ids),
        ):
            for obj in owned.values():
                register(kind, self._owned_full_id(obj), obj, target)
                self._check_owner(kind, obj)
        for component in self.collected.components.values():
            for control in component.controls:
                if object_id(control) not in self.collected.controls:
                    self.problems.append(
                        f"control '{self._local_id(control)}' of component"
                        f" '{self.component_ids[object_id(component)]}' is not"
                        " attached to any element of the model"
                    )
        for boundary in self.collected.boundaries.values():
            register("boundary", self._local_id(boundary), boundary, self.boundary_ids)
        for assumption in self.collected.assumptions.values():
            register(
                "assumption",
                self._local_id(assumption),
                assumption,
                self.assumption_ids,
            )
        for threat in self.collected.manual_threats.values():
            local_id = self._local_id(threat)
            if "/" in local_id:
                # The component path is added here, the user doesn't write it.
                self.problems.append(
                    f"manual threat '{local_id}': IDs consist of letters, digits,"
                    " '.', '_' and '-'"
                )
            register(
                "manual threat",
                self._manual_full_id(threat, local_id),
                threat,
                self.manual_threat_ids,
            )

    def _owned_full_id(self, obj: Control | Asset) -> str:
        """The ID of a control or an asset: the path of its owner, then the ID."""
        path = [self._local_id(part) for part in self._component_path(obj.component)]
        return "/".join([*path, self._local_id(obj)])

    def _owner_id(self, component: Component) -> str:
        """The full ID of a component, also one that isn't part of the model."""
        return "/".join(
            self._local_id(part) for part in self._component_path(component)
        )

    def _check_owner(self, kind: str, obj: Control | Asset) -> None:
        owner = obj.component
        if owner is None:
            return
        local = self._local_id(obj)
        if "/" in local:
            # The component path is added here, the user doesn't write it.
            self.problems.append(
                f"{kind} '{local}': IDs consist of lowercase letters, digits and '-'"
            )
        if object_id(owner) not in self.collected.components:
            self.problems.append(
                f"{kind} '{local}' belongs to component '{self._owner_id(owner)}',"
                " which isn't part of the model"
            )

    # ---------------------------------------------------------------- ports

    def _check_ports(self) -> None:
        """Elements inside a component are reachable from outside only via ports."""
        for flow in (
            element
            for element in self.collected.elements.values()
            if isinstance(element, Flow)
        ):
            flow_path = self._component_path(flow.component)
            for endpoint in (flow.source, flow.destination):
                end_path = self._component_path(endpoint.component)
                shared = 0
                while (
                    shared < min(len(flow_path), len(end_path))
                    and flow_path[shared] is end_path[shared]
                ):
                    shared += 1
                for component in end_path[shared:]:
                    exposed = {object_id(port) for port in component.ports.values()}
                    if object_id(endpoint) not in exposed:
                        flow_id = self.element_ids[object_id(flow)]
                        end_id = self.element_ids.get(object_id(endpoint), endpoint.id)
                        component_id = self.component_ids[object_id(component)]
                        self.problems.append(
                            f"flow '{flow_id}': endpoint '{end_id}' is not exposed"
                            f" as a port of component '{component_id}'"
                        )
                        break

    # ----------------------------------------------------------- boundaries

    def _boundaries(self) -> tuple[dict[int, int], dict[int, int | None]]:
        """The innermost boundary per element and the parent of each boundary."""
        parent: dict[int, int | None] = {
            object_id(boundary): None for boundary in self.collected.boundaries.values()
        }
        listed: dict[int, list[int]] = {}
        for boundary in self.collected.boundaries.values():
            for child in boundary.children:
                if isinstance(child, Boundary):
                    child_key = object_id(child)
                    if parent.get(child_key) not in (None, object_id(boundary)):
                        self.problems.append(
                            f"boundary '{child.id}' is a child of several boundaries"
                        )
                    parent[child_key] = object_id(boundary)
                    continue
                members: Iterable[Element[Any]]
                if isinstance(child, Component):
                    members = child.all_elements()
                elif isinstance(child, Flow):
                    self.problems.append(
                        f"boundary '{boundary.id}': flow '{child.id}' can't be a child"
                        " (flows cross boundaries, they aren't inside)"
                    )
                    continue
                else:
                    members = [child]
                for member in members:
                    listed.setdefault(object_id(member), []).append(object_id(boundary))

        def in_cycle(boundary_key: int) -> bool:
            seen: set[int] = set()
            current: int | None = boundary_key
            while current is not None:
                if current in seen:
                    return True
                seen.add(current)
                current = parent[current]
            return False

        if any(in_cycle(boundary_key) for boundary_key in parent):
            self.problems.append("boundaries are nested in a cycle")
            return {}, parent

        def depth(boundary_key: int) -> int:
            levels, current = 0, parent[boundary_key]
            while current is not None:
                levels += 1
                current = parent[current]
            return levels

        def ancestors(boundary_key: int) -> set[int]:
            result: set[int] = set()
            current = parent[boundary_key]
            while current is not None:
                result.add(current)
                current = parent[current]
            return result

        innermost: dict[int, int] = {}
        for element_id, boundary_keys in listed.items():
            ordered = sorted(set(boundary_keys), key=depth, reverse=True)
            deepest = ordered[0]
            if not all(other in ancestors(deepest) for other in ordered[1:]):
                names = ", ".join(
                    sorted(self.collected.boundaries[key].id for key in ordered)
                )
                self.problems.append(
                    f"'{self.element_ids[element_id]}' is in several boundaries"
                    " that don't"
                    f" contain each other: {names}"
                )
                continue
            innermost[element_id] = deepest
        return innermost, parent

    def _boundary(self, boundary: Boundary, parent: dict[int, int | None]) -> IR:
        parent_id = parent[object_id(boundary)]
        return {
            "id": self.boundary_ids[object_id(boundary)],
            "name": boundary.name,
            "description": boundary.description,
            "parent": None if parent_id is None else self.boundary_ids[parent_id],
        }

    # ------------------------------------------------------------- elements

    def _element_types(self, cls: type[Any]) -> list[str]:
        self._check_schema_chain(cls)
        return [
            self._type_id_of(klass)
            for klass in reversed(cls.__mro__)
            if issubclass(klass, Element)
        ]

    def _check_schema_chain(self, cls: type[Any]) -> None:
        """The schema of an element type must derive from its parent's schema.

        A rule on the parent type reads properties of the parent's schema from
        elements of the subtype. pyright checks this with the bound of the type
        variable, but Python doesn't.
        """
        if cls in self._chain_checked:
            return
        self._chain_checked.add(cls)
        schema = element_schema(cls)
        for parent in cls.__mro__[1:]:
            if not (issubclass(parent, Element) and parent is not Element):
                continue
            parent_schema = element_schema(parent)
            if not issubclass(schema, parent_schema):
                self.problems.append(
                    f"{cls.__name__}: its schema {schema.__name__} doesn't derive"
                    f" from {parent_schema.__name__}, the schema of {parent.__name__}"
                )

    def _element(self, element: Element[Any], boundary_of: dict[int, int]) -> IR:
        element_id = self.element_ids[object_id(element)]
        schema = element_schema(type(element))
        self._schema(schema)
        props = element.explicit_props()
        values: IR = {}
        if props is not None:
            if type(props) is not schema:
                self.problems.append(
                    f"'{element_id}': properties are a {type(props).__name__}, but"
                    f" {type(element).__name__} takes {schema.__name__}"
                )
            else:
                values = self._values(props, f"'{element_id}'")
        component = element.component
        boundary = boundary_of.get(object_id(element))
        result: IR = {
            "id": element_id,
            "name": element.name,
            "description": element.description,
            "types": self._element_types(type(element)),
            "schema": self._type_id_of(schema),
            "props": values,
            "component": None
            if component is None
            else self.component_ids[object_id(component)],
            "boundary": None if boundary is None else self.boundary_ids[boundary],
            "controls": sorted(
                {
                    self.control_ids[object_id(control)]
                    for control in element.controls
                    if isinstance(control, Control)
                }
            ),
            "assets": sorted(
                {
                    self.asset_ids[object_id(asset)]
                    for asset in element.assets
                    if isinstance(asset, Asset)
                }
            ),
        }
        if isinstance(element, Flow):
            flow: Flow[Any] = element
            result["flow"] = {
                "source": self._endpoint(flow.source, element_id),
                "destination": self._endpoint(flow.destination, element_id),
                "data": sorted(
                    self.asset_ids[object_id(asset)]
                    for asset in flow.data
                    if isinstance(asset, Asset)
                ),
                "pair": None
                if flow.pair is None
                else self.element_ids[object_id(flow.pair)],
            }
        if isinstance(element, DataStore):
            result["store"] = {
                "data": sorted(
                    self.asset_ids[object_id(asset)]
                    for asset in element.data
                    if isinstance(asset, Asset)
                )
            }
        return result

    def _endpoint(self, endpoint: Element[Any], flow_id: str) -> str:
        if isinstance(endpoint, Flow):
            self.problems.append(
                f"flow '{flow_id}': endpoint '{endpoint.id}' is a flow,"
                " not a DFD element"
            )
            return ""
        if object_id(endpoint) not in self.element_ids:
            self.problems.append(
                f"flow '{flow_id}': endpoint {endpoint!r} is not part of the model"
            )
            return ""
        return self.element_ids[object_id(endpoint)]

    def _asset(self, asset: Asset) -> IR:
        asset_id = self.asset_ids[object_id(asset)]
        self._schema(type(asset))
        return {
            "id": asset_id,
            "name": asset.name,
            "description": asset.description,
            "types": [
                self._type_id_of(klass)
                for klass in reversed(type(asset).__mro__)
                if issubclass(klass, Asset)
            ],
            "component": self._component_ref(asset.component),
            "schema": self._type_id_of(type(asset)),
            "props": self._values(asset, f"asset '{asset_id}'"),
        }

    def _control(self, control: Control) -> IR:
        subject = f"control '{self.control_ids[object_id(control)]}'"
        return {
            "id": self.control_ids[object_id(control)],
            "name": control.name,
            "description": control.description,
            "kinds": self._kinds(control.kinds, subject),
            "evidence": self._strings(control.evidence, subject, "evidence"),
            "component": self._component_ref(control.component),
        }

    def _component_ref(self, component: Component | None) -> str | None:
        return None if component is None else self._owner_id(component)

    def _assumption(self, assumption: Assumption) -> IR:
        subject = f"assumption '{self.assumption_ids[object_id(assumption)]}'"
        status = assumption.status
        if not isinstance(status, AssumptionStatus):
            self.problems.append(
                f"{subject}: the status must be an AssumptionStatus, got {status!r}"
            )
        related: dict[str, list[str]] = {
            "elements": [],
            "boundaries": [],
            "assets": [],
            "controls": [],
        }
        for obj in assumption.relates_to:
            found = self._related(obj, subject)
            if found is not None:
                related[found[0]].append(found[1])
        return {
            "id": self.assumption_ids[object_id(assumption)],
            "name": assumption.name,
            "description": assumption.description,
            "status": status.value if isinstance(status, AssumptionStatus) else "",
            **{key: sorted(set(ids)) for key, ids in related.items()},
            "evidence": self._strings(assumption.evidence, subject, "evidence"),
        }

    def _related(self, obj: object, subject: str) -> tuple[str, str] | None:
        """The IR list and the ID of a model element an assumption relates to."""
        kinds: list[tuple[type[Any], str, str, dict[int, str]]] = [
            (Element, "element", "elements", self.element_ids),
            (Component, "component", "elements", self.component_ids),
            (Boundary, "boundary", "boundaries", self.boundary_ids),
            (Asset, "asset", "assets", self.asset_ids),
            (Control, "control", "controls", self.control_ids),
        ]
        for cls, kind, key, ids in kinds:
            if isinstance(obj, cls):
                if object_id(obj) in ids:
                    return key, ids[object_id(obj)]
                self.problems.append(
                    f"{subject}: {kind} '{getattr(obj, 'id', obj)}' is not part"
                    " of the model"
                )
                return None
        self.problems.append(f"{subject}: {obj!r} is not a model element")
        return None

    def _component(self, component: Component) -> IR:
        parent = component.parent
        return {
            "id": self.component_ids[object_id(component)],
            "name": component.name,
            "description": component.description,
            "parent": None if parent is None else self.component_ids[object_id(parent)],
            "ports": {
                name: self.element_ids[object_id(port)]
                for name, port in sorted(component.ports.items())
                if object_id(port) in self.element_ids
            },
        }

    # -------------------------------------------------------------- schemas

    def _field_types(self, cls: type[Any]) -> dict[str, Any]:
        if cls not in self._hints:
            try:
                self._hints[cls] = typing.get_type_hints(cls)
            except Exception as error:
                self.problems.append(
                    f"can't resolve the annotations of {self._type_id_of(cls)}: {error}"
                )
                self._hints[cls] = {}
        return self._hints[cls]

    def _field_type(self, owner: type[Any], name: str) -> Any:
        """`T` of the field `name: Prop[T]` declared in `owner`."""
        hint = self._field_types(owner).get(name)
        if typing.get_origin(hint) is Prop:
            return typing.get_args(hint)[0]
        if name in self._field_types(owner):
            self.problems.append(
                f"{self._type_id_of(owner)}.{name} must be annotated Prop[T],"
                f" not {hint!r}"
            )
        return None

    def _schema(self, cls: type[Any]) -> None:
        if cls in self.schemas:
            return
        self.schemas[cls] = None  # guards against cycles
        mro = [
            klass
            for klass in cls.__mro__
            if issubclass(klass, Schema)
            and klass is not Schema
            # A base class that only exists for the type checkers.
            and klass is not AssetBase
        ]
        for base in mro[1:]:
            self._schema(base)
        fields: list[IR] = []
        for name, prop in own_fields(cls).items():
            declared = self._field_type(cls, name)
            if declared is None:
                continue
            where = f"{self._type_id_of(cls)}.{name}"
            entry: IR = {
                "name": name,
                "type": self._type(declared, where),
                "required": prop.required,
            }
            if prop.has_default:
                entry["default"] = self._value(prop.default, declared, where)
            fields.append(entry)
        self.schemas[cls] = {
            "id": self._type_id_of(cls),
            "mro": [self._type_id_of(klass) for klass in mro],
            "fields": fields,
        }

    def _type(self, declared_type: Any, where: str) -> IR:
        if declared_type is bool:
            return {"type": "bool"}
        if declared_type is int:
            return {"type": "int"}
        if declared_type is float:
            return {"type": "float"}
        if declared_type is str:
            return {"type": "str"}
        if isinstance(declared_type, type) and issubclass(declared_type, Enum):
            self._enum(declared_type)
            return {"type": "enum", "id": self._type_id_of(declared_type)}
        origin = typing.get_origin(declared_type)
        args = typing.get_args(declared_type)
        if origin is list and len(args) == 1:
            return {"type": "list", "item": self._type(args[0], where)}
        if origin in (typing.Union, types.UnionType):
            inner = [arg for arg in args if arg is not type(None)]
            if len(inner) == 1 and len(args) == 2:
                return {"type": "optional", "item": self._type(inner[0], where)}
        target: Any = origin if isinstance(origin, type) else declared_type
        if isinstance(target, type) and issubclass(target, (Element, Asset)):
            return {"type": "ref", "target": self._type_id_of(target)}
        self.problems.append(f"{where}: unsupported property type {declared_type!r}")
        return {"type": "unsupported"}

    def _enum(self, cls: type[Enum]) -> None:
        """Register an enum. Variants are numbered for ordering comparisons.

        If every member value is an int, the values are the numbers. Otherwise
        the numbers are the positions of the members, so they never collide.
        """
        if cls in self.enums:
            return
        members = list(cls)
        by_value = all(
            isinstance(member.value, int) and not isinstance(member.value, bool)
            for member in members
        )
        if issubclass(cls, Scale) and not by_value:
            self.problems.append(
                f"scale '{self._type_id_of(cls)}': the member values must be"
                " integers, they are the weights"
            )
        variants: list[IR] = [
            {"name": member.name, "value": member.value if by_value else index}
            for index, member in enumerate(members)
        ]
        self.enums[cls] = {"id": self._type_id_of(cls), "variants": variants}

    # --------------------------------------------------------------- values

    def _values(self, obj: Any, where: str) -> IR:
        """The values that are set on a schema instance, by property name."""
        result: IR = {}
        for name, prop in sorted(all_fields(type(obj)).items()):
            if name not in obj.__dict__ or prop.owner is None:
                continue
            declared = self._field_type(prop.owner, name)
            if declared is None:
                continue
            result[name] = self._value(
                obj.__dict__[name], declared, f"{where} property '{name}'"
            )
        return result

    def _value(self, value: Any, declared_type: Any, where: str) -> IR:
        """Encode a property value, checked against the declared type."""
        valid, encoded = self._encode(value, declared_type, where)
        if not valid:
            self.problems.append(
                f"{where}: expected {_describe(declared_type)}, got {value!r}"
            )
        return encoded

    def _encode(self, value: Any, declared_type: Any, where: str) -> tuple[bool, IR]:
        invalid: tuple[bool, IR] = (False, {"type": "invalid"})
        if declared_type is bool:
            return (
                (True, {"type": "bool", "value": value})
                if isinstance(value, bool)
                else invalid
            )
        if declared_type is int:
            if isinstance(value, int) and not isinstance(value, bool):
                return True, {"type": "int", "value": value}
            return invalid
        if declared_type is float:
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                if not math.isfinite(value):
                    self.problems.append(f"{where}: {value!r} is not a finite number")
                    return True, {"type": "invalid"}
                return True, {"type": "float", "value": float(value)}
            return invalid
        if declared_type is str:
            return (
                (True, {"type": "str", "value": value})
                if isinstance(value, str)
                else invalid
            )
        if isinstance(declared_type, type) and issubclass(declared_type, Enum):
            if isinstance(value, declared_type):
                self._enum(declared_type)
                return True, {
                    "type": "enum",
                    "id": self._type_id_of(declared_type),
                    "variant": value.name,
                }
            return invalid
        origin = typing.get_origin(declared_type)
        args = typing.get_args(declared_type)
        if origin is list and len(args) == 1:
            if not isinstance(value, (list, tuple)):
                return invalid
            items = [self._encode(item, args[0], where) for item in value]
            if not all(valid for valid, _ in items):
                return invalid
            return True, {"type": "list", "items": [encoded for _, encoded in items]}
        if origin in (typing.Union, types.UnionType):
            inner = [arg for arg in args if arg is not type(None)]
            if value is None and len(inner) < len(args):
                return True, {"type": "none"}
            if len(inner) == 1:
                return self._encode(value, inner[0], where)
            return invalid
        target: Any = origin if isinstance(origin, type) else declared_type
        if isinstance(target, type) and issubclass(target, (Element, Asset)):
            if not isinstance(value, target):
                return invalid
            known_ids = (
                self.element_ids if isinstance(value, Element) else self.asset_ids
            )
            if object_id(value) not in known_ids:
                self.problems.append(f"{where}: {value!r} is not part of the model")
                return True, {"type": "invalid"}
            kind = "element" if isinstance(value, Element) else "asset"
            return True, {
                "type": "ref",
                "kind": kind,
                "value": known_ids[object_id(value)],
            }
        return invalid

    def _literal(self, value: Any, where: str) -> IR:
        """Encode a literal in an expression by its own type."""
        if value is None:
            return {"type": "none"}
        if isinstance(value, bool):
            return {"type": "bool", "value": value}
        if isinstance(value, int):
            return {"type": "int", "value": value}
        if isinstance(value, float):
            if not math.isfinite(value):
                self.problems.append(f"{where}: {value!r} is not a finite number")
                return {"type": "invalid"}
            return {"type": "float", "value": value}
        if isinstance(value, str):
            return {"type": "str", "value": value}
        if isinstance(value, Enum):
            self._enum(type(value))
            return {
                "type": "enum",
                "id": self._type_id_of(type(value)),
                "variant": value.name,
            }
        if isinstance(value, (list, tuple)):
            return {
                "type": "list",
                "items": [self._literal(item, where) for item in value],
            }
        self.problems.append(f"{where}: unsupported literal {value!r}")
        return {"type": "invalid"}

    # ---------------------------------------------------------------- rules

    def _rules(self) -> list[IR]:
        profile = self.model.profile
        if profile is None:
            return []
        seen: dict[str, Rule[Any]] = {}
        lowered: list[IR] = []
        for rule in profile.rules:
            if not isinstance(rule, Rule):
                self.problems.append(f"profile '{profile.id}': {rule!r} is not a rule")
                continue
            other = seen.setdefault(rule.id, rule)
            if other is not rule:
                self.problems.append(f"duplicate rule ID '{rule.id}'")
            elif any(entry["id"] == rule.id for entry in lowered):
                continue  # the same rule object listed twice
            lowered.append(self._rule(rule))
        return sorted(lowered, key=lambda entry: entry["id"])

    def _rule(self, rule: Rule[Any]) -> IR:
        target = rule.target
        where = f"rule '{rule.id}'"
        if not (isinstance(target, type) and issubclass(target, Element)):
            self.problems.append(
                f"{where}: the target {target!r} is not an element type"
            )
            return {"id": rule.id}
        self._check_schema_chain(target)
        schema = element_schema(target)
        self._schema(schema)
        category = rule.category
        return {
            "id": rule.id,
            "category": None if category is None else self._literal(category, where),
            "target": self._type_id_of(target),
            "schema": self._type_id_of(schema),
            "when": None
            if rule.when is None
            else self._expr(rule.when.node, _Scope(target, schema), where),
            "title": rule.title,
            "description": rule.description,
            "addressed_by": self._addressed_by(rule.addressed_by, category, where),
            "references": self._strings(rule.references, where, "references"),
        }

    # ------------------------------------------------------- rating scheme

    def _scheme(self) -> RatingScheme[Any, Any]:
        """The scheme of the model: its own, else its profile's, else simple."""
        given = self.model.rating_scheme
        if given is not None:
            if isinstance(given, RatingScheme):
                return given
            if not self.scheme_reported:
                self.scheme_reported = True
                self.problems.append(f"{given!r} is not a rating scheme")
            return simple
        own = self._profile_scheme()
        return simple if own is None else own

    def _profile_scheme(self) -> RatingScheme[Any, Any] | None:
        """The scheme of the profile, reported once if it is no scheme."""
        profile = self.model.profile
        if profile is None:
            return None
        scheme = profile.rating_scheme
        if isinstance(scheme, RatingScheme):
            return scheme
        if not self.profile_scheme_reported:
            self.profile_scheme_reported = True
            self.problems.append(
                f"profile '{profile.id}': {scheme!r} is not a rating scheme"
            )
        return None

    def _rating_scheme(self) -> IR:
        scheme = self._scheme()
        self._profile_scheme()
        for name in ("id", "kind"):
            if not isinstance(getattr(scheme, name), str):
                self.problems.append(
                    f"rating scheme {scheme.id!r}: the {name} must be a string,"
                    f" got {getattr(scheme, name)!r}"
                )
        where = f"rating scheme '{scheme.id}'"
        self.problems.extend(scheme.problems)
        named: list[tuple[str, Any]] = []
        if isinstance(scheme.factors, Mapping):
            named = list(cast("Mapping[str, Any]", scheme.factors).items())
        else:
            self.problems.append(
                f"{where}: the factors {scheme.factors!r} are no mapping"
            )
        factors: list[IR] = []
        # (factor name or None for the level scale, label, scale)
        labelled: list[tuple[str | None, str, Any]] = [(None, "levels", scheme.levels)]
        labelled += [(name, f"factor '{name}'", scale) for name, scale in named]
        for name, label, scale in labelled:
            if not (isinstance(scale, type) and issubclass(scale, Scale)):
                self.problems.append(
                    f"{where}: {label}: {scale!r} is not a Scale"
                    if name is not None
                    else f"{where}: {label} {scale!r} is not a Scale"
                )
                continue
            self._enum(scale)
            if name is not None:
                factors.append({"name": name, "scale": self._type_id_of(scale)})
        level: IR | None = None
        if scheme.kind == "composed":
            if scheme.level is None:
                self.problems.append(f"{where}: a composed scheme needs a level step")
            else:
                level = self._step(scheme.level, where, "level")
        value = (
            None if scheme.value is None else self._step(scheme.value, where, "value")
        )
        levels = scheme.levels
        return {
            "id": scheme.id if isinstance(scheme.id, str) else "",
            "kind": scheme.kind if isinstance(scheme.kind, str) else "",
            "levels": self._type_id_of(levels)
            if isinstance(levels, type) and issubclass(levels, Scale)
            else "",
            "factors": factors,
            "level": level,
            "value": value,
        }

    def _step(self, step: Any, where: str, place: str) -> IR:
        """A combination step of a scheme."""
        here = f"{where}, {place}"
        if isinstance(step, str):
            return {"op": "factor", "name": step}
        if isinstance(step, (Sum, Max, Min)):
            return {
                "op": type(step).__name__.lower(),
                "args": [self._step(arg, where, place) for arg in as_items(step.args)],
            }
        if isinstance(step, Lookup):
            return {
                "op": "lookup",
                "arg": self._step(step.step, where, place),
                "table": [
                    {"variant": member.name, "result": self._result(result, here)}
                    for member, result in self._members(step.table, here)
                ],
            }
        if isinstance(step, Matrix):
            return {
                "op": "matrix",
                "row": self._step(step.row, where, place),
                "column": self._step(step.column, where, place),
                "cells": [
                    {
                        "variant": member.name,
                        "results": [
                            self._result(result, here)
                            for result in self._row(member, results, here)
                        ],
                    }
                    for member, results in self._members(step.cells, here)
                ],
            }
        if isinstance(step, Thresholds):
            return {
                "op": "thresholds",
                "arg": self._step(step.step, where, place),
                "below": self._result(step.below, here),
                "bounds": self._bounds(step.at_least, here),
            }
        self.problems.append(f"{here}: {step!r} is not a step")
        return {"op": "invalid"}

    def _members(self, table: Any, here: str) -> list[tuple[Scale, Any]]:
        """The entries of a table whose keys are scale members, by name."""
        if not isinstance(table, Mapping):
            self.problems.append(f"{here}: {table!r} is not a mapping")
            return []
        entries: list[tuple[Scale, Any]] = []
        for key, result in cast("Mapping[Any, Any]", table).items():
            if isinstance(key, Scale):
                entries.append((key, result))
            else:
                self.problems.append(f"{here}: {key!r} is not a member of a scale")
        return sorted(entries, key=lambda entry: entry[0].name)

    def _row(self, member: Scale, results: Any, here: str) -> list[Any]:
        """The cells of a row. A row that isn't a sequence is one problem."""
        items = None if isinstance(results, str) else try_items(results)
        if items is None:
            self.problems.append(
                f"{here}: the row of {type(member).__name__}.{member.name}"
                f" {results!r} is not a sequence"
            )
            return []
        return items

    def _bounds(self, at_least: Any, here: str) -> list[IR]:
        if not isinstance(at_least, Mapping):
            self.problems.append(f"{here}: {at_least!r} is not a mapping")
            return []
        bounds: list[tuple[int, Any]] = []
        for bound, result in cast("Mapping[Any, Any]", at_least).items():
            if isinstance(bound, int) and not isinstance(bound, bool):
                bounds.append((bound, result))
            else:
                self.problems.append(f"{here}: the bound {bound!r} is not an integer")
        # In the order given: the core reports bounds that aren't increasing.
        return [
            {"at_least": bound, "result": self._result(result, here)}
            for bound, result in bounds
        ]

    def _result(self, result: Any, here: str) -> IR:
        """A number or a scale member in a table or a bound."""
        if isinstance(result, int) and not isinstance(result, bool):
            return {"type": "int", "value": result}
        if isinstance(result, Scale):
            return self._literal(result, here)
        problem = f"{here}: {result!r} is not a number or a scale member"
        if problem not in self.problems:  # The same value in many cells.
            self.problems.append(problem)
        return {"type": "invalid"}

    # ---------------------------------------------------------------- lints

    def _lints(self) -> IR:
        """The lint levels: profile, then model, then the analysis call."""
        profile = self.model.profile
        layers = [
            ("profile", None if profile is None else profile.lints),
            ("model", self.model.lints),
            ("call", self.lint_config),
        ]
        config = LintConfig()
        threshold_layer = "profile"
        for name, layer in layers:
            if layer is not None:
                config = layer.over(config)
                if layer.untreated_risk_above is not None:
                    threshold_layer = name
        levels: dict[str, str] = {}
        for lint, level in sorted(config.levels.items(), key=lambda item: str(item[0])):
            if not isinstance(level, LintLevel):
                self.problems.append(
                    f"lint '{lint}': expected a LintLevel, got {level!r}"
                )
                continue
            levels[str(lint)] = level.value
        if profile is not None:
            self._check_profile_threshold(profile)
        threshold: IR | None = None
        member = config.untreated_risk_above
        if member is not None:
            if isinstance(member, Scale):
                self._enum(type(member))
                threshold = {
                    "id": self._type_id_of(type(member)),
                    "variant": member.name,
                    "layer": threshold_layer,
                }
            else:
                self.problems.append(
                    "lint 'untreated-risk-above': expected a member of a Scale,"
                    f" got {member!r}"
                )
        return {"levels": levels, "untreated_risk_above": threshold}

    def _check_profile_threshold(self, profile: Profile[Any]) -> None:
        """The threshold of a profile is on the level scale of its own scheme."""
        member = profile.lints.untreated_risk_above
        if not isinstance(member, Scale):
            return  # Reported with the merged configuration.
        scheme = self._profile_scheme()
        if scheme is None:
            return  # Reported with the scheme.
        levels = scheme.levels
        if not (isinstance(levels, type) and issubclass(levels, Scale)):
            return  # Reported with the scheme of the model, if it is the same.
        if not isinstance(member, levels):
            self.problems.append(
                f"profile '{profile.id}': untreated_risk_above"
                f" {type(member).__name__}.{member.name} is not on the level scale"
                f" {levels.__name__} of its scheme '{scheme.id}'"
            )

    def _manual_threat(self, threat: ManualThreat) -> IR:
        threat_id = self.manual_threat_ids[object_id(threat)]
        subject = f"manual threat '{threat_id}'"
        element = threat.element
        element_id = ""
        if not isinstance(element, Element):
            self.problems.append(f"{subject}: {element!r} is not an element")
        elif object_id(element) not in self.element_ids:
            self.problems.append(
                f"{subject}: element '{self._element_path_id(element)}'"
                " is not part of the model"
            )
        else:
            element_id = self.element_ids[object_id(element)]
        category = threat.category
        return {
            "id": threat_id,
            "element": element_id,
            "title": threat.title,
            "description": threat.description,
            "category": None if category is None else self._literal(category, subject),
            "addressed_by": self._addressed_by(threat.addressed_by, category, subject),
            "references": self._strings(threat.references, subject, "references"),
        }

    # ----------------------------------------------------------- assessment

    def _kinds(self, kinds: Any, where: str) -> list[IR]:
        """Enum values, sorted and without repeats. Other items are problems."""
        found: dict[tuple[str, str], IR] = {}
        reported: set[str] = set()
        items = try_items(kinds)
        for item in [kinds] if items is None else items:
            if isinstance(item, Enum):
                literal = self._literal(item, where)
                found[(literal["id"], literal["variant"])] = literal
                continue
            problem = f"{where}: {item!r} is not an enum member"
            if problem not in reported:
                reported.add(problem)
                self.problems.append(problem)
        return [found[key] for key in sorted(found)]

    def _addressed_by(self, given: Any, category: Any, where: str) -> list[IR]:
        """The control kinds that address a threat: the list of the user, also an
        empty one, or the kind of the STRIDE category."""
        if given is not None:
            return self._kinds(given, where)
        if isinstance(category, Stride):
            return self._kinds([_STRIDE_KINDS[category]], where)
        return []

    def _strings(self, value: Any, where: str, name: str) -> list[str]:
        """A list of strings. A plain `str` is a problem, though it is a `Sequence`."""
        items: list[Any] | None = None
        if not isinstance(value, str):
            with contextlib.suppress(TypeError):
                items = list(value)
        if items is None or not all(isinstance(item, str) for item in items):
            self.problems.append(
                f"{where}: {name} must be a list of strings, got {value!r}"
            )
            return []
        return items

    def _element_path_id(self, element: Element[Any]) -> str:
        """The full ID of an element, also one that isn't part of the model."""
        if object_id(element) in self.element_ids:
            return self.element_ids[object_id(element)]
        path = [
            self._local_id(part) for part in self._component_path(element.component)
        ]
        return "/".join([*path, self._local_id(element)])

    def _manual_full_id(self, threat: ManualThreat, local_id: str) -> str:
        """The ID of a manual threat: the component path of its element, then
        the ID the user gave it. Same namespacing as for elements."""
        element = threat.element
        if not isinstance(element, Element):
            return local_id
        path = [
            self._local_id(part) for part in self._component_path(element.component)
        ]
        return "/".join([*path, local_id])

    def _manual_threat_id(self, threat: ManualThreat, subject: str) -> str:
        """The threat ID of a manual threat, which must be part of the model."""
        element = threat.element
        element_id = (
            self._element_path_id(element) if isinstance(element, Element) else ""
        )
        # A wrong ID was reported when the IDs were assigned.
        full_id = self.manual_threat_ids.get(object_id(threat))
        if full_id is None:
            full_id = self._manual_full_id(threat, str(threat.id))
        threat_id = f"{full_id}@{element_id}"
        if subject == "":
            subject = f"assessment entry '{threat_id}'"
        if object_id(threat) not in self.manual_threat_ids:
            self.problems.append(
                f"{subject}: manual threat '{threat.id}' is not part of the model"
            )
        return threat_id

    def _threat_id(self, reference: ThreatReference, subject: str) -> str:
        """The threat ID of a reference. `subject` starts the problem messages."""
        if reference.id is not None:
            return reference.id
        if reference.manual is not None:
            return self._manual_threat_id(reference.manual, subject)
        rule, element = reference.rule, reference.element
        assert rule is not None and element is not None
        element_id = self._element_path_id(element)
        threat_id = f"{rule.id}@{element_id}"
        # Messages name the entry by the ID it would have.
        if subject == "":
            subject = f"assessment entry '{threat_id}'"
        profile = self.model.profile
        if object_id(element) not in self.element_ids:
            self.problems.append(
                f"{subject}: element '{element_id}' is not part of the model"
            )
        if profile is None:
            self.problems.append(
                f"{subject}: rule '{rule.id}' is not in a profile, the model has none"
            )
        elif not any(rule is other for other in profile.rules):
            self.problems.append(
                f"{subject}: rule '{rule.id}' is not in the profile '{profile.id}'"
            )
        return threat_id

    def _assessment(self) -> list[IR]:
        assessment = self.assessment
        if assessment is None:
            return []
        if assessment.model is not self.model:
            self.problems.append(
                f"the assessment was created for model '{assessment.model.id}',"
                f" not for '{self.model.id}'"
            )
            return []
        entries = [self._entry(entry) for entry in assessment.entries]
        # Sorted, so the IR doesn't depend on the order of the calls.
        return sorted(
            entries,
            key=lambda entry: (entry["threat"], json.dumps(entry, sort_keys=True)),
        )

    def _entry(self, entry: Entry) -> IR:
        threat_id = self._threat_id(entry.threat, "")
        subject = f"assessment entry '{threat_id}'"
        for name, calls in (
            ("rated", entry.ratings),
            ("treated", entry.treatments),
            ("verified", entry.verifications),
            ("triaged", entry.triages),
        ):
            if len(calls) > 1:
                self.problems.append(f"{subject}: {name} twice")
        return {
            "threat": threat_id,
            "triage": self._triage(entry.triages[0], subject)
            if entry.triages
            else None,
            "rating": self._rating(entry.ratings[0], subject, "rating")
            if entry.ratings
            else None,
            "treatment": self._treatment(entry.treatments[0], subject)
            if entry.treatments
            else None,
            "verification": self._verification(entry.verifications[0], subject)
            if entry.verifications
            else None,
        }

    def _triage(self, triage: Triage, subject: str) -> IR:
        result: IR = {"kind": triage.kind}
        if triage.kind == "duplicate":
            assert triage.of is not None
            result["of"] = self._threat_id(triage.of, f"{subject}, duplicate target")
        result["justification"] = triage.justification
        return result

    def _rating(self, value: Any, subject: str, role: str) -> IR | None:
        """A rating or a residual. `role` is `rating` or `residual`."""
        scheme = self._scheme()
        base = Rating if role == "rating" else Residual
        label = "a rating" if role == "rating" else "a residual"
        if not isinstance(value, base):
            self.problems.append(
                f"{subject}: {type(value).__name__} is not {label} of the"
                f" scheme '{scheme.id}'"
            )
            return None
        expected = scheme.rating if role == "rating" else scheme.residual
        if type(value) is not expected:
            self.problems.append(
                f"{subject}: {type(value).__name__} is not {label} of the"
                f" scheme '{scheme.id}'"
            )
            return None
        factors: IR = {}
        for name, given in sorted(value.factors().items()):
            rationale: str | None = None
            member = given
            if isinstance(given, Rated):
                member, rationale = given.value, given.rationale
                if rationale is not None and not isinstance(rationale, str):
                    self.problems.append(
                        f"{subject}, {role}, factor '{name}': the rationale must be"
                        f" a string, got {rationale!r}"
                    )
                    rationale = None
            scale = scheme.factors.get(name)
            if scale is None:
                valid = isinstance(member, Scale)
                wanted = "a member of a Scale"
            else:
                valid = isinstance(member, scale)
                wanted = scale.__name__
            if not valid:
                self.problems.append(
                    f"{subject}, {role}, factor '{name}': expected {wanted}, got"
                    f" {member!r}"
                )
                continue
            factors[name] = {
                "value": self._literal(member, subject),
                "rationale": rationale,
            }
        return {"factors": factors}

    def _treatment(self, treatment: object, subject: str) -> IR | None:
        if not isinstance(treatment, (Accept, Mitigate, Transfer, Eliminate)):
            self.problems.append(f"{subject}: {treatment!r} is not a treatment")
            return None
        result: IR = {"kind": treatment.kind, "rationale": treatment.rationale}
        if isinstance(treatment, Mitigate):
            result["residual"] = self._rating(treatment.residual, subject, "residual")
            result["controls"] = self._controls(treatment.controls, subject)
        elif isinstance(treatment, (Transfer, Eliminate)):
            if isinstance(treatment, Eliminate):
                result["change_reference"] = treatment.change_reference
            result["residual"] = (
                None
                if treatment.residual is None
                else self._rating(treatment.residual, subject, "residual")
            )
        result["references"] = self._strings(
            treatment.references, f"{subject}, treatment", "references"
        )
        result["assumptions"] = self._assumption_references(
            treatment.assumptions, subject
        )
        return result

    def _assumption_references(self, assumptions: Any, subject: str) -> list[str]:
        """The IDs of assumptions of the model, sorted.

        An assumption listed twice stays twice, so the core reports it. Each
        wrong item is reported once.
        """
        found: list[str] = []
        # By message, so a wrong item's own `__eq__` never runs.
        reported: set[str] = set()
        for assumption in as_items(assumptions):
            if isinstance(assumption, Assumption) and (
                object_id(assumption) in self.assumption_ids
            ):
                found.append(self.assumption_ids[object_id(assumption)])
                continue
            if not isinstance(assumption, Assumption):
                problem = f"{subject}: {assumption!r} is not an assumption"
            else:
                problem = (
                    f"{subject}: assumption '{assumption.id}' is not part of the model"
                )
            if problem not in reported:
                reported.add(problem)
                self.problems.append(problem)
        return sorted(found)

    def _controls(self, controls: Any, subject: str) -> list[str]:
        """The IDs of controls attached to elements of the model, sorted."""
        found: list[str] = []
        for control in as_items(controls):
            if not isinstance(control, Control):
                self.problems.append(f"{subject}: {control!r} is not a control")
            elif object_id(control) not in self.control_ids:
                self.problems.append(
                    f"{subject}: control '{control.id}' is not attached to any"
                    " element of the model"
                )
            else:
                found.append(self.control_ids[object_id(control)])
        return sorted(found)

    def _verification(self, verification: Verification, subject: str) -> IR:
        where = f"{subject}, verification"
        given = verification.date
        date: str | None
        if given is None or isinstance(given, str):
            # A string is left to the core, which checks the format.
            date = given
        elif isinstance(given, datetime.date):
            date = datetime.date.isoformat(given)
        else:
            self.problems.append(
                f"{where}: the date must be a datetime.date, got {given!r}"
            )
            date = None
        return {
            "evidence": self._strings(verification.evidence, where, "evidence"),
            "date": date,
            "by": verification.by,
        }

    # ---------------------------------------------------------------- exprs

    def _expr(self, node: Node, scope: _Scope, where: str) -> IR:
        operation = node.op
        if operation == "lit":
            return {"op": "lit", "value": self._literal(node.args[0], where)}
        if operation == "prop":
            owner, name = node.args
            self._schema(owner)
            if not issubclass(scope.schema, owner):
                self.problems.append(
                    f"{where}: property '{name}' of {owner.__name__} is not part of"
                    f" {scope.schema.__name__}, the schema of {scope.element.__name__}"
                )
            return {"op": "prop", "schema": self._type_id_of(owner), "name": name}
        if operation == "pair":
            relation, predicate = node.args
            relation_ir = self._expr(relation, scope, where)
            inner = _Scope(Flow, FlowProps, in_pair=True)
            return {
                "op": "pair",
                "owner": relation_ir["owner"],
                "predicate": self._expr(predicate, inner, where),
            }
        if operation in ("rel", "derived"):
            owner, name = node.args
            if operation == "rel" and scope.in_pair and name == "pair":
                # Only `Flow.pair` can be a leaf on its own.
                self.problems.append(
                    f"{where}: 'pair' can't be nested, the counterpart of the"
                    " counterpart is the flow itself"
                )
            elif not issubclass(scope.element, owner):
                self.problems.append(
                    f"{where}: '{name}' of {owner.__name__} is not available on"
                    f" {scope.element.__name__}"
                )
            return {
                "op": operation,
                "owner": self._type_id_of(owner),
                "name": name,
            }
        if operation == "of_type":
            relation, cls = node.args
            relation_ir = self._expr(relation, scope, where)
            if not _is_asset_class(cls):
                name = cls.__name__ if isinstance(cls, type) else repr(cls)
                self.problems.append(f"{where}: '{name}' is not an asset class")
                return {"op": "of_type", "relation": relation_ir, "schema": ""}
            self._schema(cls)
            return {
                "op": "of_type",
                "relation": relation_ir,
                "schema": self._type_id_of(cls),
            }
        if operation in ("any", "all"):
            relation, predicate = node.args
            relation_ir = self._expr(relation, scope, where)
            item = _rel_item(relation)
            if item is None:
                # `of_type` has reported its class already.
                if relation.op != "of_type":
                    _owner, name = relation.args
                    self.problems.append(f"{where}: '{name}' is not a relation")
                return {
                    "op": operation,
                    "relation": relation_ir,
                    "predicate": {"op": "invalid"},
                }
            self._schema(item)
            inner = _Scope(item, item)
            return {
                "op": operation,
                "relation": relation_ir,
                "predicate": self._expr(predicate, inner, where),
            }
        return {
            "op": operation,
            "args": [self._expr(argument, scope, where) for argument in node.args],
        }


def _is_asset_class(cls: object) -> bool:
    return isinstance(cls, type) and issubclass(cls, Asset)


_STRIDE_KINDS: dict[Stride, ControlKind] = {
    Stride.SPOOFING: ControlKind.AUTHENTICATION,
    Stride.TAMPERING: ControlKind.INTEGRITY,
    Stride.REPUDIATION: ControlKind.NON_REPUDIATION,
    Stride.INFORMATION_DISCLOSURE: ControlKind.CONFIDENTIALITY,
    Stride.DENIAL_OF_SERVICE: ControlKind.AVAILABILITY,
    Stride.ELEVATION_OF_PRIVILEGE: ControlKind.AUTHORIZATION,
}
"""The kind of the property each STRIDE category violates."""


def _element_assets(element: Element[Any]) -> list[Any]:
    """The carried or held and the named assets of an element, wrong items too."""
    held: list[Any] = element.__dict__.get("data", [])
    named: list[Any] = element.__dict__.get("assets", [])
    return [*held, *named]


def _rel_item(node: Node) -> type[Any] | None:
    if node.op == "of_type":
        cls = node.args[1]
        return cls if _is_asset_class(cls) else None
    owner, name = node.args
    descriptor = vars(owner).get(name)
    return descriptor.item if isinstance(descriptor, Rel) else None


def _describe(declared_type: Any) -> str:
    return (
        declared_type.__name__
        if isinstance(declared_type, type)
        else str(declared_type)
    )


__all__ = ["IR", "IR_VERSION", "lower", "lower_with_scales", "type_id"]
