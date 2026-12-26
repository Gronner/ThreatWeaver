# pyright: reportUnknownArgumentType=false, reportUnnecessaryIsInstance=false
"""The objects of the model: elements, assets, components, boundaries, controls
and assumptions, with the checks of ports and boundary membership."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from threatweaver._fields import id_text, object_id, shown, wrong_item
from threatweaver._lower.schemas import Schemas
from threatweaver._lower.state import IR
from threatweaver.model import (
    ASSET_ATTRIBUTES,
    Asset,
    Assumption,
    AssumptionStatus,
    Boundary,
    Component,
    Control,
    DataStore,
    Element,
    Flow,
)
from threatweaver.props import Props


class Objects(Schemas):
    """Checks how the objects of the model fit together and lowers them."""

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
                if not isinstance(endpoint, Element):
                    continue  # Reported with the flow.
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
                        end_id = self.element_ids.get(
                            object_id(endpoint), id_text(endpoint.id)
                        )
                        component_id = self.component_ids[object_id(component)]
                        self._report_once(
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
                        self._report_once(
                            f"boundary '{id_text(child.id)}' is a child of several"
                            " boundaries"
                        )
                    parent[child_key] = object_id(boundary)
                    continue
                members: Iterable[Element[Any]]
                if isinstance(child, Component):
                    members = child.all_elements()
                elif isinstance(child, Flow):
                    self._report_once(
                        f"boundary '{id_text(boundary.id)}': flow"
                        f" '{id_text(child.id)}' can't be a child"
                        " (flows cross boundaries, they aren't inside)"
                    )
                    continue
                elif isinstance(child, Element):
                    members = [child]
                else:
                    continue  # Reported when the model was collected.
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
        """Lower a boundary. `parent` comes from `_boundaries`."""
        parent_id = parent[object_id(boundary)]
        boundary_id = self.boundary_ids[object_id(boundary)]
        return {
            "id": boundary_id,
            **self._names(boundary, f"boundary '{boundary_id}'"),
            "parent": None if parent_id is None else self.boundary_ids[parent_id],
        }

    # ------------------------------------------------------------- elements

    def _element_types(self, cls: type[Any]) -> list[str]:
        """The type chain from `Element` down to the class, as IDs."""
        self._check_schema_chain(cls)
        return [
            self._type_id_of(klass)
            for klass in reversed(cls.__mro__)
            if issubclass(klass, Element)
        ]

    def _element(self, element: Element[Any], boundary_of: dict[int, int]) -> IR:
        """Lower a DFD element or a flow. `boundary_of` comes from `_boundaries`."""
        element_id = self.element_ids[object_id(element)]
        schema = self._element_schemas[type(element)]
        self._schema(schema)
        # `element.props` would create them.
        props = element._props  # pyright: ignore[reportPrivateUsage]
        values: IR = {}
        if props is not None:
            if type(props) is not schema:
                self.problems.append(
                    f"'{element_id}': properties are a {type(props).__name__}, but"
                    f" {type(element).__name__} takes {schema.__name__}"
                )
            if isinstance(props, Props):
                self._check_names(props, f"'{element_id}'")
            if type(props) is schema:
                values = self._values(props, f"'{element_id}'")
        component = element.component
        boundary = boundary_of.get(object_id(element))
        result: IR = {
            "id": element_id,
            **self._names(element, f"'{element_id}'"),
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

    def _endpoint(self, endpoint: Any, flow_id: str) -> str:
        """The ID of the source or the destination of a flow. Empty for a wrong one."""
        if isinstance(endpoint, Component):
            self._report_once(
                f"flow '{flow_id}': endpoint '{self._full_id(endpoint)}' is a"
                " component, not a DFD element (connect the flow to one of its ports)"
            )
            return ""
        if not isinstance(endpoint, Element):
            self._report_once(
                f"flow '{flow_id}': endpoint {shown(endpoint)} is not a DFD element"
            )
            return ""
        if isinstance(endpoint, Flow):
            self._report_once(
                f"flow '{flow_id}': endpoint '{id_text(endpoint.id)}' is a flow,"
                " not a DFD element"
            )
            return ""
        return self.element_ids[object_id(endpoint)]

    def _component(self, component: Component) -> IR:
        parent = component.parent
        component_id = self.component_ids[object_id(component)]
        where = f"component '{component_id}'"
        return {
            "id": component_id,
            **self._names(component, where),
            "parent": None if parent is None else self.component_ids[object_id(parent)],
            "ports": {
                self._readable(name, where, "the name of a port"): self.element_ids[
                    object_id(port)
                ]
                for name, port in sorted(component.ports.items())
                if object_id(port) in self.element_ids
            },
        }

    # ------------------------------------- assets, controls and assumptions

    def _asset(self, asset: Asset) -> IR:
        asset_id = self.asset_ids[object_id(asset)]
        subject = f"asset '{asset_id}'"
        self._schema(type(asset))
        self._check_names(asset, subject, ASSET_ATTRIBUTES)
        return {
            "id": asset_id,
            **self._names(asset, subject),
            "types": [
                self._type_id_of(klass)
                for klass in reversed(type(asset).__mro__)
                if issubclass(klass, Asset)
            ],
            "component": self._component_ref(asset.component),
            "schema": self._type_id_of(type(asset)),
            "props": self._values(asset, subject),
        }

    def _control(self, control: Control) -> IR:
        subject = f"control '{self.control_ids[object_id(control)]}'"
        return {
            "id": self.control_ids[object_id(control)],
            **self._names(control, subject),
            "kinds": self._kinds(control.kinds, subject),
            "evidence": self._strings(control.evidence, subject, "evidence"),
            "component": self._component_ref(control.component),
        }

    def _component_ref(self, component: Component | None) -> str | None:
        """The ID of the component that owns a control or an asset, if any."""
        return None if component is None else self._full_id(component)

    def _assumption(self, assumption: Assumption) -> IR:
        subject = f"assumption '{self.assumption_ids[object_id(assumption)]}'"
        status = assumption.status
        if not isinstance(status, AssumptionStatus):
            self.problems.append(
                f"{subject}: the status must be an AssumptionStatus, got"
                f" {shown(status)}"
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
            **self._names(assumption, subject),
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
                known: Any = obj
                full_id = known.id if kind == "boundary" else self._full_id(known)
                twin = self._twin("element" if kind == "component" else kind, full_id)
                self._report_once(
                    f"{subject}: {kind} '{id_text(known.id)}' is not part of the"
                    f" model{twin}"
                )
                return None
        self._report_once(f"{subject}: {wrong_item(obj, 'a model element')}")
        return None
