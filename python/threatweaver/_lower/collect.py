# pyright: reportUnknownArgumentType=false, reportUnnecessaryIsInstance=false
"""The first passes: collect what the model reaches and give everything its ID."""

from __future__ import annotations

from typing import Any

from threatweaver._fields import object_id
from threatweaver._lower.state import State
from threatweaver.model import (
    Asset,
    Assumption,
    Boundary,
    Component,
    Control,
    Element,
    Flow,
)
from threatweaver.rules import ManualThreat


class Collecting(State):
    """Collects the objects of the model and namespaces their IDs by component."""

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


def _element_assets(element: Element[Any]) -> list[Any]:
    """The carried or held and the named assets of an element, wrong items too."""
    held: list[Any] = element.__dict__.get("data", [])
    named: list[Any] = element.__dict__.get("assets", [])
    return [*held, *named]
