# pyright: reportUnknownArgumentType=false, reportUnnecessaryIsInstance=false
"""The first passes: collect what the model reaches and give everything its ID."""

from __future__ import annotations

from typing import Any

from threatweaver._fields import NotAList, id_text, object_id, shown, wrong_item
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
        """Follow the references of the model to everything they reach.

        The controls come later, with the IDs of the elements they belong to.
        """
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
                for child in obj.children:
                    if isinstance(child, NotAList):
                        problem = wrong_item(child, "a model element")
                        self._report_once(f"boundary '{id_text(obj.id)}': {problem}")
                    else:
                        pending.append(child)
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
                    # A wrong endpoint is reported with the flow, and isn't part
                    # of the model.
                    pending.extend(
                        endpoint
                        for endpoint in (obj.source, obj.destination)
                        if isinstance(endpoint, Element)
                    )
                    if obj.pair is not None:
                        pending.append(obj.pair)
            else:
                self._report_wrong_item(obj, "a model element")
        for asset in self.model.assets:
            if isinstance(asset, Asset):
                collected.assets[object_id(asset)] = asset
            else:
                self._report_wrong_item(asset, "an asset")
        for assumption in self.model.assumptions:
            if isinstance(assumption, Assumption):
                collected.assumptions[object_id(assumption)] = assumption
            else:
                self._report_wrong_item(assumption, "an assumption")
        for threat in self.model.threats:
            if isinstance(threat, ManualThreat):
                collected.manual_threats[object_id(threat)] = threat
            else:
                self._report_wrong_item(threat, "a manual threat")

    def _report_wrong_item(self, item: object, kind: str) -> None:
        """Report something else than an object of the `kind` in a list of the model."""
        problem = wrong_item(item, kind)
        if isinstance(item, NotAList):
            problem = f"model '{id_text(self.model.id)}': {problem}"
        self._report_once(problem)

    def _add_component_tree(self, root: Component, pending: list[Any]) -> None:
        """Collect a component and those inside it. `pending` gets their elements."""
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
        """The component and the ones around it, the outermost first."""
        path: list[Component] = []
        while component is not None:
            path.append(component)
            component = component.parent
        path.reverse()
        return path

    def _local_id(self, obj: Any) -> str:
        """The ID of `obj`. Anything but a string is a problem."""
        if not isinstance(obj.id, str):
            self._report_once(
                f"{shown(obj)} has an ID that is not a string: {shown(obj.id)}"
            )
            return id_text(obj.id)
        return self._readable(obj.id, obj, "the ID")

    def _text(self, value: Any, where: str, what: str) -> str:
        """A text of the user. Anything but a string is a problem.

        `where` names the object, `what` its text (`the name`).
        """
        if isinstance(value, str):
            return self._readable(value, where, what)
        self._report_once(f"{where}: {what} must be a string, got {shown(value)}")
        return ""

    def _names(self, obj: Any, where: str) -> dict[str, str]:
        """The name and the description of an object, as in the IR."""
        return {
            "name": self._text(obj.name, where, "the name"),
            "description": self._text(obj.description, where, "the description"),
        }

    def _full_id(self, obj: Component | Element[Any] | Control | Asset) -> str:
        """The path of the owning component, then the ID of `obj`.

        Also for an object that isn't part of the model, to name it in a problem.
        """
        owner = obj.parent if isinstance(obj, Component) else obj.component
        path = [*self._component_path(owner), obj]
        return "/".join(self._local_id(part) for part in path)

    def _manual_full_id(self, threat: ManualThreat, local_id: str) -> str:
        """The ID of a manual threat: the component path of its element, then
        the ID the user gave it. Same namespacing as for elements."""
        element = threat.element
        if not isinstance(element, Element) or element.component is None:
            return local_id
        return f"{self._full_id(element.component)}/{local_id}"

    def _assign_ids(self) -> None:
        """Give every object its full ID, and collect the controls."""

        def register(kind: str, full_id: str, obj: Any, target: dict[int, str]) -> None:
            target[object_id(obj)] = full_id
            # An ID that isn't a string has been reported, and is no duplicate of
            # one that looks the same. That holds for the IDs in its path, too.
            owner = obj.element if isinstance(obj, ManualThreat) else obj
            path = self._component_path(
                owner.parent
                if isinstance(owner, Component)
                else getattr(owner, "component", None)
            )
            if not all(isinstance(part.id, str) for part in (*path, obj)):
                return
            if self._named.setdefault((kind, full_id), obj) is not obj:
                self.problems.append(duplicate_id(kind, full_id))

        for component in self.collected.components.values():
            full_id = self._full_id(component)
            register("element", full_id, component, self.component_ids)
        for element in self.collected.elements.values():
            register("element", self._full_id(element), element, self.element_ids)
        for element in self.collected.elements.values():
            for control in element.controls:
                if isinstance(control, Control):
                    self.collected.controls[object_id(control)] = control
                else:
                    self._report_once(
                        f"'{self.element_ids[object_id(element)]}':"
                        f" {wrong_item(control, 'a control')}"
                    )
        for element in self.collected.elements.values():
            for asset in _element_assets(element):
                if not isinstance(asset, Asset):
                    self._report_once(
                        f"'{self.element_ids[object_id(element)]}':"
                        f" {wrong_item(asset, 'an asset')}"
                    )
        for kind, owned, target in (
            ("control", self.collected.controls, self.control_ids),
            ("asset", self.collected.assets, self.asset_ids),
        ):
            for obj in owned.values():
                register(kind, self._full_id(obj), obj, target)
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
                    " '.', '_' and '-', and start with a letter or a digit"
                )
            register(
                "manual threat",
                self._manual_full_id(threat, local_id),
                threat,
                self.manual_threat_ids,
            )

    def _check_owner(self, kind: str, obj: Control | Asset) -> None:
        """Check the local ID of an owned object, and that its owner is in the model."""
        owner = obj.component
        if owner is None:
            return
        local = self._local_id(obj)
        if "/" in local:
            # The component path is added here, the user doesn't write it.
            self.problems.append(
                f"{kind} '{local}': IDs consist of lowercase letters, digits and '-',"
                " and start with a letter or a digit"
            )
        if object_id(owner) not in self.collected.components:
            self.problems.append(
                f"{kind} '{local}' belongs to component '{self._full_id(owner)}',"
                " which isn't part of the model"
                f"{self._twin('element', self._full_id(owner))}"
            )


def duplicate_id(kind: str, identifier: str) -> str:
    """The problem of two objects with one ID."""
    return (
        f"duplicate {kind} ID '{identifier}': two objects have it. Give them different"
        " IDs, or create the object once and reuse it"
    )


def _element_assets(element: Element[Any]) -> list[Any]:
    """The carried or held and the named assets of an element, wrong items too."""
    held: list[Any] = element.__dict__.get("data", [])
    named: list[Any] = element.__dict__.get("assets", [])
    return [*held, *named]
