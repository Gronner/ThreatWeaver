# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false, reportUnknownArgumentType=false, reportPrivateUsage=false, reportUnnecessaryIsInstance=false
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

import builtins
import types
import typing
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from threatweaver._expr import Node
from threatweaver._fields import Prop, Rel, Schema, all_fields, own_fields
from threatweaver.errors import ModelError
from threatweaver.model import (
    Asset,
    Boundary,
    Component,
    DataAsset,
    Element,
    Flow,
    Model,
    element_schema,
)
from threatweaver.rules import Rule

IR_VERSION = 1

_oid = builtins.id  # constructors and some functions take a parameter named `id`

IR = dict[str, Any]


def type_id(cls: type[Any]) -> str:
    """The stable, fully qualified ID of a class: `module.QualName`."""
    return f"{cls.__module__}.{cls.__qualname__}"


def lower(model: Model) -> IR:
    """Lower `model` to the IR. Raises `ModelError` listing all problems."""
    return _Lowering(model).run()


@dataclass(frozen=True)
class _Scope:
    """What a rule expression may refer to: the target type and its schema."""

    element: type[Any]
    schema: type[Any]


@dataclass
class _Collected:
    elements: dict[int, Element[Any]] = field(default_factory=lambda: {})
    components: dict[int, Component] = field(default_factory=lambda: {})
    boundaries: dict[int, Boundary] = field(default_factory=lambda: {})
    assets: dict[int, DataAsset] = field(default_factory=lambda: {})


class _Lowering:
    def __init__(self, model: Model) -> None:
        self.model = model
        self.problems: list[str] = []
        self.col = _Collected()
        # object id -> full ID
        self.element_ids: dict[int, str] = {}
        self.component_ids: dict[int, str] = {}
        self.asset_ids: dict[int, str] = {}
        self.boundary_ids: dict[int, str] = {}
        self.schemas: dict[type[Any], IR | None] = {}
        self.enums: dict[type[Enum], IR] = {}
        self._hints: dict[type[Any], dict[str, Any]] = {}

    # ------------------------------------------------------------------ run

    def run(self) -> IR:
        self._collect()
        self._assign_ids()
        self._check_ports()
        boundary_of, boundary_parent = self._boundaries()
        elements = [self._element(e, boundary_of) for e in self.col.elements.values()]
        assets = [self._asset(a) for a in self.col.assets.values()]
        components = [self._component(c) for c in self.col.components.values()]
        boundaries = [
            self._boundary(b, boundary_parent) for b in self.col.boundaries.values()
        ]
        rules = self._rules()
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
            "enums": sorted(self.enums.values(), key=lambda e: e["id"]),
            "schemas": sorted(
                (s for s in self.schemas.values() if s is not None),
                key=lambda s: s["id"],
            ),
            "components": sorted(components, key=lambda c: c["id"]),
            "boundaries": sorted(boundaries, key=lambda b: b["id"]),
            "assets": sorted(assets, key=lambda a: a["id"]),
            "elements": sorted(elements, key=lambda e: e["id"]),
            "rules": rules,
        }

    # -------------------------------------------------------------- collect

    def _collect(self) -> None:
        col = self.col
        pending: list[Any] = [
            *self.model.flows,
            *self.model.elements,
            *self.model.components,
            *self.model.boundaries,
        ]
        while pending:
            obj = pending.pop()
            if isinstance(obj, Boundary):
                if _oid(obj) in col.boundaries:
                    continue
                col.boundaries[_oid(obj)] = obj
                pending.extend(obj.children)
            elif isinstance(obj, Component):
                root = obj
                while root._parent is not None:
                    root = root._parent
                if _oid(root) in col.components:
                    continue
                self._add_component_tree(root, pending)
            elif isinstance(obj, Element):
                if _oid(obj) in col.elements:
                    continue
                col.elements[_oid(obj)] = obj
                if obj._component is not None:
                    pending.append(obj._component)
                if isinstance(obj, Flow):
                    pending.extend((obj.source, obj.destination))
                    for asset in obj.data:
                        col.assets[_oid(asset)] = asset
                    if obj.pair is not None:
                        pending.append(obj.pair)
            else:
                self.problems.append(f"{obj!r} is not a model element")

    def _add_component_tree(self, root: Component, pending: list[Any]) -> None:
        self.col.components[_oid(root)] = root
        pending.extend(root._elements)
        pending.extend(root._flows)
        for nested in root._components:
            self._add_component_tree(nested, pending)

    # ------------------------------------------------------------------ IDs

    @staticmethod
    def _component_path(component: Component | None) -> list[Component]:
        path: list[Component] = []
        while component is not None:
            path.append(component)
            component = component._parent
        path.reverse()
        return path

    def _assign_ids(self) -> None:
        seen: dict[tuple[str, str], Any] = {}

        def register(kind: str, full_id: str, obj: Any, target: dict[int, str]) -> None:
            target[_oid(obj)] = full_id
            other = seen.setdefault((kind, full_id), obj)
            if other is not obj:
                self.problems.append(f"duplicate {kind} ID '{full_id}'")

        for component in self.col.components.values():
            full = "/".join(c.id for c in self._component_path(component))
            register("element", full, component, self.component_ids)
        for element in self.col.elements.values():
            path = [c.id for c in self._component_path(element._component)]
            register(
                "element", "/".join([*path, element.id]), element, self.element_ids
            )
        for asset in self.col.assets.values():
            register("asset", asset.id, asset, self.asset_ids)
        for boundary in self.col.boundaries.values():
            register("boundary", boundary.id, boundary, self.boundary_ids)

    # ---------------------------------------------------------------- ports

    def _check_ports(self) -> None:
        """Elements inside a component are reachable from outside only via ports."""
        for flow in (e for e in self.col.elements.values() if isinstance(e, Flow)):
            flow_path = self._component_path(flow._component)
            for end in (flow.source, flow.destination):
                end_path = self._component_path(end._component)
                shared = 0
                while (
                    shared < min(len(flow_path), len(end_path))
                    and flow_path[shared] is end_path[shared]
                ):
                    shared += 1
                for component in end_path[shared:]:
                    exposed = {_oid(e) for e in component._ports.values()}
                    if _oid(end) not in exposed:
                        flow_id = self.element_ids[_oid(flow)]
                        end_id = self.element_ids.get(_oid(end), end.id)
                        component_id = self.component_ids[_oid(component)]
                        self.problems.append(
                            f"flow '{flow_id}': endpoint '{end_id}' is not exposed"
                            f" as a port of component '{component_id}'"
                        )
                        break

    # ----------------------------------------------------------- boundaries

    def _boundaries(self) -> tuple[dict[int, int], dict[int, int | None]]:
        """The innermost boundary per element and the parent of each boundary."""
        parent: dict[int, int | None] = {
            _oid(b): None for b in self.col.boundaries.values()
        }
        listed: dict[int, list[int]] = {}
        for boundary in self.col.boundaries.values():
            for child in boundary.children:
                if isinstance(child, Boundary):
                    cid = _oid(child)
                    if parent.get(cid) not in (None, _oid(boundary)):
                        self.problems.append(
                            f"boundary '{child.id}' is a child of several boundaries"
                        )
                    parent[cid] = _oid(boundary)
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
                    listed.setdefault(_oid(member), []).append(_oid(boundary))

        def depth(bid: int) -> int:
            n, seen = 0, {bid}
            current = parent[bid]
            while current is not None:
                if current in seen:
                    self.problems.append("boundaries are nested in a cycle")
                    return n
                seen.add(current)
                n += 1
                current = parent[current]
            return n

        def ancestors(bid: int) -> set[int]:
            result: set[int] = set()
            current = parent[bid]
            while current is not None and current not in result:
                result.add(current)
                current = parent[current]
            return result

        innermost: dict[int, int] = {}
        for eid, bids in listed.items():
            ordered = sorted(set(bids), key=depth, reverse=True)
            deepest = ordered[0]
            if not all(other in ancestors(deepest) for other in ordered[1:]):
                names = ", ".join(sorted(self.col.boundaries[b].id for b in ordered))
                self.problems.append(
                    f"'{self.element_ids[eid]}' is in several boundaries that don't"
                    f" contain each other: {names}"
                )
                continue
            innermost[eid] = deepest
        return innermost, parent

    def _boundary(self, boundary: Boundary, parent: dict[int, int | None]) -> IR:
        parent_id = parent[_oid(boundary)]
        return {
            "id": self.boundary_ids[_oid(boundary)],
            "name": boundary.name,
            "description": boundary.description,
            "parent": None if parent_id is None else self.boundary_ids[parent_id],
        }

    # ------------------------------------------------------------- elements

    def _element_types(self, cls: type[Any]) -> list[str]:
        return [type_id(c) for c in reversed(cls.__mro__) if issubclass(c, Element)]

    def _element(self, element: Element[Any], boundary_of: dict[int, int]) -> IR:
        eid = self.element_ids[_oid(element)]
        schema = element_schema(type(element))
        self._schema(schema)
        props = element._props
        values: IR = {}
        if props is not None:
            if not isinstance(props, schema):
                self.problems.append(
                    f"'{eid}': properties are a {type(props).__name__}, but"
                    f" {type(element).__name__} takes {schema.__name__}"
                )
            else:
                values = self._values(props, f"'{eid}'")
        component = element._component
        boundary = boundary_of.get(_oid(element))
        result: IR = {
            "id": eid,
            "name": element.name,
            "description": element.description,
            "types": self._element_types(type(element)),
            "schema": type_id(schema),
            "props": values,
            "component": None
            if component is None
            else self.component_ids[_oid(component)],
            "boundary": None if boundary is None else self.boundary_ids[boundary],
        }
        if isinstance(element, Flow):
            flow: Flow[Any] = element
            result["flow"] = {
                "source": self._endpoint(flow.source, eid),
                "destination": self._endpoint(flow.destination, eid),
                "data": sorted(self.asset_ids[_oid(a)] for a in flow.data),
                "pair": None
                if flow.pair is None
                else self.element_ids[_oid(flow.pair)],
            }
        return result

    def _endpoint(self, end: Element[Any], flow_id: str) -> str:
        if _oid(end) not in self.element_ids:
            self.problems.append(
                f"flow '{flow_id}': endpoint {end!r} is not part of the model"
            )
            return ""
        return self.element_ids[_oid(end)]

    def _asset(self, asset: DataAsset) -> IR:
        aid = self.asset_ids[_oid(asset)]
        self._schema(type(asset))
        return {
            "id": aid,
            "name": asset.name,
            "description": asset.description,
            "types": [
                type_id(c)
                for c in reversed(type(asset).__mro__)
                if issubclass(c, Asset)
            ],
            "schema": type_id(type(asset)),
            "props": self._values(asset, f"asset '{aid}'"),
        }

    def _component(self, component: Component) -> IR:
        parent = component._parent
        return {
            "id": self.component_ids[_oid(component)],
            "name": component.name,
            "description": component.description,
            "parent": None if parent is None else self.component_ids[_oid(parent)],
            "ports": {
                name: self.element_ids[_oid(e)]
                for name, e in sorted(component._ports.items())
                if _oid(e) in self.element_ids
            },
        }

    # -------------------------------------------------------------- schemas

    def _field_types(self, cls: type[Any]) -> dict[str, Any]:
        if cls not in self._hints:
            try:
                self._hints[cls] = typing.get_type_hints(cls)
            except Exception as error:
                self.problems.append(
                    f"can't resolve the annotations of {type_id(cls)}: {error}"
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
                f"{type_id(owner)}.{name} must be annotated Prop[T], not {hint!r}"
            )
        return None

    def _schema(self, cls: type[Any]) -> None:
        if cls in self.schemas:
            return
        self.schemas[cls] = None  # guards against cycles
        bases = [b for b in cls.__bases__ if issubclass(b, Schema) and b is not Schema]
        for base in bases:
            self._schema(base)
        fields: list[IR] = []
        for name, prop in own_fields(cls).items():
            declared = self._field_type(cls, name)
            if declared is None:
                continue
            where = f"{type_id(cls)}.{name}"
            entry: IR = {
                "name": name,
                "type": self._type(declared, where),
                "required": prop.required,
            }
            if prop.has_default:
                entry["default"] = self._value(prop.default, declared, where)
            fields.append(entry)
        self.schemas[cls] = {
            "id": type_id(cls),
            "bases": [type_id(b) for b in bases],
            "fields": fields,
        }

    def _type(self, tp: Any, where: str) -> IR:
        if tp is bool:
            return {"type": "bool"}
        if tp is int:
            return {"type": "int"}
        if tp is float:
            return {"type": "float"}
        if tp is str:
            return {"type": "str"}
        if isinstance(tp, type) and issubclass(tp, Enum):
            self._enum(tp)
            return {"type": "enum", "id": type_id(tp)}
        origin = typing.get_origin(tp)
        args = typing.get_args(tp)
        if origin is list and len(args) == 1:
            return {"type": "list", "item": self._type(args[0], where)}
        if origin in (typing.Union, types.UnionType):
            inner = [a for a in args if a is not type(None)]
            if len(inner) == 1 and len(args) == 2:
                return {"type": "optional", "item": self._type(inner[0], where)}
        target: Any = origin if isinstance(origin, type) else tp
        if isinstance(target, type) and issubclass(target, (Element, Asset)):
            return {"type": "ref", "target": type_id(target)}
        self.problems.append(f"{where}: unsupported property type {tp!r}")
        return {"type": "unsupported"}

    def _enum(self, cls: type[Enum]) -> None:
        if cls in self.enums:
            return
        variants: list[IR] = []
        for index, member in enumerate(cls):
            value = member.value
            number = (
                value
                if isinstance(value, int) and not isinstance(value, bool)
                else index
            )
            variants.append({"name": member.name, "value": number})
        self.enums[cls] = {"id": type_id(cls), "variants": variants}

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

    def _value(self, value: Any, tp: Any, where: str) -> IR:
        """Encode a property value, checked against the declared type."""
        ok, encoded = self._encode(value, tp, where)
        if not ok:
            self.problems.append(f"{where}: expected {_describe(tp)}, got {value!r}")
        return encoded

    def _encode(self, value: Any, tp: Any, where: str) -> tuple[bool, IR]:
        bad: tuple[bool, IR] = (False, {"type": "invalid"})
        if tp is bool:
            return (
                (True, {"type": "bool", "value": value})
                if isinstance(value, bool)
                else bad
            )
        if tp is int:
            if isinstance(value, int) and not isinstance(value, bool):
                return True, {"type": "int", "value": value}
            return bad
        if tp is float:
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                return True, {"type": "float", "value": float(value)}
            return bad
        if tp is str:
            return (
                (True, {"type": "str", "value": value})
                if isinstance(value, str)
                else bad
            )
        if isinstance(tp, type) and issubclass(tp, Enum):
            if isinstance(value, tp):
                self._enum(tp)
                return True, {"type": "enum", "id": type_id(tp), "variant": value.name}
            return bad
        origin = typing.get_origin(tp)
        args = typing.get_args(tp)
        if origin is list and len(args) == 1:
            if not isinstance(value, (list, tuple)):
                return bad
            items = [self._encode(v, args[0], where) for v in value]
            if not all(ok for ok, _ in items):
                return bad
            return True, {"type": "list", "items": [enc for _, enc in items]}
        if origin in (typing.Union, types.UnionType):
            inner = [a for a in args if a is not type(None)]
            if value is None and len(inner) < len(args):
                return True, {"type": "none"}
            if len(inner) == 1:
                return self._encode(value, inner[0], where)
            return bad
        target: Any = origin if isinstance(origin, type) else tp
        if isinstance(target, type) and issubclass(target, (Element, Asset)):
            if not isinstance(value, target):
                return bad
            ids = self.element_ids if isinstance(value, Element) else self.asset_ids
            if _oid(value) not in ids:
                self.problems.append(f"{where}: {value!r} is not part of the model")
                return True, {"type": "invalid"}
            return True, {"type": "ref", "value": ids[_oid(value)]}
        return bad

    def _literal(self, value: Any, where: str) -> IR:
        """Encode a literal in an expression by its own type."""
        if value is None:
            return {"type": "none"}
        if isinstance(value, bool):
            return {"type": "bool", "value": value}
        if isinstance(value, int):
            return {"type": "int", "value": value}
        if isinstance(value, float):
            return {"type": "float", "value": value}
        if isinstance(value, str):
            return {"type": "str", "value": value}
        if isinstance(value, Enum):
            self._enum(type(value))
            return {"type": "enum", "id": type_id(type(value)), "variant": value.name}
        if isinstance(value, (list, tuple)):
            return {
                "type": "list",
                "items": [self._literal(v, where) for v in value],
            }
        self.problems.append(f"{where}: unsupported literal {value!r}")
        return {"type": "invalid"}

    # ---------------------------------------------------------------- rules

    def _rules(self) -> list[IR]:
        profile = self.model.profile
        if profile is None:
            return []
        seen: set[str] = set()
        lowered: list[IR] = []
        for rule in profile.rules:
            if rule.id in seen:
                self.problems.append(f"duplicate rule ID '{rule.id}'")
            seen.add(rule.id)
            lowered.append(self._rule(rule))
        return sorted(lowered, key=lambda r: r["id"])

    def _rule(self, rule: Rule[Any]) -> IR:
        target = rule.target
        where = f"rule '{rule.id}'"
        if not (isinstance(target, type) and issubclass(target, Element)):
            self.problems.append(
                f"{where}: the target {target!r} is not an element type"
            )
            return {"id": rule.id}
        schema = element_schema(target)
        self._schema(schema)
        category = rule.category
        return {
            "id": rule.id,
            "category": None
            if category is None
            else f"{type(category).__name__}.{category.name}",
            "target": type_id(target),
            "schema": type_id(schema),
            "when": None
            if rule.when is None
            else self._expr(rule.when.node, _Scope(target, schema), where),
            "title": rule.title,
            "description": rule.description,
            "references": list(rule.references),
        }

    def _expr(self, node: Node, scope: _Scope, where: str) -> IR:
        op = node.op
        if op == "lit":
            return {"op": "lit", "value": self._literal(node.args[0], where)}
        if op == "prop":
            owner, name = node.args
            self._schema(owner)
            if not issubclass(scope.schema, owner):
                self.problems.append(
                    f"{where}: property '{name}' of {owner.__name__} is not part of"
                    f" {scope.schema.__name__}, the schema of {scope.element.__name__}"
                )
            return {"op": "prop", "schema": type_id(owner), "name": name}
        if op in ("rel", "derived"):
            owner, name = node.args
            if not issubclass(scope.element, owner):
                self.problems.append(
                    f"{where}: '{name}' of {owner.__name__} is not available on"
                    f" {scope.element.__name__}"
                )
            return {"op": op, "owner": type_id(owner), "name": name}
        if op in ("any", "all"):
            relation, predicate = node.args
            rel = self._expr(relation, scope, where)
            _owner, name = relation.args
            item = _rel_item(relation)
            if item is None:
                self.problems.append(f"{where}: '{name}' is not a relation")
                return {"op": op, "relation": rel, "predicate": {"op": "invalid"}}
            self._schema(item)
            inner = _Scope(item, item)
            return {
                "op": op,
                "relation": rel,
                "predicate": self._expr(predicate, inner, where),
            }
        return {"op": op, "args": [self._expr(a, scope, where) for a in node.args]}


def _rel_item(node: Node) -> type[Any] | None:
    owner, name = node.args
    descriptor = vars(owner).get(name)
    return descriptor.item if isinstance(descriptor, Rel) else None


def _describe(tp: Any) -> str:
    return tp.__name__ if isinstance(tp, type) else str(tp)


__all__ = ["IR", "IR_VERSION", "lower", "type_id"]
