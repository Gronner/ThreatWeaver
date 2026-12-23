# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false, reportUnknownArgumentType=false, reportUnnecessaryIsInstance=false
"""The rules of the profile with their conditions, and the manual threats."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from threatweaver._expr import Node, condition
from threatweaver._fields import Rel, object_id
from threatweaver._lower.schemas import Schemas
from threatweaver._lower.state import IR
from threatweaver.model import Asset, ControlKind, Element, Flow, element_schema
from threatweaver.props import FlowProps
from threatweaver.rules import ManualThreat, Rule, Stride

_STRIDE_KINDS: dict[Stride, ControlKind] = {
    Stride.SPOOFING: ControlKind.AUTHENTICATION,
    Stride.TAMPERING: ControlKind.INTEGRITY,
    Stride.REPUDIATION: ControlKind.NON_REPUDIATION,
    Stride.INFORMATION_DISCLOSURE: ControlKind.CONFIDENTIALITY,
    Stride.DENIAL_OF_SERVICE: ControlKind.AVAILABILITY,
    Stride.ELEVATION_OF_PRIVILEGE: ControlKind.AUTHORIZATION,
}
"""The kind of the property each STRIDE category violates."""


@dataclass(frozen=True)
class _Scope:
    """What a rule expression may refer to: the target type and its schema."""

    element: type[Any]
    schema: type[Any]
    in_pair: bool = False
    """Whether the expression is the predicate of a pair, where every leaf
    refers to the counterpart and `pair` can't be nested."""


class Rules(Schemas):
    """Lowers rules, their expression trees and manual threats."""

    def _rules(self) -> list[IR]:
        profile = self.model.profile
        if profile is None:
            return []
        seen: dict[str, Rule[Any]] = {}
        lowered: list[IR] = []
        for rule in profile.rules:
            if not isinstance(rule, Rule):
                self._report_once(f"profile '{profile.id}': {rule!r} is not a rule")
                continue
            rule_id = self._local_id(rule)
            other = seen.setdefault(rule_id, rule)
            if other is not rule:
                if isinstance(rule.id, str):
                    self.problems.append(f"duplicate rule ID '{rule_id}'")
            elif any(entry["id"] == rule_id for entry in lowered):
                continue  # the same rule object listed twice
            lowered.append(self._rule(rule, rule_id))
        return sorted(lowered, key=lambda entry: entry["id"])

    def _rule(self, rule: Rule[Any], rule_id: str) -> IR:
        target = rule.target
        where = f"rule '{rule_id}'"
        if not (isinstance(target, type) and issubclass(target, Element)):
            self.problems.append(
                f"{where}: the target {target!r} is not an element type"
            )
            return {"id": rule_id}
        self._check_schema_chain(target)
        schema = element_schema(target)
        self._schema(schema)
        category = rule.category
        return {
            "id": rule_id,
            "category": None if category is None else self._literal(category, where),
            "target": self._type_id_of(target),
            "schema": self._type_id_of(schema),
            "when": None
            if rule.when is None
            else self._expr(condition(rule.when), _Scope(target, schema), where),
            "title": self._text(rule.title, where, "the title"),
            "description": self._text(rule.description, where, "the description"),
            "addressed_by": self._addressed_by(rule.addressed_by, category, where),
            "references": self._strings(rule.references, where, "references"),
        }

    def _manual_threat(self, threat: ManualThreat) -> IR:
        threat_id = self.manual_threat_ids[object_id(threat)]
        subject = f"manual threat '{threat_id}'"
        element = threat.element
        element_id = ""
        if not isinstance(element, Element):
            self.problems.append(f"{subject}: {element!r} is not an element")
        elif object_id(element) not in self.element_ids:
            self.problems.append(
                f"{subject}: element '{self._full_id(element)}'"
                " is not part of the model"
            )
        else:
            element_id = self.element_ids[object_id(element)]
        category = threat.category
        return {
            "id": threat_id,
            "element": element_id,
            "title": self._text(threat.title, subject, "the title"),
            "description": self._text(threat.description, subject, "the description"),
            "category": None if category is None else self._literal(category, subject),
            "addressed_by": self._addressed_by(threat.addressed_by, category, subject),
            "references": self._strings(threat.references, subject, "references"),
        }

    def _addressed_by(self, given: Any, category: Any, where: str) -> list[IR]:
        """The control kinds that address a threat: the list of the user, also an
        empty one, or the kind of the STRIDE category."""
        if given is not None:
            return self._kinds(given, where)
        if isinstance(category, Stride):
            return self._kinds([_STRIDE_KINDS[category]], where)
        return []

    # ---------------------------------------------------------- expressions

    def _expr(self, node: Node, scope: _Scope, where: str) -> IR:
        operation = node.op
        if operation == "lit":
            return {"op": "lit", "value": self._literal(node.args[0], where)}
        if operation == "wrong":
            self._report_once(
                f"{where}: expected a rule expression, got {node.args[0]!r}"
            )
            return {"op": "invalid"}
        if operation == "in" and not isinstance(node.args[1].args[0], tuple):
            self._report_once(
                f"{where}: in_ takes a list of values, got {node.args[1].args[0]!r}"
            )
            return {"op": "invalid"}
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


def _rel_item(node: Node) -> type[Any] | None:
    if node.op == "of_type":
        cls = node.args[1]
        return cls if _is_asset_class(cls) else None
    owner, name = node.args
    descriptor = vars(owner).get(name)
    return descriptor.item if isinstance(descriptor, Rel) else None
