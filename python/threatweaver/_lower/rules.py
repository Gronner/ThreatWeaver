# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false, reportUnknownArgumentType=false, reportUnnecessaryIsInstance=false
"""The rules of the profile with their conditions, and the manual threats."""

from __future__ import annotations

import types
from dataclasses import dataclass
from typing import Any

from threatweaver._expr import Node, condition
from threatweaver._fields import Rel, id_text, object_id, shown, wrong_item
from threatweaver._lower.collect import duplicate_id
from threatweaver._lower.schemas import Schemas
from threatweaver._lower.state import DEEPEST_LEVEL, IR
from threatweaver.model import Asset, ControlKind, Element, Flow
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

_CONDITION_LEVEL = 4
"""The level of a condition, inside the document, the rules and its rule."""

_LEVELS_PER_OPERATOR = 2
"""An operator is an object with a list of its operands."""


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
        """Lower the rules of the profile. A rule that is listed twice counts once."""
        profile = self.profile
        if profile is None:
            return []
        seen: dict[str, Rule[Any]] = {}
        lowered: list[IR] = []
        for rule in profile.rules:
            if not isinstance(rule, Rule):
                self._report_once(
                    f"profile '{id_text(profile.id)}': {wrong_item(rule, 'a rule')}"
                )
                continue
            rule_id = self._local_id(rule)
            if isinstance(rule.id, str):  # else reported, and no duplicate
                other = seen.get(rule_id)
                if other is rule:
                    continue  # the same rule object listed twice
                if other is None:
                    seen[rule_id] = rule
                else:
                    self.problems.append(duplicate_id("rule", rule_id))
            lowered.append(self._rule(rule, rule_id))
        return sorted(lowered, key=lambda entry: entry["id"])

    def _rule(self, rule: Rule[Any], rule_id: str) -> IR:
        """Lower a rule. A condition too deep for the core gets another grouping."""
        target = rule.target
        where = f"rule '{rule_id}'"
        if not (isinstance(target, type) and issubclass(target, Element)):
            self.problems.append(
                f"{where}: the target {shown(target)} is not an element type"
            )
            return {"id": rule_id}
        self._check_schema_chain(target)
        schema = self._element_schemas[target]
        self._schema(schema)
        category = rule.category
        when = None if rule.when is None else condition(rule.when)
        if when is not None and not _fits(when):
            when, _ = _balanced(when)
        return {
            "id": rule_id,
            "category": None if category is None else self._literal(category, where),
            "target": self._type_id_of(target),
            "schema": self._type_id_of(schema),
            "when": None
            if when is None
            else self._expr(when, _Scope(target, schema), where, _CONDITION_LEVEL),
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
            self.problems.append(f"{subject}: {shown(element)} is not an element")
        elif object_id(element) not in self.element_ids:
            self.problems.append(
                f"{subject}: element '{self._full_id(element)}'"
                " is not part of the model"
                f"{self._twin('element', self._full_id(element))}"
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

    def _expr(
        self,
        node: Node,
        scope: _Scope,
        where: str,
        level: int,
        compared_with: Any = None,
    ) -> IR:
        """Lower a node of a condition with everything below it.

        `level` is how deep the node is nested in the JSON of the IR.

        `compared_with` is the type a literal is compared with, if it is known.
        """
        operation = node.op
        inner_level = level + _levels_to_arguments(node)
        if level > DEEPEST_LEVEL or (
            operation == "lit" and not _literal_fits(node.args[0], inner_level)
        ):
            self._report_once(
                f"{where}: the condition is nested too deeply, simplify it or split"
                " the rule"
            )
            return {"op": "invalid"}
        if operation == "lit":
            literal = self._literal(node.args[0], where, compared_with)
            return {"op": "lit", "value": literal}
        if operation == "wrong":
            self._report_once(
                f"{where}: expected a rule expression, got {shown(node.args[0])}"
            )
            return {"op": "invalid"}
        if operation == "in" and not isinstance(node.args[1].args[0], tuple):
            self._report_once(
                f"{where}: in_ takes a list of values, got"
                f" {shown(node.args[1].args[0])}"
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
            # Only its owner is in the IR, so it isn't nested deeper.
            relation_ir = self._expr(relation, scope, where, level)
            inner = _Scope(Flow, FlowProps, in_pair=True)
            return {
                "op": "pair",
                "owner": relation_ir["owner"],
                "predicate": self._expr(predicate, inner, where, inner_level),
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
            relation_ir = self._expr(relation, scope, where, inner_level)
            if not _is_asset_class(cls):
                name = cls.__name__ if isinstance(cls, type) else shown(cls)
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
            relation_ir = self._expr(relation, scope, where, inner_level)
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
                "predicate": self._expr(predicate, inner, where, inner_level),
            }
        compared_with = self._compared_type(node)
        return {
            "op": operation,
            "args": [
                self._expr(argument, scope, where, inner_level, compared_with)
                for argument in node.args
            ],
        }

    def _compared_type(self, node: Node) -> Any:
        """The type that the right side of a comparison with a property has.

        For `in`, a list of the type of the property. `None` for anything else.
        """
        if not node.args or node.args[0].op != "prop":
            return None
        declared = self._field_type(*node.args[0].args)
        if node.op == "in":
            return types.GenericAlias(list, (declared,))
        return declared


def _levels_to_arguments(node: Node) -> int:
    """How much deeper the arguments of a node are nested in the JSON of the IR.

    The arguments of most operations are in a list, which is a level of its own.
    """
    if node.op in ("lit", "pair", "of_type", "any", "all"):
        return 1
    return _LEVELS_PER_OPERATOR


def _fits(condition: Node) -> bool:
    """Whether the core can read the condition as it is.

    Without recursion, since a condition can be nested deeper than Python allows.
    """
    pending = [(condition, _CONDITION_LEVEL)]
    while pending:
        node, level = pending.pop()
        inner_level = level + _levels_to_arguments(node)
        if level > DEEPEST_LEVEL:
            return False
        if node.op == "lit" and not _literal_fits(node.args[0], inner_level):
            return False
        for argument in node.args:
            if isinstance(argument, Node):
                pending.append((argument, inner_level))
    return True


def _literal_fits(value: Any, level: int) -> bool:
    """Whether the core can read a value that is nested this deep, with its items."""
    return level + _literal_height(value) <= DEEPEST_LEVEL


def _literal_height(value: Any) -> int:
    """How many levels the items of a value add to its own.

    Stops at a height that never fits, since a list can contain itself.
    """
    if not isinstance(value, (list, tuple)):
        return 0
    highest = 0
    pending = [(value, 0)]
    while pending and highest <= DEEPEST_LEVEL:
        value, height = pending.pop()
        if isinstance(value, (list, tuple)):
            # The items are in an array, which is a level of its own.
            highest = max(highest, height + 1)
            pending.extend((item, height + 2) for item in value)
        else:
            highest = max(highest, height)
    return highest


def _balanced(node: Node, depth: int = 0) -> tuple[Node, int]:
    """The condition with each chain of `&` or of `|` as a tree of least height.

    Returns the height, too: how many levels of the JSON are below the node.
    `a & b & c & d` is nested once per operator, `(a & b) & (c & d)` only as deep
    as the logarithm of the length. Nesting without chains can stay too deep. Below
    the deepest level nothing is changed, since lowering stops there.
    """
    if depth > DEEPEST_LEVEL:
        return node, 0
    if node.op in ("and", "or"):
        operands = [_balanced(operand, depth + 1) for operand in _operands(node)]
        return _tree(node.op, operands)
    levels = _levels_to_arguments(node)
    if node.op == "lit":
        return node, levels + _literal_height(node.args[0])
    arguments: list[Any] = []
    height = 0
    for argument in node.args:
        if isinstance(argument, Node):
            argument, argument_height = _balanced(argument, depth + 1)
            height = max(height, levels + argument_height)
        arguments.append(argument)
    return Node(node.op, tuple(arguments)), height


def _operands(chain: Node) -> list[Node]:
    """The operands of a chain of one operator, from left to right."""
    found: list[Node] = []
    pending = [chain]
    while pending:
        node = pending.pop()
        if node.op == chain.op:
            pending.extend(reversed(node.args))
        else:
            found.append(node)
    return found


def _tree(operation: str, operands: list[tuple[Node, int]]) -> tuple[Node, int]:
    """The operands, given with their heights, as a tree of least height.

    They keep their order, so the left ones are still evaluated first. A high
    operand stays near the top, and the low ones share the levels below.
    """
    height = max(operand_height for _, operand_height in operands)
    while True:
        remaining = operands[::-1]
        tree = _filled_tree(operation, remaining, height)
        if not remaining:
            return tree, height
        height += 1


def _filled_tree(
    operation: str, remaining: list[tuple[Node, int]], height: int
) -> Node:
    """A tree of at most this height with as many operands as fit.

    Takes them from the end of `remaining`, where the leftmost one is. That one
    must fit.
    """
    inner_height = height - _LEVELS_PER_OPERATOR
    if remaining[-1][1] > inner_height:
        return remaining.pop()[0]
    left = _filled_tree(operation, remaining, inner_height)
    if not remaining or remaining[-1][1] > inner_height:
        return left
    return Node(operation, (left, _filled_tree(operation, remaining, inner_height)))


def _is_asset_class(cls: object) -> bool:
    return isinstance(cls, type) and issubclass(cls, Asset)


def _rel_item(node: Node) -> type[Any] | None:
    """The class of the related objects, `None` if the node is no relation."""
    if node.op == "of_type":
        cls = node.args[1]
        return cls if _is_asset_class(cls) else None
    owner, name = node.args
    descriptor = vars(owner).get(name)
    return descriptor.item if isinstance(descriptor, Rel) else None
