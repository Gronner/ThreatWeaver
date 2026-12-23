# pyright: reportUnknownVariableType=false, reportUnknownArgumentType=false
"""Property schemas, enums and values.

They have no pass of their own. The other passes register a schema or an enum
when something first uses it.
"""

from __future__ import annotations

import contextlib
import difflib
import math
import sys
import types
import typing
from collections.abc import Container
from enum import Enum
from typing import Any, ClassVar, Final

from threatweaver._expr import Expr
from threatweaver._fields import (
    Prop,
    Schema,
    hidden_fields,
    object_id,
    own_annotations,
    own_fields,
    shown,
    try_items,
    undeclared_names,
    wrong_item,
)
from threatweaver._lower.collect import Collecting
from threatweaver._lower.state import IR
from threatweaver.model import ASSET_ATTRIBUTES, Asset, AssetBase, Element
from threatweaver.rating import Scale


class Schemas(Collecting):
    """Lowers schemas and encodes values, checked against the declared types."""

    # -------------------------------------------------------------- schemas

    def _check_schema_chain(self, cls: type[Any]) -> None:
        """The schema of an element type must derive from its parent's schema.

        A rule on the parent type reads properties of the parent's schema from
        elements of the subtype. pyright checks this with the bound of the type
        variable, but Python doesn't.
        """
        if object_id(cls) in self._chain_checked:
            return
        self._chain_checked[object_id(cls)] = cls
        schema = self._element_schemas[cls]
        for parent in cls.__mro__[1:]:
            if not (issubclass(parent, Element) and parent is not Element):
                continue
            parent_schema = self._element_schemas[parent]
            if not issubclass(schema, parent_schema):
                self.problems.append(
                    f"{cls.__name__}: its schema {schema.__name__} doesn't derive"
                    f" from {parent_schema.__name__}, the schema of {parent.__name__}"
                )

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
        known = self._declared_types[owner]
        declared = known.get(name)
        if declared is not None:
            return declared
        hint = self._field_types(owner).get(name)
        if typing.get_origin(hint) is Prop:
            declared = known[name] = typing.get_args(hint)[0]
            return declared
        # Not remembered, so each object that sets the property gets here.
        self._report_annotation(owner, name)
        return None

    def _report_annotation(self, owner: type[Any], name: str) -> None:
        """Report that the annotation of `name` in `owner` isn't `Prop[T]`."""
        hints = self._field_types(owner)
        annotated = own_annotations(owner)
        problem = f"{self._type_id_of(owner)}.{name} must be annotated Prop[T]"
        if name in hints:
            self._report_once(f"{problem}, not {shown(hints[name])}")
        elif annotated is not None and name not in annotated:
            self._report_once(problem)
        # Else the annotations can't be resolved, which is reported.
        self._wrong_declarations[owner].add(name)

    def _check_declarations(self, cls: type[Any]) -> dict[str, IR]:
        """Report what looks like a property of `cls` but isn't one.

        Returns the types of the inherited properties that `cls` annotates again.

        Such a declaration has no effect: rules don't see it. A schema class may
        also hold private names, methods and other descriptors, constants
        (`ClassVar`, `Final` or without an annotation) and nested classes, as
        long as they don't hide a property.
        """
        declared: dict[str, IR] = {}
        wrong = self._wrong_declarations[cls]
        attributes = vars(cls)
        annotated = own_annotations(cls)
        if annotated is None:
            self._field_types(cls)  # reports it
            annotated = {}
        for name, prop in own_fields(cls).items():
            # A `Prop` only knows the last name it was given.
            if prop.owner is not None and (prop.owner, prop.name) != (cls, name):
                self._report_shared(cls, name, prop.owner, prop.name)
        for name, value in attributes.items():
            # `blocked = Base.flagged` is the expression of the property.
            if isinstance(value, Expr) and value.node.op == "prop":
                owner, original = value.node.args
                if (
                    name != original
                    and not name.startswith("_")
                    and name not in annotated
                    and owner in cls.__mro__
                ):
                    self._report_shared(cls, name, owner, original)
        for name, annotation in annotated.items():
            value = attributes.get(name)
            if name.startswith("_") or isinstance(value, Prop):
                continue
            if issubclass(cls, Asset) and name in ASSET_ATTRIBUTES:
                continue
            if hasattr(type(value), "__get__"):
                continue  # A method, a property or the like.
            if _is_constant(_outer_name(annotation, cls)):
                continue  # Not resolved: its type doesn't matter.
            hint = self._field_types(cls).get(name)
            if hint is None or _is_constant(hint):
                continue
            if typing.get_origin(hint) is not Prop:
                self._report_annotation(cls, name)
            elif isinstance(value, Expr) and value.node.op == "prop":
                self._report_shared(cls, name, *value.node.args)
            elif name in attributes:
                self._report_once(
                    f"{self._type_id_of(cls)}.{name} must be declared with prop(),"
                    f" not {shown(value)}"
                )
                wrong.add(name)
            elif name not in self._fields[cls]:
                self._report_once(
                    f"{self._type_id_of(cls)}.{name} must be declared with prop()"
                )
                wrong.add(name)
            else:
                # It only annotates an inherited property again.
                where = f"{self._type_id_of(cls)}.{name}"
                declared[name] = self._type(typing.get_args(hint)[0], where)
        for name, owner, hiding in hidden_fields(cls):
            # A hidden property is reported once, by what is wrong with the other.
            if name in self._wrong_declarations[hiding]:
                continue
            self._report_once(
                f"{self._type_id_of(hiding)}.{name} hides the property '{name}' of"
                f" {self._type_id_of(owner)}. To change it, it must be annotated"
                " Prop[T] and declared with prop()"
            )
        return declared

    def _check_types(
        self, cls: type[Any], bases: list[type[Any]], own: dict[str, IR]
    ) -> None:
        """Report properties that `cls` and its bases declare with several types.

        A rule on a base class reads them with the type declared there. `own` are
        the types that `cls` itself declares.
        """
        nearest = {name: (cls, declared) for name, declared in own.items()}
        for base in bases:
            schema = self.schemas[base]
            for field in [] if schema is None else schema["fields"]:
                name, declared = field["name"], field["type"]
                first, expected = nearest.setdefault(name, (base, declared))
                if declared == expected or any(
                    # Reported for that class.
                    issubclass(other, first) and issubclass(other, base)
                    for other in bases
                ):
                    continue
                self._report_once(
                    f"{self._type_id_of(cls)}: the property '{name}' has the type"
                    f" {_type_name(expected)} in {self._type_id_of(first)}, but"
                    f" {_type_name(declared)} in {self._type_id_of(base)}. A property"
                    " has the same type in all classes of a schema"
                )

    def _report_shared(
        self, cls: type[Any], name: str, other: type[Any], other_name: str
    ) -> None:
        """Report that two names stand for one `Prop`, which has one value."""
        self._report_once(
            f"{self._type_id_of(cls)}.{name} and {self._type_id_of(other)}.{other_name}"
            " share one property. Declare each with a prop() of its own"
        )
        self._wrong_declarations[cls].add(name)
        self._wrong_declarations[other].add(other_name)

    def _is_wrongly_declared(self, cls: type[Any], name: str) -> bool:
        """Whether a problem of the declaration of `name` is reported already."""
        return any(name in self._wrong_declarations[klass] for klass in cls.__mro__)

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
        own_types = self._check_declarations(cls)
        fields: list[IR] = []
        for name, prop in own_fields(cls).items():
            if name in self._wrong_declarations[cls]:
                continue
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
        own_types.update({field["name"]: field["type"] for field in fields})
        self._check_types(cls, mro[1:], own_types)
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
        self.problems.append(
            f"{where}: unsupported property type {shown(declared_type)}"
        )
        return {"type": "unsupported"}

    def _enum(self, cls: type[Enum]) -> None:
        """Register an enum. Variants are numbered for ordering comparisons.

        If every member value is an int, the values are the numbers. Otherwise
        the numbers are the positions of the members, so they never collide.
        """
        if cls in self.enums:
            return
        # Not `list(cls)`, which leaves out `NONE = 0` and `FULL = 3` of a `Flag`.
        members = [
            member for name, member in cls.__members__.items() if member.name == name
        ]
        by_value = all(
            isinstance(member.value, int) and not isinstance(member.value, bool)
            for member in members
        )
        if issubclass(cls, Scale) and not by_value:
            self.problems.append(
                f"scale '{self._type_id_of(cls)}': the member values must be"
                " integers, they are the weights"
            )
        if by_value:
            for member in members:
                self._integer(
                    member.value, f"enum '{self._type_id_of(cls)}', {member.name}"
                )
        variants: list[IR] = [
            {"name": member.name, "value": member.value if by_value else index}
            for index, member in enumerate(members)
        ]
        self.enums[cls] = {"id": self._type_id_of(cls), "variants": variants}

    # --------------------------------------------------------------- values

    def _check_names(
        self, obj: Schema, where: str, attributes: Container[str] = ()
    ) -> None:
        """Report what is set on a schema object but isn't declared by its class.

        `attributes` are the public attributes of the class besides properties.
        """
        cls = type(obj)
        fields = self._fields[cls]
        for name in undeclared_names(obj, fields, attributes):
            if self._is_wrongly_declared(cls, name):
                continue
            nearest = difflib.get_close_matches(name, fields, n=1)
            hint = f" (did you mean '{nearest[0]}'?)" if nearest else ""
            self._report_once(f"{where}: {cls.__name__} has no property '{name}'{hint}")

    def _values(self, obj: Any, where: str) -> IR:
        """The values that are set on a schema instance, by property name."""
        result: IR = {}
        for name, prop in self._fields[type(obj)].items():
            if name not in obj.__dict__ or prop.owner is None:
                continue
            if self._is_wrongly_declared(type(obj), name):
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
                f"{where}: expected {_describe(declared_type)}, got {shown(value)}"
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
                return True, self._integer(value, where)
            return invalid
        if declared_type is float:
            if isinstance(value, int) and not isinstance(value, bool):
                if _is_exact(value):
                    return True, {"type": "float", "value": float(value)}
                # A float would round the integer. The core takes both.
                return True, self._number(value, where)
            if isinstance(value, float):
                return True, self._float(value, where)
            return invalid
        if declared_type is str:
            if isinstance(value, str):
                text = self._readable(value, where, "the text")
                return True, {"type": "str", "value": text}
            return invalid
        if isinstance(declared_type, type) and issubclass(declared_type, Enum):
            if isinstance(value, declared_type):
                return True, self._member(value, where)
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
                kind = "element" if isinstance(value, Element) else "asset"
                self._report_once(
                    f"{where}: {shown(value)} is not part of the model"
                    f"{self._twin(kind, self._full_id(value))}"
                )
                return True, {"type": "invalid"}
            kind = "element" if isinstance(value, Element) else "asset"
            return True, {
                "type": "ref",
                "kind": kind,
                "value": known_ids[object_id(value)],
            }
        return invalid

    def _member(self, member: Enum, where: str) -> IR:
        """Encode an enum member."""
        cls = type(member)
        self._enum(cls)
        if not self._has_name(member, where):
            return {"type": "invalid"}
        return {"type": "enum", "id": self._type_id_of(cls), "variant": member.name}

    def _has_name(self, member: Enum, where: str) -> bool:
        """Whether the class of the member declares it, else a problem.

        `Flag` classes make members that aren't declared: `Access(0)` and
        `Access.READ | Access.WRITE`. The IR knows members by their names.
        """
        cls = type(member)
        if member.name in cls.__members__:
            return True
        self._report_once(
            f"{where}: {shown(member)} is not a named member of {cls.__name__}"
        )
        return False

    def _integer(self, value: int, where: str) -> IR:
        """Encode an integer. The core has 64 bits for it."""
        if _fits_into_64_bits(value):
            return {"type": "int", "value": value}
        self._report_once(
            f"{where}: the integer {_digits(value)} doesn't fit into 64 bits"
        )
        return {"type": "invalid"}

    def _number(self, value: int, where: str) -> IR:
        """Encode an integer that may also be a float, if that is the same number."""
        if _fits_into_64_bits(value):
            return {"type": "int", "value": value}
        if _is_exact(value):
            return {"type": "float", "value": float(value)}
        self._report_once(
            f"{where}: the integer {_digits(value)} doesn't fit into 64 bits, and a"
            " float can't hold it exactly"
        )
        return {"type": "invalid"}

    def _float(self, value: float, where: str) -> IR:
        if math.isfinite(value):
            return {"type": "float", "value": float(value)}
        self._report_once(f"{where}: {shown(value)} is not a finite number")
        return {"type": "invalid"}

    def _literal(self, value: Any, where: str, compared_with: Any = None) -> IR:
        """Encode a literal in an expression by its own type.

        A member of a `StrEnum` or an `IntEnum` is a member of its enum, unless the
        literal is compared with a property of a plain type. `compared_with` is
        the declared type of that property.
        """
        if value is None:
            return {"type": "none"}
        if isinstance(value, Enum) and not (
            isinstance(value, (str, int, float)) and _is_plain(compared_with)
        ):
            return self._member(value, where)
        if isinstance(value, bool):
            return {"type": "bool", "value": value}
        if isinstance(value, int):
            return self._number(value, where)
        if isinstance(value, float):
            return self._float(value, where)
        if isinstance(value, str):
            text = self._readable(value, where, "a text of the condition")
            return {"type": "str", "value": text}
        if isinstance(value, (list, tuple)):
            item_type = _item_type(compared_with)
            return {
                "type": "list",
                "items": [self._literal(item, where, item_type) for item in value],
            }
        self._report_once(f"{where}: unsupported literal {shown(value)}")
        return {"type": "invalid"}

    def _kinds(self, kinds: Any, where: str) -> list[IR]:
        """Enum values, sorted and without repeats. Other items are problems."""
        found: dict[tuple[str, str], IR] = {}
        items = try_items(kinds)
        for item in [kinds] if items is None else items:
            if isinstance(item, Enum):
                literal = self._literal(item, where)
                if literal["type"] == "enum":  # else reported
                    found[(literal["id"], literal["variant"])] = literal
                continue
            self._report_once(f"{where}: {wrong_item(item, 'an enum member')}")
        return [found[key] for key in sorted(found)]

    def _strings(self, value: Any, where: str, name: str) -> list[str]:
        """A list of strings. A plain `str` is a problem, though it is a `Sequence`."""
        items: list[Any] | None = None
        if not isinstance(value, str):
            with contextlib.suppress(TypeError):
                items = list(value)
        if items is None or not all(isinstance(item, str) for item in items):
            self.problems.append(
                f"{where}: {name} must be a list of strings, got {shown(value)}"
            )
            return []
        return [self._readable(item, where, name) for item in items]


def _fits_into_64_bits(value: int) -> bool:
    return -(2**63) <= value < 2**63


def _is_exact(value: int) -> bool:
    """Whether a float can hold the integer without rounding it."""
    try:
        return float(value) == value
    except OverflowError:
        return False


def _digits(value: int) -> str:
    """An integer for a message. Python refuses to print a very long one."""
    bits = value.bit_length()
    return str(value) if bits <= 256 else f"with {bits} bits"


def _without_none(declared_type: Any) -> Any:
    """`T` of an optional type `T | None`, or the type itself."""
    if typing.get_origin(declared_type) in (typing.Union, types.UnionType):
        inner = [arg for arg in typing.get_args(declared_type) if arg is not type(None)]
        if len(inner) == 1:
            return inner[0]
    return declared_type


def _is_plain(declared_type: Any) -> bool:
    """Whether a type is `str`, `int` or `float`, also an optional one."""
    return _without_none(declared_type) in (str, int, float)


def _item_type(declared_type: Any) -> Any:
    """`T` of `list[T]`, also of an optional one, else `None`."""
    declared_type = _without_none(declared_type)
    if typing.get_origin(declared_type) is not list:
        return None
    return typing.get_args(declared_type)[0]


def _type_name(field_type: IR) -> str:
    """A type of the IR as it is written in Python."""
    kind = field_type["type"]
    if kind == "list":
        return f"list[{_type_name(field_type['item'])}]"
    if kind == "optional":
        return f"{_type_name(field_type['item'])} | None"
    return field_type.get("id") or field_type.get("target") or kind


def _outer_name(annotation: Any, cls: type[Any]) -> Any:
    """What the name before the `[` of an unresolved annotation stands for.

    `ClassVar` for `"ClassVar[Table]"`, also if only type checkers know `Table`, or
    if it is imported with another name. An annotation that isn't a text is
    returned as it is. A name that is unknown here, too, counts as it is spelled.
    """
    if isinstance(annotation, typing.ForwardRef):
        annotation = annotation.__forward_arg__
    if not isinstance(annotation, str):
        return annotation
    found: Any = sys.modules.get(cls.__module__)
    names = annotation.partition("[")[0].strip().split(".")
    for name in names:
        found = getattr(found, name, None)
    if found is None:
        return {"ClassVar": ClassVar, "Final": Final}.get(names[-1])
    return found


def _is_constant(hint: Any) -> bool:
    """Whether an annotation makes a class attribute a constant."""
    return any(
        hint is constant or typing.get_origin(hint) is constant
        for constant in (ClassVar, Final)
    )


def _describe(declared_type: Any) -> str:
    return (
        declared_type.__name__
        if isinstance(declared_type, type)
        else str(declared_type)
    )
