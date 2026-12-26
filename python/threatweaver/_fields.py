"""Typed field descriptors: `Prop`, `Rel` and `Derived`.

On an instance, a field is the plain value. On the class, it is a typed rule
expression (ADR-0004). Fields are annotated with the descriptor type, e.g.
`encrypted: Prop[bool] = prop()`.
"""

from __future__ import annotations

import builtins
import copy
import functools
import inspect
import os
from collections.abc import Container, Iterable, Mapping, Sequence
from typing import Any, cast, overload

from threatweaver._expr import Expr, ListExpr, Node, PairExpr

_MISSING: Any = object()
"""The default of a property that has none, since `None` can be one."""

type StrPath = str | os.PathLike[str]
"""A file system path as an argument."""

object_id = builtins.id
"""The builtin `id`, which the parameter `id` of the constructors shadows."""


class NotAList:
    """Stands for something that was given instead of a list, as its only item.

    Lowering reports it like a wrong item, with the object it was given to.
    """

    def __init__(self, value: object) -> None:
        self.value = value


def as_items[T](values: Iterable[T]) -> list[T]:
    """The items of a sequence argument, as a new list.

    `Sequence[X]` accepts a `str`. pyright rejects it, and at runtime a string
    is kept as one item, so lowering reports it once and not per character.
    Anything that has no items becomes one `NotAList`.
    """
    items = try_items(values)
    return [cast("T", NotAList(values))] if items is None else items


def as_strings(values: Sequence[str]) -> Sequence[str]:
    """The strings of a sequence argument, as a new list.

    A bare `str` and anything that has no items is kept as given, so that
    lowering can reject it (`_strings`).
    """
    items = None if isinstance(values, str) else try_items(values)
    return values if items is None else items


def shown(value: object) -> str:
    """A wrong value for a message, also if it can't be printed.

    Python refuses to print a very long integer, and a class of the user can have a
    `__repr__` that raises. Only for wrong input: a valid object is never printed.
    """
    if isinstance(value, NotAList):
        value = value.value
    try:
        return repr(value)
    except Exception:
        return f"a value of the type {type(value).__name__} that can't be printed"


def id_text(value: object) -> str:
    """An ID or a name for a message. Anything but a string is a problem of its own."""
    try:
        return str(value)
    except Exception:
        return shown(value)


def wrong_item(item: object, kind: str, kinds: str | None = None) -> str:
    """The problem of an item that isn't of the `kind` (`a control`).

    `kinds` is the plural, if it isn't the noun of `kind` with an `s`.
    """
    if isinstance(item, NotAList):
        plural = f"{kind.partition(' ')[2]}s" if kinds is None else kinds
        return f"expected a list of {plural}, got {shown(item)}"
    return f"{shown(item)} is not {kind}"


def try_items(values: object) -> list[Any] | None:
    """The items of a sequence argument, or `None` if it isn't iterable.

    A bare `str` is one item, as in `as_items`.
    """
    if isinstance(values, str):
        return [values]
    try:
        return list(cast("Iterable[Any]", values))
    except TypeError:
        return None


def _own_copy(value: Any, copies: dict[int, Any]) -> Any:
    """A copy of a default with copies of the lists, tuples and dicts inside of it.

    Everything else stays the same object. A copy of an asset, for example,
    wouldn't be part of the model. `copies` has the copies made so far by the
    identity of the original, so a list that is there twice stays one list.
    """
    if object_id(value) in copies:
        return copies[object_id(value)]
    if type(value) is tuple:
        items = cast("tuple[Any, ...]", value)
        return tuple(_own_copy(item, copies) for item in items)
    if not isinstance(value, list | dict | set):
        return value
    original = cast("object", value)
    copied: Any = copy.copy(original)
    copies[object_id(original)] = copied
    if isinstance(value, list):
        copied[:] = [_own_copy(item, copies) for item in copied]
    elif isinstance(value, dict):
        for key, item in copied.items():
            copied[key] = _own_copy(item, copies)
    return copied


class Schema:
    """Base of the classes that declare `Prop` fields.

    Property schemas (`Props`) and assets derive from it. Its subclasses become
    schemas in the IR.
    """

    def _store(self, values: Mapping[str, Any]) -> None:
        """Set the properties given to the constructor.

        A name that isn't a property raises nothing here. Lowering reports it,
        since it knows the element (`undeclared_names`). It is stored without
        `setattr`, which would run into attributes such as `Asset.component`.
        """
        for name, value in values.items():
            if _is_declared(type(self), name):
                # Not with `setattr`: a subclass can hide the property behind an
                # attribute that can't be set. Lowering reports that.
                self.__dict__[name] = value
            elif name.startswith("_") or _is_cached_property(type(self), name):
                # Only noted: it could be an attribute the object needs itself, or
                # replace the value that a cached property computes.
                self.__dict__.setdefault("_undeclared", []).append(name)
            else:
                self.__dict__[name] = value


class Prop[T]:
    """A typed property of a property schema or an asset. Declare one with `prop`.

    `T` is the type of its value. On an instance, the property is that value.
    Reading one without a value and without a default raises `AttributeError`. On
    the class, the property is an `Expr` for the conditions of rules.

    Declaring one on another class raises `TypeError`.
    """

    def __init__(self, *, default: T = _MISSING, required: bool = False) -> None:
        self.default = default
        self.required = required
        self.name = ""
        self.owner: type[Schema] | None = None

    @property
    def has_default(self) -> bool:
        """Whether `prop` was given a default, which can be `None`."""
        return self.default is not _MISSING

    def __set_name__(self, owner: type[Any], name: str) -> None:
        if not issubclass(owner, Schema):
            raise TypeError(
                f"'{name}' is declared on {owner.__qualname__}, which is not a"
                " property schema (Props) or an asset. Declare properties on a"
                " Props subclass and bind it to the element type."
            )
        self.name = name
        self.owner = owner

    @overload
    def __get__(self, obj: None, owner: type[object]) -> Expr[T]: ...
    @overload
    def __get__(self, obj: object, owner: type[object]) -> T: ...
    def __get__(self, obj: object | None, owner: type[object]) -> Expr[T] | T:
        if obj is None:
            return Expr(Node("prop", (self.owner, self.name)))
        try:
            return obj.__dict__[self.name]
        except KeyError:
            if not self.has_default:
                raise AttributeError(
                    f"property '{self.name}' is unset and has no default"
                ) from None
            default: Any = self.default
            if isinstance(default, list | dict | set | tuple):
                # Every instance gets its own copy, so changing one doesn't
                # change the default of the others.
                value = cast("T", _own_copy(default, {}))
                obj.__dict__[self.name] = value
                return value
            return self.default

    def __set__(self, obj: object, value: T) -> None:
        obj.__dict__[self.name] = value


def prop[T](*, default: T = _MISSING, required: bool = False) -> Prop[T]:
    """Declare a property in a subclass of `Props` or `Asset`.

    - `default`: the value of a property that isn't given. A list, dict, set or
      tuple is copied for each instance. Without a default, the property is unset,
      and rules can't tell its value.
    - `required`: whether the lint `Lint.MISSING_REQUIRED_PROPERTY` reports an
      object without a value.

    >>> from threatweaver import DataStoreProps, Prop, prop
    >>> class KeyStoreProps(DataStoreProps):
    ...     hsm_backed: Prop[bool] = prop(default=False)
    ...     algorithms: Prop[list[str]] = prop(required=True)
    >>> KeyStoreProps().hsm_backed
    False
    >>> KeyStoreProps().is_set("algorithms")
    False
    """
    return Prop(default=default, required=required)


class Rel[T]:
    """A relation to model objects of type `T`, e.g. the data a flow carries."""

    def __init__(self, item: type[T]) -> None:
        self.item = item
        self.name = ""
        self.owner: type[Any] | None = None

    def __set_name__(self, owner: type[Any], name: str) -> None:
        self.name = name
        self.owner = owner

    @overload
    def __get__(self, obj: None, owner: type[object]) -> ListExpr[T]: ...
    @overload
    def __get__(self, obj: object, owner: type[object]) -> list[T]: ...
    def __get__(self, obj: object | None, owner: type[object]) -> ListExpr[T] | list[T]:
        if obj is None:
            return ListExpr(Node("rel", (self.owner, self.name)))
        return obj.__dict__.get(self.name, [])

    def __set__(self, obj: object, value: Sequence[T]) -> None:
        obj.__dict__[self.name] = as_items(value)


class Affected[T](Rel[T]):
    """All assets that affect an element: carried, held and named.

    Class access is a relation for rules, like `Rel`. Instance access lists the
    carried or held (`data`) and then the named assets (`assets`), each once.
    It is read-only.
    """

    @overload
    def __get__(self, obj: None, owner: type[object]) -> ListExpr[T]: ...
    @overload
    def __get__(self, obj: object, owner: type[object]) -> list[T]: ...
    def __get__(self, obj: object | None, owner: type[object]) -> ListExpr[T] | list[T]:
        if obj is None:
            return ListExpr(Node("rel", (self.owner, self.name)))
        found: list[T] = []
        for source in ("data", "assets"):
            for item in obj.__dict__.get(source, []):
                if not any(item is other for other in found):
                    found.append(item)
        return found

    def __set__(self, obj: object, value: Sequence[T]) -> None:
        raise AttributeError(f"'{self.name}' is derived from 'data' and 'assets'")


class Counterpart[T]:
    """The counterpart of a paired flow.

    Class access yields an expression with `where` and `is_set`, instance
    access the counterpart or `None`. The link is made with `pair_with`.
    """

    def __init__(self) -> None:
        self.name = ""
        self.owner: type[Any] | None = None

    def __set_name__(self, owner: type[Any], name: str) -> None:
        self.name = name
        self.owner = owner

    @overload
    def __get__(self, obj: None, owner: type[object]) -> PairExpr: ...
    @overload
    def __get__(self, obj: object, owner: type[object]) -> T | None: ...
    def __get__(self, obj: object | None, owner: type[object]) -> PairExpr | T | None:
        if obj is None:
            return PairExpr(Node("rel", (self.owner, self.name)))
        return obj.__dict__.get("_pair")

    def __set__(self, obj: object, value: object) -> None:
        raise AttributeError(f"'{self.name}' is set with pair_with")


class Derived[T]:
    """A value the core derives from the model, e.g. whether a flow crosses a boundary.

    It is only available in rule expressions.
    """

    def __init__(self) -> None:
        self.name = ""
        self.owner: type[Any] | None = None

    def __set_name__(self, owner: type[Any], name: str) -> None:
        self.name = name
        self.owner = owner

    @overload
    def __get__(self, obj: None, owner: type[object]) -> Expr[T]: ...
    @overload
    def __get__(self, obj: object, owner: type[object]) -> T: ...
    def __get__(self, obj: object | None, owner: type[object]) -> Expr[T] | T:
        if obj is None:
            return Expr(Node("derived", (self.owner, self.name)))
        raise AttributeError(
            f"'{self.name}' is derived by the core and only available in rules"
        )


def own_fields(cls: type[Any]) -> dict[str, Prop[Any]]:
    """The `Prop` fields declared by `cls` itself, in definition order."""
    return {name: value for name, value in vars(cls).items() if isinstance(value, Prop)}


def all_fields(cls: type[Any]) -> dict[str, Prop[Any]]:
    """The `Prop` fields of `cls` including the inherited ones."""
    fields: dict[str, Prop[Any]] = {}
    for klass in reversed(cls.__mro__):
        fields.update(own_fields(klass))
    return fields


def hidden_fields(cls: type[Any]) -> list[tuple[str, type[Any], type[Any]]]:
    """The properties of `cls` that another attribute hides, sorted by name.

    Each with the class that declares the property and the one that hides it.
    """
    hidden: list[tuple[str, type[Any], type[Any]]] = []
    for name in sorted(all_fields(cls)):
        owners = [klass for klass in cls.__mro__ if name in vars(klass)]
        if not isinstance(vars(owners[0])[name], Prop):
            declaring = next(
                klass for klass in owners if isinstance(vars(klass)[name], Prop)
            )
            hidden.append((name, declaring, owners[0]))
    return hidden


def _is_declared(cls: type[Any], name: str) -> bool:
    """Whether `name` is in `all_fields`, without collecting them."""
    return any(isinstance(vars(klass).get(name), Prop) for klass in cls.__mro__)


def _is_cached_property(cls: type[Any], name: str) -> bool:
    attribute = inspect.getattr_static(cls, name, None)
    return isinstance(attribute, functools.cached_property)


def undeclared_names(
    obj: Schema, fields: Container[str], attributes: Container[str] = ()
) -> list[str]:
    """The names set on a schema object that aren't properties, sorted.

    `fields` are the names of the properties of its class (`all_fields`), and
    `attributes` the public attributes the class has besides them.
    Private attributes and the values of a `cached_property` belong to a
    subclass of the user and don't count, unless the constructor was given one of
    these names as a property.
    """
    names: set[str] = set(obj.__dict__.get("_undeclared", ()))
    for name in obj.__dict__:
        if name in fields or name in attributes or name.startswith("_"):
            continue
        if not _is_cached_property(type(obj), name):
            names.add(name)
    return sorted(names)
