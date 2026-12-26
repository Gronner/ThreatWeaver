"""What all passes of the lowering share: the problems, and what is known by ID."""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, cast

from threatweaver._fields import Prop, all_fields, object_id, shown
from threatweaver.assessment import Assessment
from threatweaver.lints import LintConfig
from threatweaver.model import (
    Asset,
    Assumption,
    Boundary,
    Component,
    Control,
    Element,
    Model,
    element_schema,
)
from threatweaver.profiles import Profile
from threatweaver.rules import ManualThreat

IR = dict[str, Any]
"""A part of the document, or all of it."""

TWIN_IN_THE_MODEL = (
    "it has another object with this ID, use the same object in both places"
)
"""The hint for an object that has a twin with its ID in the model."""

DEEPEST_LEVEL = 127
"""How deep the JSON parser of the core lets objects and arrays be nested."""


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


def as_profile(value: object) -> Profile[Any] | None:
    """The value if it is a profile, else `None`."""
    return cast("Profile[Any]", value) if isinstance(value, Profile) else None


@dataclass
class Collected:
    """What the model reaches, by the identity of the objects."""

    elements: dict[int, Element[Any]] = field(default_factory=lambda: {})
    components: dict[int, Component] = field(default_factory=lambda: {})
    boundaries: dict[int, Boundary] = field(default_factory=lambda: {})
    assets: dict[int, Asset] = field(default_factory=lambda: {})
    controls: dict[int, Control] = field(default_factory=lambda: {})
    assumptions: dict[int, Assumption] = field(default_factory=lambda: {})
    manual_threats: dict[int, ManualThreat] = field(default_factory=lambda: {})


class PerClass[T]:
    """A value for each class, worked out once.

    Classes are told apart by identity, since a metaclass can make two of them
    equal. Each class is kept with its value, so its identity stays taken.
    `make` must not be a method of the state, which would be a reference cycle
    that keeps the model alive until the garbage collector runs.
    """

    def __init__(self, make: Callable[[type[Any]], T]) -> None:
        self._make = make
        self._entries: dict[int, tuple[type[Any], T]] = {}

    def __getitem__(self, cls: type[Any]) -> T:
        entry = self._entries.get(object_id(cls))
        if entry is None:
            entry = self._entries[object_id(cls)] = (cls, self._make(cls))
        return entry[1]


def _sorted_fields(cls: type[Any]) -> dict[str, Prop[Any]]:
    """The properties of a class with the inherited ones, sorted by name."""
    return dict(sorted(all_fields(cls).items()))


class State:
    """The state of one lowering. The passes are subclasses that add methods."""

    def __init__(
        self,
        model: Model,
        assessment: Assessment | None,
        lints: LintConfig | None = None,
    ) -> None:
        self.model = model
        self.assessment = assessment
        # `None` as well if the model has something else, which `_header` reports.
        self.profile = as_profile(model.profile)
        self.lint_config = lints
        self.problems: list[str] = []
        self.collected = Collected()
        # object id -> full ID
        self.element_ids: dict[int, str] = {}
        self.component_ids: dict[int, str] = {}
        self.asset_ids: dict[int, str] = {}
        self.boundary_ids: dict[int, str] = {}
        self.control_ids: dict[int, str] = {}
        self.assumption_ids: dict[int, str] = {}
        self.manual_threat_ids: dict[int, str] = {}
        # (kind, full ID) -> the first object of the model that has it
        self._named: dict[tuple[str, str], object] = {}
        self.schemas: dict[type[Any], IR | None] = {}
        self.enums: dict[type[Enum], IR] = {}
        self._hints: dict[type[Any], dict[str, Any]] = {}
        self._types_by_id: dict[str, type[Any]] = {}
        self._chain_checked: dict[int, type[Any]] = {}
        # What is known about a class, so that it isn't worked out again for each
        # of its objects. Only for this lowering: a class can change before the
        # next one, e.g. get another property.
        self._type_ids = PerClass(type_id)
        self._fields = PerClass(_sorted_fields)
        self._element_schemas = PerClass(element_schema)
        # The types of the properties a class declares, by name.
        self._declared_types = PerClass[dict[str, Any]](lambda _: {})
        # The names a class declares in a wrong way, which are reported already.
        self._wrong_declarations = PerClass[set[str]](lambda _: set())

    def _report_once(self, problem: str) -> None:
        """Add a problem, unless the same message is there already.

        For mistakes that several passes or repeated items run into. Comparing
        the messages means that the `__eq__` of a wrong item never runs.
        """
        if problem not in self.problems:
            self.problems.append(problem)

    def _twin(self, kind: str, full_id: object) -> str:
        """The end of a message about an object that isn't part of the model.

        A part of a model that is built twice, e.g. by calling a function twice,
        has objects with the same IDs. The message would be hard to understand
        without that. Components share the kind `element`. The ID is as the user
        gave it, so it can be something else than a string.
        """
        if not isinstance(full_id, str) or (kind, full_id) not in self._named:
            return ""
        return f" ({TWIN_IN_THE_MODEL})"

    def _readable(self, text: str, where: object, what: str) -> str:
        """The text, checked that it can be written as UTF-8 for the core.

        A `str` can hold half of a surrogate pair, e.g. from a file name that
        isn't UTF-8. The result has it as an escape, so that it can be printed.
        `where` is the start of the message, or the object itself.
        """
        try:
            text.encode()
        except UnicodeEncodeError as error:
            subject = where if isinstance(where, str) else shown(where)
            self._report_once(
                f"{subject}: {what} contains {text[error.start]!r}, which is no"
                " character but half of a surrogate pair"
            )
            return text.encode(errors="backslashreplace").decode()
        return text

    def _type_id_of(self, cls: type[Any]) -> str:
        """`type_id`, and a problem if another class has the same ID."""
        identifier = self._type_ids[cls]
        other = self._types_by_id.setdefault(identifier, cls)
        if other is not cls:
            self._report_once(
                f"two different classes have the type ID '{identifier}'."
                " Define classes at"
                " module level, with distinct names."
            )
        return identifier
