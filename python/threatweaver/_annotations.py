"""Reading the annotations of the user's classes without running their code.

`typing.get_type_hints` resolves all annotations of a class or none. What is only
needed by name is looked up in the namespaces here: nothing is evaluated, and no
`__getattr__` or descriptor runs.
"""

from __future__ import annotations

import inspect
import re
import sys
import typing
from collections.abc import Mapping
from typing import Annotated, Any, ClassVar, Final

_CONSTANTS: dict[str, Any] = {"ClassVar": ClassVar, "Final": Final}

_OUTER_NAME = re.compile(r"""[\s'"]*([\w.]+)\s*\[?(.*)""", re.DOTALL)
"""The name an annotation starts with, and what is in its brackets."""


def own_annotations(cls: type[Any]) -> dict[str, Any] | None:
    """What `cls` itself annotates, unresolved: strings and types.

    `type_hints` resolves them. `None` if they can't be read. That fails with the
    same error then.
    """
    if sys.version_info >= (3, 14):
        import annotationlib

        try:
            # Names that can't be resolved don't raise.
            return annotationlib.get_annotations(
                cls, format=annotationlib.Format.FORWARDREF
            )
        except Exception:
            # Anything else does, in every format, e.g. `Prop["Owner" | None]`.
            return None
    return inspect.get_annotations(cls)


def look_up(name: str, *namespaces: Mapping[str, Any]) -> Any:
    """What a name, also a dotted one, stands for in the first namespace that has it.

    `None` if there is none, or if the text isn't a name.
    """
    first, *attributes = name.split(".")
    found = next((names[first] for names in namespaces if first in names), None)
    for attribute in attributes:
        found = inspect.getattr_static(found, attribute, None)
    return found


def module_names(cls: type[Any]) -> Mapping[str, Any]:
    """The namespace of the module that defines `cls`."""
    module = sys.modules.get(cls.__module__)
    return {} if module is None else vars(module)


def is_constant(annotation: Any, cls: type[Any]) -> bool:
    """Whether an annotation in `cls` is `ClassVar` or `Final`, resolved or not.

    Also with an imported name (`from typing import ClassVar as CV`) and inside
    `Annotated`. The type in the brackets may be unknown. If the name itself is
    unknown, its spelling counts.
    """
    while True:
        if isinstance(annotation, typing.ForwardRef):
            annotation = annotation.__forward_arg__
        if isinstance(annotation, str):
            match = _OUTER_NAME.match(annotation)
            if match is None:
                return False
            name, inner = match.groups()
            found = look_up(name, module_names(cls), vars(cls))
            if found is None:
                found = _CONSTANTS.get(name.rpartition(".")[2])
            if found is not Annotated:
                return any(found is constant for constant in _CONSTANTS.values())
            annotation = inner
        elif typing.get_origin(annotation) is Annotated:
            annotation = annotation.__origin__
        else:
            return any(
                annotation is constant or typing.get_origin(annotation) is constant
                for constant in _CONSTANTS.values()
            )


def type_hints(cls: type[Any]) -> dict[str, Any]:
    """`typing.get_type_hints`, but the type of a constant may be unknown.

    A constant is left out then. Raises what `get_type_hints` raises if the type of
    anything else is unknown.
    """
    try:
        return typing.get_type_hints(cls)
    except Exception:
        annotations = [(klass, own_annotations(klass)) for klass in cls.__mro__]
        if any(annotated is None for _, annotated in annotations):
            raise
    hints: dict[str, Any] = {}
    for klass, annotated in reversed(annotations):
        others: dict[str, Any] = {}
        for name, annotation in (annotated or {}).items():
            if is_constant(annotation, klass):
                hints.pop(name, None)
            else:
                others[name] = annotation
        # `get_type_hints` takes only a class with all its annotations.
        stand_in = type(
            klass.__name__,
            (),
            {
                "__annotations__": others,
                "__module__": klass.__module__,
                "__type_params__": klass.__type_params__,
            },
        )
        # The namespaces in the order that it uses itself for a class.
        names = dict(vars(klass)), dict(module_names(klass))
        hints.update(typing.get_type_hints(stand_in, *names))
    return hints
