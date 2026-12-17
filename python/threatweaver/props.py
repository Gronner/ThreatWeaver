"""Property schemas: the base class, built-in schemas and enums."""

from __future__ import annotations

from enum import Enum
from typing import Any, dataclass_transform

from threatweaver._fields import Prop, Schema, all_fields, prop


class Level(Enum):
    """Ordered level, e.g. for the confidentiality of a data asset."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3


@dataclass_transform(kw_only_default=True)
class Props(Schema):
    """Base class of property schemas.

    Subclasses declare typed fields and get a keyword-only constructor:

        class WebAppProps(ProcessProps):
            audit_logging: Prop[bool] = prop()

        WebAppProps(audit_logging=False)
    """

    def __init__(self, **values: Any) -> None:
        fields = all_fields(type(self))
        unknown = sorted(values.keys() - fields.keys())
        if unknown:
            raise TypeError(
                f"{type(self).__name__} has no property {', '.join(unknown)}"
            )
        for name, value in values.items():
            setattr(self, name, value)

    def is_set(self, name: str) -> bool:
        """Whether the property has a value or a default."""
        field = all_fields(type(self)).get(name)
        if field is None:
            raise AttributeError(f"{type(self).__name__} has no property {name}")
        return name in self.__dict__ or field.has_default

    def __repr__(self) -> str:
        values = ", ".join(f"{name}={value!r}" for name, value in self.__dict__.items())
        return f"{type(self).__name__}({values})"


# Built-in schemas. Their fields are unset until given, since a missing value
# is not the same as `False` (ADR-0005).


class ExternalEntityProps(Props):
    pass


class ProcessProps(Props):
    pass


class DataStoreProps(Props):
    pass


class FlowProps(Props):
    protocol: Prop[str] = prop()
    encrypted: Prop[bool] = prop()
    authenticated: Prop[bool] = prop()
