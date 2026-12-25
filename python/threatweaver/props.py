"""Property schemas: the base class, built-in schemas and enums."""

from __future__ import annotations

from enum import Enum
from typing import Any, dataclass_transform

from threatweaver._fields import Prop, Schema, all_fields, prop

__all__ = [
    "DataStoreProps",
    "ExternalEntityProps",
    "FlowProps",
    "Level",
    "ProcessProps",
    "Props",
]


class Level(Enum):
    """Ordered level, e.g. for the confidentiality of an asset."""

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

    Setting a property the schema doesn't declare raises nothing, neither here
    nor in an assignment. `analyze` reports it with the ID of the element.
    """

    def __init__(self, **values: Any) -> None:
        self._store(values)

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
    """Properties of a flow.

    `protocol` names the protocol. It does not set the other properties.

    `encrypted` means that encryption protects the data from disclosure
    in transit to the intended recipient.

    `authenticated` means that the receiver detects changes or forgeries
    in transit, for example by verifying a MAC or a signature. It says
    nothing about the sender's identity, login or permissions. For HTTPS
    with server verification, set it to `True` in both directions even
    without a client certificate.

    Set the two properties independently. A signed message can be
    authenticated without being encrypted. Leave a property unset if its
    value is unknown.
    """

    protocol: Prop[str] = prop()
    encrypted: Prop[bool] = prop()
    authenticated: Prop[bool] = prop()
