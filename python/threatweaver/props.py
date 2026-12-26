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
    """An ordered level, e.g. how much the confidentiality of an asset matters."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3


@dataclass_transform(kw_only_default=True)
class Props(Schema):
    """Base class of property schemas.

    A subclass declares typed properties with `prop`. Its constructor takes each
    of them as a keyword argument:

    >>> from threatweaver import Process, ProcessProps, Prop, prop
    >>> class WebAppProps(ProcessProps):
    ...     audit_logging: Prop[bool] = prop()
    >>> class WebApp(Process[WebAppProps]):
    ...     pass
    >>> shop = WebApp("shop", "Shop", WebAppProps(audit_logging=False))
    >>> shop.props.audit_logging
    False

    Derive the schema from the one of the element type, here `ProcessProps`, and
    define it at the top level of a module.

    On an instance, a property is its value. Reading one without a value and
    without a default raises `AttributeError`. On the class, it is an `Expr` for
    the conditions of rules.

    Setting a property that the schema doesn't declare raises nothing, neither
    here nor in an assignment. `analyze` reports it with the ID of the element.
    """

    def __init__(self, **values: Any) -> None:
        self._store(values)

    def is_set(self, name: str) -> bool:
        """Whether the property has a value or a default.

        Raises `AttributeError` if the schema doesn't declare the property.
        """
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
    """The properties of an external entity.

    There are none. Derive a class from it to add some, as `Props` shows.
    """


class ProcessProps(Props):
    """The properties of a process.

    There are none. Derive a class from it to add some, as `Props` shows.
    """


class DataStoreProps(Props):
    """The properties of a data store.

    There are none. Derive a class from it to add some, as `Props` shows.
    """


class FlowProps(Props):
    """The properties of a flow.

    Set `encrypted` and `authenticated` independently. A signed message can be
    authenticated without being encrypted. Leave a property unset if its value is
    unknown.
    """

    protocol: Prop[str] = prop()
    """The name of the protocol. It doesn't set the other properties."""
    encrypted: Prop[bool] = prop()
    """Encryption protects the data from disclosure in transit to the intended
    recipient."""
    authenticated: Prop[bool] = prop()
    """The receiver detects changes or forgeries in transit, for example by
    verifying a MAC or a signature.

    It says nothing about the sender's identity, login or permissions. For HTTPS
    with server verification, set it to `True` in both directions, even without a
    client certificate.
    """
