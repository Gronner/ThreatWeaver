"""ThreatWeaver: threat modeling as code."""

from threatweaver._core import version
from threatweaver._expr import Expr, ListExpr
from threatweaver._fields import Prop, prop
from threatweaver.errors import ModelError
from threatweaver.model import (
    Asset,
    Boundary,
    Component,
    DataAsset,
    DataStore,
    Element,
    ExternalEntity,
    Flow,
    Model,
    Process,
)
from threatweaver.profiles import Profile
from threatweaver.props import (
    DataStoreProps,
    ExternalEntityProps,
    FlowProps,
    Level,
    ProcessProps,
    Props,
)
from threatweaver.rules import Rule, Stride

__version__ = version()

__all__ = [
    "Asset",
    "Boundary",
    "Component",
    "DataAsset",
    "DataStore",
    "DataStoreProps",
    "Element",
    "Expr",
    "ExternalEntity",
    "ExternalEntityProps",
    "Flow",
    "FlowProps",
    "Level",
    "ListExpr",
    "Model",
    "ModelError",
    "Process",
    "ProcessProps",
    "Profile",
    "Prop",
    "Props",
    "Rule",
    "Stride",
    "__version__",
    "prop",
]
