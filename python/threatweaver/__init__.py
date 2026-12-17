"""ThreatWeaver: threat modeling as code."""

from threatweaver._core import version
from threatweaver._expr import Expr, ListExpr
from threatweaver._fields import Prop, prop
from threatweaver.analysis import Analysis, Category, Threat, analyze
from threatweaver.errors import ModelError
from threatweaver.model import (
    Asset,
    Boundary,
    Component,
    Control,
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
    "Analysis",
    "Asset",
    "Boundary",
    "Category",
    "Component",
    "Control",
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
    "Threat",
    "__version__",
    "analyze",
    "prop",
]
