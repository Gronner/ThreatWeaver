"""ThreatWeaver: threat modeling as code."""

from threatweaver._core import version
from threatweaver._expr import Expr, ListExpr
from threatweaver._fields import Prop, prop
from threatweaver.analysis import (
    Analysis,
    Category,
    ControlState,
    ControlView,
    EliminatedThreat,
    FactorView,
    Orphan,
    OrphanReason,
    RatingView,
    Status,
    Threat,
    TreatmentView,
    TriageView,
    VerificationView,
    analyze,
)
from threatweaver.assessment import (
    Accept,
    Assessment,
    Eliminate,
    Entry,
    Mitigate,
    Transfer,
    Verification,
)
from threatweaver.errors import ModelError, ReportError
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
from threatweaver.rating import Rated, RiskLevel, Scale, SimpleRating
from threatweaver.rules import Rule, Stride

__version__ = version()

__all__ = [
    "Accept",
    "Analysis",
    "Assessment",
    "Asset",
    "Boundary",
    "Category",
    "Component",
    "Control",
    "ControlState",
    "ControlView",
    "DataAsset",
    "DataStore",
    "DataStoreProps",
    "Element",
    "Eliminate",
    "EliminatedThreat",
    "Entry",
    "Expr",
    "ExternalEntity",
    "ExternalEntityProps",
    "FactorView",
    "Flow",
    "FlowProps",
    "Level",
    "ListExpr",
    "Mitigate",
    "Model",
    "ModelError",
    "Orphan",
    "OrphanReason",
    "Process",
    "ProcessProps",
    "Profile",
    "Prop",
    "Props",
    "Rated",
    "RatingView",
    "ReportError",
    "RiskLevel",
    "Rule",
    "Scale",
    "SimpleRating",
    "Status",
    "Stride",
    "Threat",
    "Transfer",
    "TreatmentView",
    "TriageView",
    "Verification",
    "VerificationView",
    "__version__",
    "analyze",
    "prop",
]
