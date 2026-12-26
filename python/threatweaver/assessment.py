"""The assessment: the decisions about the threats of a model."""

from __future__ import annotations

import datetime
from collections.abc import Sequence
from dataclasses import KW_ONLY, dataclass
from typing import TYPE_CHECKING, Any, ClassVar, Generic, Literal, Self, overload

from threatweaver._fields import as_strings
from threatweaver.model import Assumption, Control, Element
from threatweaver.rating import RatingT, Residual
from threatweaver.rules import ManualThreat, Rule

if TYPE_CHECKING:
    from threatweaver.model import Model

__all__ = [
    "Accept",
    "Assessment",
    "Eliminate",
    "Entry",
    "Mitigate",
    "Transfer",
    "Treatment",
    "Verification",
]


def _copy_sequences(record: object, *names: str) -> None:
    """Copy the sequences of a frozen object, since an iterator has its items once.

    A tuple stays, which keeps the object hashable. A `str` and anything that has
    no items stays, too, and lowering reports it.
    """
    for name in names:
        value = getattr(record, name, ())
        if not isinstance(value, tuple):
            object.__setattr__(record, name, as_strings(value))


@dataclass(frozen=True, slots=True)
class Treatment(Generic[RatingT]):
    """Base class of `Accept`, `Mitigate`, `Transfer` and `Eliminate`.

    Use it to annotate something that takes any of them. `RatingT` is the rating class
    of the residual. A treatment without a residual fits every scheme.

    All treatments take `references`, a list of strings such as ticket or requirement
    IDs, and `assumptions`, the assumptions of the model that they rely on.
    """

    rationale: str
    """The reason for the treatment. It must not be empty."""
    kind: ClassVar[str]
    """The kind of the treatment, the same as `TreatmentView.kind`."""

    def __post_init__(self) -> None:
        _copy_sequences(self, "references", "assumptions", "controls")


@dataclass(frozen=True, slots=True)
class Accept(Treatment[Any]):
    """The risk stays as it is. The rationale says why that is acceptable.

    The threat needs a rating, which is the residual risk, too.
    """

    _: KW_ONLY
    references: Sequence[str] = ()
    assumptions: Sequence[Assumption] = ()
    kind: ClassVar[str] = "accept"
    """Always `"accept"`."""


@dataclass(frozen=True, slots=True)
class Mitigate(Treatment[RatingT]):
    """Controls reduce the risk.

    `residual` is required and says which factors of the rating they change. The
    threat needs a rating. `controls` are the controls that do it. They can belong to
    any element of the model.
    """

    _: KW_ONLY
    residual: Residual[RatingT]
    controls: Sequence[Control] = ()
    references: Sequence[str] = ()
    assumptions: Sequence[Assumption] = ()
    kind: ClassVar[str] = "mitigate"
    """Always `"mitigate"`."""


@dataclass(frozen=True, slots=True)
class Transfer(Treatment[RatingT]):
    """The risk is shared with or moved to another party, e.g. a supplier.

    The rationale names the party. The threat needs a rating. Without `residual`, the
    residual risk is the rating.
    """

    _: KW_ONLY
    residual: Residual[RatingT] | None = None
    references: Sequence[str] = ()
    assumptions: Sequence[Assumption] = ()
    kind: ClassVar[str] = "transfer"
    """Always `"transfer"`."""


@dataclass(frozen=True, slots=True)
class Eliminate(Treatment[RatingT]):
    """The cause of the threat is removed, usually by a change of the model.

    `change_reference` names the change, e.g. a decision record, a commit or a ticket.
    The threat doesn't need a rating, unless there is a `residual`. Without one, the
    residual risk is the lowest level.

    The entry stays in the assessment when the threat is gone. `Analysis.eliminated`
    lists it then.
    """

    _: KW_ONLY
    change_reference: str
    residual: Residual[RatingT] | None = None
    references: Sequence[str] = ()
    assumptions: Sequence[Assumption] = ()
    kind: ClassVar[str] = "eliminate"
    """Always `"eliminate"`."""


@dataclass(frozen=True, slots=True)
class Verification:
    """Confirms that a treatment is implemented. Pass it to `Entry.verify`."""

    evidence: Sequence[str]
    """References to tests, reviews or audits, as a list with at least one string."""
    date: datetime.date | None = None
    """When it was verified."""
    by: str | None = None
    """Who verified it."""

    def __post_init__(self) -> None:
        _copy_sequences(self, "evidence")


@dataclass(frozen=True, slots=True)
class ThreatReference:
    """A threat named by a rule and an element, a manual threat, or an ID string."""

    rule: Rule[Any] | None = None
    element: Element[Any] | None = None
    id: str | None = None
    manual: ManualThreat | None = None


@dataclass(frozen=True, slots=True)
class Triage:
    """A triage decision: not applicable, or a duplicate of another threat."""

    kind: Literal["not_applicable", "duplicate"]
    justification: str
    of: ThreatReference | None = None


def _reference(arguments: Sequence[object], then: str = "") -> ThreatReference:
    """The threat named by `(threat_id)`, `(manual_threat)` or `(rule, element)`.

    `then` is what else the caller takes after it, for the message.
    """
    match arguments:
        case [str() as threat_id]:
            return ThreatReference(id=threat_id)
        case [ManualThreat() as manual]:
            return ThreatReference(manual=manual)
        case [Rule() as rule, Element() as element]:
            return ThreatReference(rule=rule, element=element)
        case _:
            raise TypeError(
                "expected a threat ID string, a manual threat, or a rule and an"
                f" element{then}"
            )


class Entry(Generic[RatingT]):
    """The decisions about one threat. `Assessment.threat` creates it.

    Each method records a decision and returns the entry, so calls can be chained. An
    entry has a triage (`not_applicable` or `duplicate_of`), or a rating, which a
    treatment and a verification can follow. An `Eliminate` needs no rating.

    The methods don't check what they record. `analyze` reports what doesn't fit, also
    a method that was called twice.
    """

    def __init__(self, threat: ThreatReference) -> None:
        self.threat = threat
        self.ratings: list[RatingT] = []
        self.treatments: list[Treatment[RatingT]] = []
        self.verifications: list[Verification] = []
        self.triages: list[Triage] = []

    def rate(self, rating: RatingT) -> Self:
        """Rate the threat, with the rating class of the scheme of the model, e.g.
        `SimpleRating`."""
        self.ratings.append(rating)
        return self

    def treat(self, treatment: Treatment[RatingT]) -> Self:
        """Record what is done about the threat."""
        self.treatments.append(treatment)
        return self

    def verify(self, verification: Verification) -> Self:
        """Confirm that the treatment is implemented. An `Accept` can't be verified."""
        self.verifications.append(verification)
        return self

    def not_applicable(self, justification: str) -> Self:
        """Close the threat, since it doesn't apply. The justification says why."""
        self.triages.append(Triage("not_applicable", justification))
        return self

    @overload
    def duplicate_of[E: Element[Any]](
        self, rule: Rule[E], element: E, justification: str, /
    ) -> Self: ...
    @overload
    def duplicate_of(self, threat: ManualThreat, justification: str, /) -> Self: ...
    @overload
    def duplicate_of(self, threat_id: str, justification: str, /) -> Self: ...
    def duplicate_of(self, *arguments: Any) -> Self:
        """Close the threat, since another one covers it.

        The other threat is named as for `Assessment.threat`: by a rule and an
        element, by a manual threat or by its ID. The justification is the last
        argument.

        Raises `TypeError` if the arguments don't have this form. It doesn't check the
        justification: `analyze` raises `ModelError` if that is empty or not a string.
        """
        *target, justification = arguments or ("",)  # none raise below
        reference = _reference(target, ", and then a justification")
        self.triages.append(Triage("duplicate", justification, reference))
        return self

    def __repr__(self) -> str:
        return f"Entry({self.threat.id or self.threat!r})"


class Assessment(Generic[RatingT]):
    """The decisions about the threats of one model. Pass it to `analyze` with the
    model.

    >>> from threatweaver import (
    ...     Assessment, Mitigate, Model, Process, RiskLevel, SimpleRating, analyze
    ... )
    >>> from threatweaver.profiles import simple
    >>> api = Process("api", "API")
    >>> model = Model("shop", "Shop", profile=simple.profile, elements=[api])
    >>> assessment = Assessment(model)
    >>> entry = assessment.threat("STRIDE.S.process@api").rate(
    ...     SimpleRating(level=RiskLevel.HIGH.because("The network is open."))
    ... ).treat(
    ...     Mitigate("Mutual TLS", residual=SimpleRating.residual(level=RiskLevel.LOW))
    ... )
    >>> print(analyze(model, assessment).threat("STRIDE.S.process@api"))
    STRIDE.S.process@api: treated, mitigate, risk HIGH -> LOW
    """

    model: Model[RatingT]
    """The model that the assessment is for."""

    def __init__(self, model: Model[RatingT]) -> None:
        self.model = model
        self.entries: list[Entry[RatingT]] = []

    def __repr__(self) -> str:
        return f"Assessment({self.model!r})"

    @overload
    def threat[E: Element[Any]](
        self, rule: Rule[E], element: E, /
    ) -> Entry[RatingT]: ...
    @overload
    def threat(self, threat: ManualThreat, /) -> Entry[RatingT]: ...
    @overload
    def threat(self, threat_id: str, /) -> Entry[RatingT]: ...
    def threat(self, *arguments: Any) -> Entry[RatingT]:
        """Create the entry for a threat. A threat can have one entry.

        The threat is named in one of three ways:

        - by a rule and an element, e.g. `generic.tampering_flow` and a flow;
        - by a manual threat;
        - by its ID, ``<rule-id>@<element-id>``. Use it for elements inside of a
          component and for ones that are no longer in the model.

        Raises `TypeError` for other arguments. It doesn't check whether the threat
        exists. `Analysis.orphans` has the entries whose threat doesn't.
        """
        entry = Entry[RatingT](_reference(arguments))
        self.entries.append(entry)
        return entry
