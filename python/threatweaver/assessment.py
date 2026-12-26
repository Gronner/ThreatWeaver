"""The assessment: the decisions about the threats of a model (chapter 8.5).

An assessment is a separate object that references threats by ID
(ADR-0009). It only records. Lowering turns it into IR entries, and the core
checks the entries, derives the status of every threat and finds orphans.
"""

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
    """Base of the treatments. The rationale comes first (ADR-0011).

    `RatingT` is the rating class of the scheme the treatment's residual belongs to.
    A treatment without a residual fits every scheme.

    `references` are ticket or requirement IDs, plain strings. `Sequence[str]`
    accepts a `str`, which lowering rejects. `assumptions` are the assumptions
    of the model the treatment relies on (SR-ASM-08).
    """

    rationale: str
    kind: ClassVar[str]

    def __post_init__(self) -> None:
        _copy_sequences(self, "references", "assumptions", "controls")


@dataclass(frozen=True, slots=True)
class Accept(Treatment[Any]):
    """The risk is retained, with a justification. Its residual is the rating."""

    _: KW_ONLY
    references: Sequence[str] = ()
    assumptions: Sequence[Assumption] = ()
    kind: ClassVar[str] = "accept"


@dataclass(frozen=True, slots=True)
class Mitigate(Treatment[RatingT]):
    """Controls reduce the risk. The residual is required."""

    _: KW_ONLY
    residual: Residual[RatingT]
    controls: Sequence[Control] = ()
    references: Sequence[str] = ()
    assumptions: Sequence[Assumption] = ()
    kind: ClassVar[str] = "mitigate"


@dataclass(frozen=True, slots=True)
class Transfer(Treatment[RatingT]):
    """The risk is shared with or moved to another party, e.g. a supplier.

    Without a residual, it is the original rating. The party is named in the
    rationale.
    """

    _: KW_ONLY
    residual: Residual[RatingT] | None = None
    references: Sequence[str] = ()
    assumptions: Sequence[Assumption] = ()
    kind: ClassVar[str] = "transfer"


@dataclass(frozen=True, slots=True)
class Eliminate(Treatment[RatingT]):
    """The cause is removed, usually by a model change.

    `change_reference` names the change (an ADR, a commit, a ticket). Without a
    residual, it is the lowest risk level. A rating is optional.
    """

    _: KW_ONLY
    change_reference: str
    residual: Residual[RatingT] | None = None
    references: Sequence[str] = ()
    assumptions: Sequence[Assumption] = ()
    kind: ClassVar[str] = "eliminate"


@dataclass(frozen=True, slots=True)
class Verification:
    """Confirms that a treatment is implemented (ADR-0022)."""

    evidence: Sequence[str]
    date: datetime.date | None = None
    by: str | None = None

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
    """The decisions about one threat. Methods record and return the entry.

    A method called twice is reported by `analyze`, so a mistake isn't swallowed
    silently.

    `Assessment.threat` creates the entries.
    """

    def __init__(self, threat: ThreatReference) -> None:
        self.threat = threat
        self.ratings: list[RatingT] = []
        self.treatments: list[Treatment[RatingT]] = []
        self.verifications: list[Verification] = []
        self.triages: list[Triage] = []

    def rate(self, rating: RatingT) -> Self:
        """Record the rating, an instance of the rating class of the scheme."""
        self.ratings.append(rating)
        return self

    def treat(self, treatment: Treatment[RatingT]) -> Self:
        """Record the treatment."""
        self.treatments.append(treatment)
        return self

    def verify(self, verification: Verification) -> Self:
        """Record that the treatment is implemented."""
        self.verifications.append(verification)
        return self

    def not_applicable(self, justification: str) -> Self:
        """Triage: the threat doesn't apply."""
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
        """Triage: another threat covers this one.

        The other threat is an ID string, a manual threat, or a rule and an
        element as for `Assessment.threat`.
        """
        *target, justification = arguments or ("",)  # none raise below
        reference = _reference(target, ", and then a justification")
        self.triages.append(Triage("duplicate", justification, reference))
        return self

    def __repr__(self) -> str:
        return f"Entry({self.threat.id or self.threat!r})"


class Assessment(Generic[RatingT]):
    """The assessment of one model. Pass it to `analyze` with that model."""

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
        """The entry for a threat, named by a rule and an element, by a manual
        threat or by its ID.

        pyright checks that the element has the target type of the rule. An ID
        string `<rule-id>@<element-id>` is for ports, elements inside
        components and removed elements. A string that names no threat is
        reported as an orphan.
        """
        entry = Entry[RatingT](_reference(arguments))
        self.entries.append(entry)
        return entry
