"""Run an analysis and read its result. `analyze` creates the objects."""

# The model and the assessment are lowered to the IR and handed to the native
# core in one call. The core keeps the result. The classes here are read-only
# views on it. They only look up and format what the core computed: enum IDs
# become members of the enums that were lowered, and dates become `date`s.

from __future__ import annotations

import datetime
import functools
import json
import os
from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast

from threatweaver import _core
from threatweaver._fields import StrPath
from threatweaver._lower import lower_with_enums
from threatweaver.errors import LintError, ModelError, ReportError
from threatweaver.lints import Lint, LintLevel
from threatweaver.model import AssumptionStatus
from threatweaver.rating import RatingT, Scale

if TYPE_CHECKING:
    from threatweaver.assessment import Assessment
    from threatweaver.lints import LintConfig
    from threatweaver.model import Model

Record = dict[str, Any]
"""One JSON object of the core's result."""

Enums = dict[str, type[Enum]]
"""The enums of a lowered model by enum ID: scales, categories, control kinds."""

Assumptions = dict[str, "AssumptionView"]
"""The assumptions of a result by ID. All treatments share these views."""

__all__ = [
    "Analysis",
    "AssumptionView",
    "ControlState",
    "ControlView",
    "EliminatedThreat",
    "FactorView",
    "LintFinding",
    "Orphan",
    "OrphanReason",
    "RatingView",
    "Status",
    "Threat",
    "TreatmentView",
    "TriageView",
    "VerificationView",
    "analyze",
]


class Status(Enum):
    """How far the assessment of a threat has come. It follows from the entry."""

    IDENTIFIED = "identified"
    """The threat has no valid entry yet."""
    TRIAGED = "triaged"
    """It is closed as not applicable or as a duplicate."""
    RATED = "rated"
    """It has a rating, but no treatment."""
    TREATED = "treated"
    """It has a treatment that isn't verified. This is the last status for `Accept`,
    which can't be verified."""
    VERIFIED = "verified"
    """Its treatment is verified."""
    ELIMINATED = "eliminated"
    """The threat is gone, as its `Eliminate` said. Only an `EliminatedThreat` has
    this status."""


class ControlState(Enum):
    """Whether a control exists already. It follows from the assessment."""

    PLANNED = "planned"
    """A `Mitigate` refers to the control, and no such treatment is verified."""
    IMPLEMENTED = "implemented"
    """A `Mitigate` that refers to it is verified, or none refers to it."""


class OrphanReason(Enum):
    """Why an entry is orphaned. The first reason that fits counts."""

    UNKNOWN_ELEMENT = "unknown_element"
    """The model has no element with this ID, e.g. since it was renamed."""
    UNKNOWN_RULE = "unknown_rule"
    """There is no rule and no manual threat with this ID."""
    NO_MATCH = "no_match"
    """Both exist, but there is no such threat, e.g. since the condition of the rule is
    false for the element."""
    UNKNOWN_DUPLICATE_TARGET = "unknown_duplicate_target"
    """The threat exists, but not the one that it is a duplicate of."""


@dataclass(frozen=True, slots=True)
class ControlView:
    """A control with its state in this analysis, e.g. from `Threat.controls`."""

    id: str
    """The ID with the path of the component that owns the control."""
    name: str
    description: str
    kinds: tuple[Enum, ...]
    """The security properties it provides, as they are in `Control.kinds`."""
    evidence: tuple[str, ...]
    state: ControlState


@dataclass(frozen=True, slots=True)
class AssumptionView:
    """An assumption of the model, with the threats that rely on it.

    `Analysis.assumptions` has them.
    """

    id: str
    name: str
    description: str
    status: AssumptionStatus
    elements: tuple[str, ...]
    """The IDs of the elements and components it relates to, sorted."""
    boundaries: tuple[str, ...]
    """The IDs of the boundaries it relates to, sorted."""
    assets: tuple[str, ...]
    """The IDs of the assets it relates to, sorted."""
    controls: tuple[str, ...]
    """The IDs of the controls it relates to, sorted."""
    evidence: tuple[str, ...]
    threats: tuple[str, ...]
    """The IDs of the threats and eliminated threats whose treatment relies on it, in
    the order of the threats. Orphaned entries don't count."""


@dataclass(frozen=True, slots=True)
class TriageView:
    """How a threat was closed without a treatment: `Threat.triage`."""

    kind: Literal["not_applicable", "duplicate"]
    justification: str
    of: str | None
    """The ID of the other threat for a duplicate, else `None`."""


@dataclass(frozen=True, slots=True)
class FactorView:
    """A factor of a rating, e.g. from `RatingView.factors`."""

    name: str
    value: Scale
    """The value: a member of the scale of the factor."""
    rationale: str | None
    changed: bool
    """Whether the residual of the treatment gives this factor. The value can still be
    the same as in the rating. Always false in a rating."""


@dataclass(frozen=True, slots=True)
class RatingView:
    """A rating or a residual risk, with its level: `Threat.rating` and
    `Threat.residual`."""

    factors: tuple[FactorView, ...]
    """The factors in the order of the scheme. The residual of an `Eliminate` that gives
    none has no factors."""
    level: Scale
    """The risk level: a member of the level scale of the scheme."""
    value: Decimal | None
    """The risk value, e.g. the CVSS score. `None` if the scheme has none, or if there
    are no factors."""
    vector: str | None
    """The CVSS vector string. `None` for other schemes, or if there are no factors."""


@dataclass(frozen=True, slots=True)
class TreatmentView:
    """The treatment of a threat: `Threat.treatment`. `Threat.residual` has the risk
    that is left."""

    kind: Literal["accept", "mitigate", "transfer", "eliminate"]
    rationale: str
    references: tuple[str, ...]
    controls: tuple[ControlView, ...]
    """The controls that a `Mitigate` refers to, also those of other elements."""
    assumptions: tuple[AssumptionView, ...]
    """The assumptions it relies on, sorted by ID."""
    change_reference: str | None
    """The change that an `Eliminate` names, else `None`."""


@dataclass(frozen=True, slots=True)
class VerificationView:
    """The verification of a treatment: `Threat.verification`."""

    evidence: tuple[str, ...]
    date: datetime.date | None
    by: str | None


def _member(record: Record, enums: Enums) -> Enum:
    """The member of an enum value in the result."""
    return enums[record["enum_id"]][record["variant"]]


def _scale_member(record: Record, enums: Enums) -> Scale:
    """The member of a scale, which a factor or a level names as `scale`."""
    return cast("Scale", enums[record["scale"]][record["variant"]])


def _control(record: Record, enums: Enums) -> ControlView:
    return ControlView(
        id=record["id"],
        name=record["name"],
        description=record["description"],
        kinds=tuple(_member(kind, enums) for kind in record["kinds"]),
        evidence=tuple(record["evidence"]),
        state=ControlState(record["state"]),
    )


def _assumption(record: Record) -> AssumptionView:
    return AssumptionView(
        id=record["id"],
        name=record["name"],
        description=record["description"],
        status=AssumptionStatus(record["status"]),
        elements=tuple(record["elements"]),
        boundaries=tuple(record["boundaries"]),
        assets=tuple(record["assets"]),
        controls=tuple(record["controls"]),
        evidence=tuple(record["evidence"]),
        threats=tuple(record["threats"]),
    )


def _triage(record: Record | None) -> TriageView | None:
    if record is None:
        return None
    return TriageView(
        kind=record["kind"],
        justification=record["justification"],
        of=record.get("of"),
    )


def _rating(record: Record | None, enums: Enums) -> RatingView | None:
    if record is None:
        return None
    value = record["value"]
    return RatingView(
        factors=tuple(
            FactorView(
                name=factor["name"],
                value=_scale_member(factor, enums),
                rationale=factor["rationale"],
                changed=factor["changed"],
            )
            for factor in record["factors"]
        ),
        level=_scale_member(record["level"], enums),
        value=None if value is None else Decimal(value),
        vector=record["vector"],
    )


def _treatment(
    record: Record | None, enums: Enums, assumptions: Assumptions
) -> TreatmentView | None:
    if record is None:
        return None
    return TreatmentView(
        kind=record["kind"],
        rationale=record["rationale"],
        references=tuple(record["references"]),
        controls=tuple(_control(control, enums) for control in record["controls"]),
        assumptions=tuple(assumptions[id] for id in record["assumptions"]),
        change_reference=record["change_reference"],
    )


def _verification(record: Record | None) -> VerificationView | None:
    if record is None:
        return None
    date = record["date"]
    return VerificationView(
        evidence=tuple(record["evidence"]),
        date=None if date is None else datetime.date.fromisoformat(date),
        by=record["by"],
    )


def _describe_rating(rating: RatingView) -> str:
    """The level, with the risk value in brackets if the scheme has one."""
    if rating.value is None:
        return rating.level.name
    return f"{rating.level.name} ({rating.value})"


def _describe_levels(rating: RatingView | None, residual: RatingView | None) -> str:
    """`risk HIGH -> LOW`, `risk HIGH`, `residual risk NONE` or nothing.

    The risk value follows the level in brackets: `risk HIGH (8.7) -> MEDIUM
    (5.9)`.
    """
    if residual is None:
        return "" if rating is None else f", risk {_describe_rating(rating)}"
    if rating is None:
        return f", residual risk {_describe_rating(residual)}"
    if rating.level is residual.level and rating.value == residual.value:
        return f", risk {_describe_rating(rating)}"
    return f", risk {_describe_rating(rating)} -> {_describe_rating(residual)}"


_INVALID_ASSUMPTION = " (relies on an invalid assumption)"


@dataclass(frozen=True, slots=True)
class Threat:
    """A threat to an element, with its assessment. `Analysis.threats` has them.

    `str(threat)` is one line with the ID, the status and the risk.
    """

    id: str
    """``<rule-id>@<element-id>``, e.g. ``STRIDE.S.process@ota-eu/api``.

    The element ID has the path of the component. A manual threat has its own ID in
    place of the one of a rule, and the path of the component is in front of that,
    too: ``ota-eu/supply-chain@ota-eu/api``.
    """
    rule_id: str
    """The part of the ID before the `@`: the ID of the rule or of the manual threat."""
    manual: bool
    """Whether it is a `ManualThreat` of the model. Else a rule found it."""
    element_id: str
    """The part of the ID after the `@`: the ID of the element with the path of its
    component."""
    category: Enum | None
    """The category of the rule or of the manual threat, e.g. `Stride.TAMPERING`."""
    title: str
    """The title. The template of a rule is filled in."""
    description: str
    """The description. The template of a rule is filled in."""
    affected_assets: tuple[str, ...]
    """The IDs of the assets that the element carries, holds or affects, sorted."""
    references: tuple[str, ...]
    undecided: bool
    """Whether the rule's condition was unknown, so it couldn't rule out the threat.

    This can happen when a property is unset or a rule tests the counterpart of
    an unpaired flow with ``Flow.pair.where(...)``. An optional property set to
    `None` also counts if the rule compares it by order or uses it as a condition.
    """
    status: Status
    controls: tuple[ControlView, ...]
    """The controls of the element."""
    relevant_controls: tuple[ControlView, ...]
    """The controls of the element whose kinds address the threat, see
    `Rule.addressed_by`."""
    relies_on_invalid_assumption: bool
    """Whether the treatment relies on an invalid assumption. The status stays the
    same."""
    triage: TriageView | None
    """How it was closed, or `None`."""
    rating: RatingView | None
    """The risk before the treatment, or `None` if it isn't rated."""
    treatment: TreatmentView | None
    """What is done about it, or `None`."""
    residual: RatingView | None
    """The risk after the treatment. `None` if there is no treatment."""
    verification: VerificationView | None
    """The verification of the treatment, or `None`."""

    def __str__(self) -> str:
        if self.triage is not None:
            what = (
                "not applicable"
                if self.triage.kind == "not_applicable"
                else f"duplicate of {self.triage.of}"
            )
            detail = f", {what}"
        elif self.treatment is not None:
            detail = f", {self.treatment.kind}" + _describe_levels(
                self.rating, self.residual
            )
        else:
            detail = _describe_levels(self.rating, None)
        note = " (undecided: information is missing)" if self.undecided else ""
        if self.relies_on_invalid_assumption:
            note += _INVALID_ASSUMPTION
        return f"{self.id}: {self.status.value}{detail}{note}"


@dataclass(frozen=True, slots=True)
class EliminatedThreat:
    """An entry with an `Eliminate` whose threat is gone. `Analysis.eliminated` has
    them.

    `str(threat)` has the ID and the change. It is one line, unless the change
    reference has line breaks.
    """

    id: str
    """The ID that the entry names."""
    rule_id: str
    """The part of the ID before the `@`."""
    element_id: str
    """The part of the ID after the `@`. The model may not have this element
    anymore."""
    rating: RatingView | None
    """The risk before the elimination, or `None` if it wasn't rated."""
    treatment: TreatmentView
    """The elimination."""
    residual: RatingView | None
    """The risk that is left, by default the lowest level."""
    verification: VerificationView | None
    """The verification of the elimination, or `None`."""
    relies_on_invalid_assumption: bool
    """Whether the treatment relies on an invalid assumption."""

    @property
    def status(self) -> Status:
        """Always `Status.ELIMINATED`."""
        return Status.ELIMINATED

    def __str__(self) -> str:
        note = _INVALID_ASSUMPTION if self.relies_on_invalid_assumption else ""
        return f"eliminated {self.id}: {self.treatment.change_reference}{note}"


@dataclass(frozen=True, slots=True)
class Orphan:
    """An entry whose threat doesn't exist, or a duplicate of a threat that doesn't.

    `Analysis.orphans` has them. They are typical after an element was renamed.
    `str(orphan)` is one line with the ID, the reason and the suggestions.
    """

    threat_id: str
    """The ID that the entry names."""
    reason: OrphanReason
    message: str
    """The reason as a sentence, with the IDs."""
    suggestions: tuple[str, ...]
    """The IDs of up to three threats that the entry may mean, best first."""

    def __str__(self) -> str:
        hint = ""
        if self.suggestions:
            options = ", ".join(f"'{suggestion}'" for suggestion in self.suggestions)
            hint = f" (did you mean {options}?)"
        return f"orphaned {self.threat_id}: {self.message}{hint}"


@dataclass(frozen=True, slots=True)
class LintFinding:
    """Something that a lint found. `Analysis.lints` has them.

    `str(finding)` has the level, the lint and the message. It is one line, unless the
    message names a change reference with line breaks.
    """

    lint: Lint
    level: LintLevel
    message: str
    """What is wrong, with the IDs."""
    elements: tuple[str, ...]
    """The IDs of the elements it concerns, sorted."""
    assets: tuple[str, ...]
    """The IDs of the assets it concerns, sorted."""
    assumptions: tuple[str, ...]
    """The IDs of the assumptions it concerns, sorted."""
    threats: tuple[str, ...]
    """The IDs of the threats it concerns, sorted."""

    def __str__(self) -> str:
        return f"{self.level.value} {self.lint}: {self.message}"


class Analysis:
    """The result of an analysis. `analyze` creates it."""

    def __init__(
        self,
        handle: _core.Analysis,
        enums: Enums,
        template: StrPath | None = None,
    ) -> None:
        self._handle = handle
        self._enums = enums
        self._template = template

    @property
    def threats(self) -> tuple[Threat, ...]:
        """All threats, sorted by element ID and then by rule ID."""
        return self._threats

    @functools.cached_property
    def _threats(self) -> tuple[Threat, ...]:
        enums = self._enums
        assumptions = self._assumptions_by_id()
        return tuple(
            Threat(
                id=record["id"],
                rule_id=record["rule_id"],
                manual=record["manual"],
                element_id=record["element_id"],
                category=None
                if record["category"] is None
                else _member(record["category"], enums),
                title=record["title"],
                description=record["description"],
                affected_assets=tuple(record["affected_assets"]),
                references=tuple(record["references"]),
                undecided=record["undecided"],
                status=Status(record["status"]),
                controls=tuple(
                    _control(control, enums) for control in record["controls"]
                ),
                relevant_controls=tuple(
                    _control(control, enums) for control in record["relevant_controls"]
                ),
                relies_on_invalid_assumption=record["relies_on_invalid_assumption"],
                triage=_triage(record["triage"]),
                rating=_rating(record["rating"], enums),
                treatment=_treatment(record["treatment"], enums, assumptions),
                residual=_rating(record["residual"], enums),
                verification=_verification(record["verification"]),
            )
            for record in json.loads(self._handle.threats_json())
        )

    @property
    def eliminated(self) -> tuple[EliminatedThreat, ...]:
        """The entries with an `Eliminate` whose threat is gone, sorted like threats."""
        return self._eliminated

    @functools.cached_property
    def _eliminated(self) -> tuple[EliminatedThreat, ...]:
        enums = self._enums
        assumptions = self._assumptions_by_id()
        return tuple(
            EliminatedThreat(
                id=record["id"],
                rule_id=record["rule_id"],
                element_id=record["element_id"],
                rating=_rating(record["rating"], enums),
                treatment=cast(
                    "TreatmentView",
                    _treatment(record["treatment"], enums, assumptions),
                ),
                residual=_rating(record["residual"], enums),
                verification=_verification(record["verification"]),
                relies_on_invalid_assumption=record["relies_on_invalid_assumption"],
            )
            for record in json.loads(self._handle.eliminated_json())
        )

    @property
    def orphans(self) -> tuple[Orphan, ...]:
        """The entries whose threat doesn't exist, and the duplicates of a threat that
        doesn't. Sorted like threats.

        An entry with an `Eliminate` is never an orphan. `eliminated` has it if its
        threat is gone.
        """
        return self._orphans

    @functools.cached_property
    def _orphans(self) -> tuple[Orphan, ...]:
        return tuple(
            Orphan(
                threat_id=record["threat_id"],
                reason=OrphanReason(record["reason"]),
                message=record["message"],
                suggestions=tuple(record["suggestions"]),
            )
            for record in json.loads(self._handle.orphans_json())
        )

    @property
    def assumptions(self) -> tuple[AssumptionView, ...]:
        """The assumptions of the model, sorted by ID."""
        return self._assumptions

    @functools.cached_property
    def _assumptions(self) -> tuple[AssumptionView, ...]:
        return tuple(
            _assumption(record)
            for record in json.loads(self._handle.assumptions_json())
        )

    def _assumptions_by_id(self) -> Assumptions:
        return {view.id: view for view in self.assumptions}

    @property
    def lints(self) -> tuple[LintFinding, ...]:
        """The findings of the lints, sorted by the ID of the lint.

        Lints at level `allow` don't run, so they have no findings.
        """
        return self._lints

    @functools.cached_property
    def _lints(self) -> tuple[LintFinding, ...]:
        return tuple(
            LintFinding(
                lint=Lint(record["lint"]),
                level=LintLevel(record["level"]),
                message=record["message"],
                elements=tuple(record["elements"]),
                assets=tuple(record["assets"]),
                assumptions=tuple(record["assumptions"]),
                threats=tuple(record["threats"]),
            )
            for record in json.loads(self._handle.lints_json())
        )

    def threat(self, threat_id: str) -> Threat:
        """The threat with this ID. Raises `KeyError` if there is none."""
        for threat in self.threats:
            if threat.id == threat_id:
                return threat
        raise KeyError(threat_id)

    def text(self) -> str:
        """The result as text: the threats, then the eliminated threats and the
        orphans. Each is one line, unless a change reference has line breaks.

        The text is for reading. Its format can change in any version.
        """
        lines = [str(item) for item in (*self.threats, *self.eliminated, *self.orphans)]
        return "\n".join(lines)

    def report(
        self,
        path: StrPath | None = None,
        *,
        template: StrPath | None = None,
        fonts: StrPath | Sequence[StrPath] = (),
        creation_date: datetime.date | None = None,
        language: str = "en",
        pdf_ua: bool = True,
        diagram_risk_colors: bool = False,
    ) -> bytes:
        """Create the PDF report and return its bytes.

        With `path`, the report is also written to that file. Creating it needs no
        network and doesn't use the fonts of the system.

        - `template`: a directory with a Typst template, whose main file is
          `main.typ`. Without it, the report uses the template of the profile
          (`Profile.template`), and without that the default one.

          **A template is code that runs while the report is created. Only use
          templates that you trust.** It can only read the files in its directory,
          but it can make the call hang or run out of memory.
        - `fonts`: more font files, or directories with font files. They come before
          the bundled ones, which have no emoji and no Chinese characters, for
          example.
        - `creation_date`: the date of the report. It is today by default. The same
          input, options and date give the same bytes with the same version of
          ThreatWeaver.
        - `language`: the language of the document as a code of two or three letters.
          The default template is in English for every language.
        - `pdf_ua`: whether the PDF must conform to PDF/UA-1, the standard for
          accessible documents. The default template does. Turn it off for a template
          that doesn't.
        - `diagram_risk_colors`: whether the overview diagram colors elements and
          flows by their highest risk level after treatment. One without a color
          isn't rated, which doesn't mean that it is safe.

        Raises `ReportError` with all problems if the report can't be created, e.g.
        for an error in the template or a character that no font has. If the file
        can't be written, it raises the `OSError` of Python.
        """
        if creation_date is None:
            creation_date = datetime.date.today()
        if template is None:
            template = self._template  # the template of the model's profile
        font_paths = [fonts] if isinstance(fonts, (str, os.PathLike)) else list(fonts)
        try:
            pdf = self._handle.report(
                template=None if template is None else os.fspath(template),
                fonts=[os.fspath(font) for font in font_paths],
                creation_date=(
                    creation_date.year,
                    creation_date.month,
                    creation_date.day,
                ),
                language=language,
                pdf_ua=pdf_ua,
                diagram_risk_colors=diagram_risk_colors,
            )
        except _core.ReportError as error:
            raise ReportError(error.args[0]) from None
        if path is not None:
            Path(path).write_bytes(pdf)
        return pdf

    def __repr__(self) -> str:
        return f"Analysis(threats={len(self.threats)})"


def analyze(
    model: Model[RatingT],
    assessment: Assessment[RatingT] | None = None,
    *,
    lints: LintConfig | None = None,
    raise_on_deny: bool = True,
) -> Analysis:
    """Find the threats of a model with the rules of its profile.

    The result also has the decisions of the assessment and the findings of the
    lints. `lints` sets levels for this call, over those of the profile and the
    model.

    >>> from threatweaver import Model, Process, analyze
    >>> from threatweaver.profiles import simple
    >>> api = Process("api", "Order API")
    >>> model = Model("shop", "Shop", profile=simple.profile, elements=[api])
    >>> for threat in analyze(model).threats:
    ...     print(threat.title)
    Order API can be made unavailable
    Order API can be made to do more than intended
    Order API can disclose information
    Actions of Order API can be denied
    Order API can be spoofed
    Order API can be tampered with

    Raises `ModelError` with all problems that it found if the model, the assessment
    or `lints` is invalid. The next call can find others, since some checks only run
    if the ones before find nothing.

    Raises `LintError` if lints at level `deny` have findings, unless `raise_on_deny`
    is false. `LintError.analysis` has the complete result.
    """
    ir, enums = lower_with_enums(model, assessment, lints)
    text = json.dumps(ir, allow_nan=False)
    try:
        template = None if model.profile is None else model.profile.template
        analysis = Analysis(_core.analyze(text), enums, template)
    except _core.ValidationError as error:
        raise ModelError(error.args[0]) from None
    if raise_on_deny:
        denied = [
            finding for finding in analysis.lints if finding.level is LintLevel.DENY
        ]
        if denied:
            raise LintError(denied, analysis)
    return analysis
