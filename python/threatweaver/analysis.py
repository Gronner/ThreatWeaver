"""Run an analysis and read its result.

The model and the assessment are lowered to the IR and handed to the native
core in one call. The core keeps the result. The classes here are read-only
views on it. They only look up and format what the core computed: enum IDs
become members of the enums that were lowered, and dates become `date`s.
"""

from __future__ import annotations

import datetime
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
    """How far a threat has come. The core derives it from the entry (8.5)."""

    IDENTIFIED = "identified"
    TRIAGED = "triaged"
    RATED = "rated"
    TREATED = "treated"
    VERIFIED = "verified"
    ELIMINATED = "eliminated"


class ControlState(Enum):
    """A control that a `Mitigate` references is planned until one is verified."""

    PLANNED = "planned"
    IMPLEMENTED = "implemented"


class OrphanReason(Enum):
    """Why an entry names no threat, checked in this order (8.5)."""

    UNKNOWN_ELEMENT = "unknown_element"
    UNKNOWN_RULE = "unknown_rule"
    NO_MATCH = "no_match"
    UNKNOWN_DUPLICATE_TARGET = "unknown_duplicate_target"


@dataclass(frozen=True, slots=True)
class ControlView:
    """A control with its state in this analysis."""

    id: str
    name: str
    description: str
    kinds: tuple[Enum, ...]
    """The security properties it provides: members of `ControlKind` or of an
    enum of a profile."""
    evidence: tuple[str, ...]
    state: ControlState


@dataclass(frozen=True, slots=True)
class AssumptionView:
    """An assumption of the model, with the threats that rely on it."""

    id: str
    name: str
    description: str
    status: AssumptionStatus
    elements: tuple[str, ...]
    """The IDs of the elements and components it relates to, sorted."""
    boundaries: tuple[str, ...]
    assets: tuple[str, ...]
    controls: tuple[str, ...]
    evidence: tuple[str, ...]
    threats: tuple[str, ...]
    """The threats and eliminated threats whose treatment relies on it.

    Only entries that survive the merge count. Sorted like threats.
    """


@dataclass(frozen=True, slots=True)
class TriageView:
    """The triage of a threat."""

    kind: Literal["not_applicable", "duplicate"]
    justification: str
    of: str | None
    """The ID of the other threat, for a duplicate."""


@dataclass(frozen=True, slots=True)
class FactorView:
    """A factor of a rating."""

    name: str
    value: Scale
    """The member of the scale the factor was given."""
    rationale: str | None
    changed: bool
    """Whether a treatment changed the factor. Only set in a residual."""


@dataclass(frozen=True, slots=True)
class RatingView:
    """A rating, or a residual, with the risk level the core computed."""

    factors: tuple[FactorView, ...]
    """In the order of the scheme. Empty for the residual of an elimination
    without a residual of its own."""
    level: Scale
    """The risk level, a member of the level scale of the model's scheme."""
    value: Decimal | None
    """The risk value, `None` if the scheme has none (and for an elimination)."""
    vector: str | None
    """The CVSS vector string, `None` for the other schemes."""


@dataclass(frozen=True, slots=True)
class TreatmentView:
    """The treatment of a threat. Its residual is `Threat.residual`."""

    kind: Literal["accept", "mitigate", "transfer", "eliminate"]
    rationale: str
    references: tuple[str, ...]
    controls: tuple[ControlView, ...]
    """The controls it references, wherever they are attached."""
    assumptions: tuple[AssumptionView, ...]
    """The assumptions it relies on, sorted by ID."""
    change_reference: str | None
    """For an elimination."""


@dataclass(frozen=True, slots=True)
class VerificationView:
    """The verification of a treatment."""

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
    """A threat on an element, with what the assessment says.

    A rule produced it, or the user added it as a `ManualThreat`.
    """

    id: str
    """`<rule-id>@<full-element-id>`, or `<manual-threat-id>@<full-element-id>`."""
    rule_id: str
    """The ID of the rule, or of the manual threat if `manual` is set."""
    manual: bool
    """The user added the threat by hand, no rule produced it."""
    element_id: str
    category: Enum | None
    """The member the rule or manual threat was given, e.g. `Stride.TAMPERING`."""
    title: str
    """The title, rendered for the element. A manual threat's title is as written."""
    description: str
    affected_assets: tuple[str, ...]
    references: tuple[str, ...]
    undecided: bool
    """The condition depends on a missing value, so the threat can't be ruled out.

    A property is missing if it is unset, or if an optional one is `None` and the
    rule compares it by order.
    """
    status: Status
    controls: tuple[ControlView, ...]
    """The controls of the element of the threat, with their state."""
    relevant_controls: tuple[ControlView, ...]
    """The ones among them whose kinds the rule or manual threat addresses."""
    relies_on_invalid_assumption: bool
    """The treatment relies on an invalid assumption. It doesn't change the status."""
    triage: TriageView | None
    rating: RatingView | None
    treatment: TreatmentView | None
    residual: RatingView | None
    """Computed by the core from the treatment. Set for every treatment."""
    verification: VerificationView | None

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
        note = " (undecided: a value is missing)" if self.undecided else ""
        if self.relies_on_invalid_assumption:
            note += _INVALID_ASSUMPTION
        return f"{self.id}: {self.status.value}{detail}{note}"


@dataclass(frozen=True, slots=True)
class EliminatedThreat:
    """An `Eliminate` entry whose threat is no longer generated."""

    id: str
    rule_id: str
    element_id: str
    rating: RatingView | None
    treatment: TreatmentView
    residual: RatingView | None
    verification: VerificationView | None
    relies_on_invalid_assumption: bool
    """The treatment relies on an invalid assumption."""

    @property
    def status(self) -> Status:
        return Status.ELIMINATED

    def __str__(self) -> str:
        note = _INVALID_ASSUMPTION if self.relies_on_invalid_assumption else ""
        return f"eliminated {self.id}: {self.treatment.change_reference}{note}"


@dataclass(frozen=True, slots=True)
class Orphan:
    """An entry that names no threat, or whose duplicate target isn't one."""

    threat_id: str
    reason: OrphanReason
    message: str
    suggestions: tuple[str, ...]
    """Up to three current threats the entry may have meant, nearest first."""

    def __str__(self) -> str:
        hint = ""
        if self.suggestions:
            options = ", ".join(f"'{suggestion}'" for suggestion in self.suggestions)
            hint = f" (did you mean {options}?)"
        return f"orphaned {self.threat_id}: {self.message}{hint}"


@dataclass(frozen=True, slots=True)
class LintFinding:
    """What a lint found (8.8)."""

    lint: Lint
    level: LintLevel
    message: str
    """Names the IDs involved."""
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
    """The result of analyzing a model."""

    def __init__(
        self,
        handle: _core.Analysis,
        enums: Enums,
        template: StrPath | None = None,
    ) -> None:
        self._handle = handle
        self._enums = enums
        self._template = template
        self._threats: tuple[Threat, ...] | None = None
        self._eliminated: tuple[EliminatedThreat, ...] | None = None
        self._orphans: tuple[Orphan, ...] | None = None
        self._assumptions: tuple[AssumptionView, ...] | None = None
        self._lints: tuple[LintFinding, ...] | None = None

    @property
    def threats(self) -> tuple[Threat, ...]:
        """All threats, sorted by element ID and then by rule ID."""
        if self._threats is None:
            enums = self._enums
            assumptions = self._assumptions_by_id()
            self._threats = tuple(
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
                        _control(control, enums)
                        for control in record["relevant_controls"]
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
        return self._threats

    @property
    def eliminated(self) -> tuple[EliminatedThreat, ...]:
        """The `Eliminate` entries whose threat isn't generated, sorted like threats."""
        if self._eliminated is None:
            enums = self._enums
            assumptions = self._assumptions_by_id()
            self._eliminated = tuple(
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
        return self._eliminated

    @property
    def orphans(self) -> tuple[Orphan, ...]:
        """The entries that name no threat, sorted like threats."""
        if self._orphans is None:
            self._orphans = tuple(
                Orphan(
                    threat_id=record["threat_id"],
                    reason=OrphanReason(record["reason"]),
                    message=record["message"],
                    suggestions=tuple(record["suggestions"]),
                )
                for record in json.loads(self._handle.orphans_json())
            )
        return self._orphans

    @property
    def assumptions(self) -> tuple[AssumptionView, ...]:
        """Every assumption of the model, sorted by ID."""
        if self._assumptions is None:
            self._assumptions = tuple(
                _assumption(record)
                for record in json.loads(self._handle.assumptions_json())
            )
        return self._assumptions

    def _assumptions_by_id(self) -> Assumptions:
        return {view.id: view for view in self.assumptions}

    @property
    def lints(self) -> tuple[LintFinding, ...]:
        """The lint findings, sorted by lint ID, then by the IDs they name.

        Lints at level `allow` aren't evaluated and have no findings.
        """
        if self._lints is None:
            self._lints = tuple(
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
        return self._lints

    def threat(self, threat_id: str) -> Threat:
        """The threat with this ID. Raises `KeyError` if there is none."""
        for threat in self.threats:
            if threat.id == threat_id:
                return threat
        raise KeyError(threat_id)

    def text(self) -> str:
        """One line per threat, then per eliminated threat, then per orphan.

        The format is meant for reading. It isn't a stable interface.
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
        """Generate the PDF report and return its bytes.

        With `path`, the PDF is written there as well. The report is built in
        the native core, offline, with bundled fonts and no system fonts.

        - `template`: a directory with a Typst template whose entry point is
          `main.typ`. The default template is used without it. It reads the
          report data as `json("data.json")` and doubles as an example (see
          chapter 8.9 of the design documents).

          **A template is code that runs during report generation. Only use
          templates from trusted sources.** In particular, a template that
          loads a crafted CSL citation style can make report generation hang
          or run out of memory. A template reads files of its own directory
          only. Without it the template of the model's profile is used
          (`Profile.template`, chapter 8.7), and without that the default.
        - `fonts`: extra font files, or directories of font files. They are
          tried before the bundled fonts.
        - `creation_date`: the date in the PDF, and what `datetime.today()`
          returns in the template. Today if omitted. The report doesn't read
          the clock otherwise, so the same input, options and date give
          byte-identical PDFs.
        - `language`: the language of the document, a two or three letter
          code. The default template is in English whatever this says.
        - `pdf_ua`: check the PDF against PDF/UA-1 (accessibility) and fail if
          it doesn't conform. The default template does. Switch it off for a
          template that doesn't.
        - `diagram_risk_colors`: color the elements and flows of the overview
          diagram by their highest risk level after treatment, name the level
          in their labels and add a legend. Elements and flows without a rated
          threat stay as they are, which means "not rated", not "safe". It
          has no effect if the model is too large for the diagram. A custom
          template gets it through `diagram-section` or `overview-diagram`.

        Raises `ReportError` listing every problem. Errors in a template come
        with file, line and column.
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
    """Analyze a model with the rules of its profile and merge the assessment.

    `lints` changes lint levels for this call. It is layered over the lint
    configuration of the profile and the model (8.8).

    Raises `ModelError` listing all problems if the model or the assessment is
    invalid. If lints at level `deny` have findings, it raises `LintError`
    with all of them, unless `raise_on_deny` is false. The error carries the
    complete analysis in `LintError.analysis`.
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
