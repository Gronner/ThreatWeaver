"""Rating schemes through the public API (chapter 8.6): a risk matrix with an
organization's own levels and a custom scheme with a risk value.
"""

from __future__ import annotations

import datetime
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any, cast

import pytest

import three_rules
from helpers import analysis_problems, lowering_problems, text_of, write_template
from threatweaver import (
    Analysis,
    Assessment,
    Eliminate,
    Lint,
    Mitigate,
    Model,
    ModelError,
    RiskLevel,
    SimpleRating,
    Verification,
    analyze,
)
from threatweaver._lower import lower
from threatweaver.rating import (
    Factor,
    Lookup,
    Matrix,
    Max,
    Rating,
    Residual,
    Scale,
    SimpleResidual,
    Sum,
    Thresholds,
    composed_scheme,
    matrix,
)
from webshop import (
    cloud,
    customer,
    f_confirm,
    f_order,
    internet,
    no_audit_logging,
    order_signing,
)

TAMPERING = "STRIDE.T.flow-tampering@f-order"
DISCLOSURE = "STRIDE.I.unencrypted-confidential-flow@f-order"
SPOOFING = "STRIDE.S.external-entity@customer"
REPUDIATION = "STRIDE.R.no-audit-logging@orders/api"


class Likelihood(Scale):
    RARE = 1
    UNLIKELY = 2
    POSSIBLE = 3
    LIKELY = 4


class Impact(Scale):
    MINOR = 1
    MODERATE = 2
    MAJOR = 3
    SEVERE = 4


class AcmeLevel(Scale):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


L, M, H, C = AcmeLevel.LOW, AcmeLevel.MEDIUM, AcmeLevel.HIGH, AcmeLevel.CRITICAL

acme_risk = matrix(
    "acme.risk-4x4",
    likelihood=Likelihood,
    impact=Impact,
    levels=AcmeLevel,
    cells={
        Likelihood.RARE: (L, L, M, M),
        Likelihood.UNLIKELY: (L, M, M, H),
        Likelihood.POSSIBLE: (M, M, H, C),
        Likelihood.LIKELY: (M, H, C, C),
    },
)


def acme_model(*, rules: bool = True) -> Model[Any]:
    profile = (
        three_rules.profile.derive("shop", add=[no_audit_logging])
        if rules
        else three_rules.profile
    )
    return Model(
        "shop",
        "Web shop",
        profile=profile,
        rating_scheme=acme_risk,
        flows=[f_order, f_confirm],
        boundaries=[internet, cloud],
    )


def matrix_example() -> tuple[Model[Any], Assessment[Any]]:
    model = acme_model()
    assessment = Assessment(model)
    assessment.threat(three_rules.flow_tampering, f_order).rate(
        acme_risk.rating(
            likelihood=Likelihood.POSSIBLE.because("Orders cross the internet."),
            impact=Impact.MAJOR.because("A changed order ships to the wrong address."),
        )
    ).treat(
        Mitigate(
            "The client signs every order.",
            controls=[order_signing],
            residual=acme_risk.residual(
                likelihood=Likelihood.RARE.because("Changing an order needs the key."),
            ),
        )
    ).verify(Verification(evidence=["TEST-117"], date=date(2027, 1, 15), by="QA"))
    assessment.threat(three_rules.unencrypted_confidential_flow, f_order).rate(
        acme_risk.rating(
            likelihood=Likelihood.LIKELY.because("The flow is unencrypted."),
            impact=Impact.SEVERE.because("Card data is readable."),
        )
    )
    assessment.threat(three_rules.spoofing, customer).not_applicable("No accounts.")
    return model, assessment


# -- a matrix with its own levels ----------------------------------------------


def test_a_matrix_with_its_own_levels() -> None:
    analysis = analyze(*matrix_example())
    assert analysis.text() == "\n".join(
        [
            "STRIDE.S.external-entity@customer: triaged, not applicable",
            "STRIDE.I.unencrypted-confidential-flow@f-order: rated, risk CRITICAL",
            "STRIDE.T.flow-tampering@f-order: verified, mitigate, risk HIGH -> MEDIUM",
            "STRIDE.R.no-audit-logging@orders/api: identified",
        ]
    )
    tampering = analysis.threat(TAMPERING)
    assert tampering.rating is not None
    assert tampering.rating.level is AcmeLevel.HIGH
    assert tampering.rating.value is None
    assert tampering.rating.vector is None
    assert tampering.residual is not None
    assert tampering.residual.level is AcmeLevel.MEDIUM
    assert tampering.residual.value is None
    assert [
        (factor.name, factor.value, factor.rationale, factor.changed)
        for factor in tampering.residual.factors
    ] == [
        ("likelihood", Likelihood.RARE, "Changing an order needs the key.", True),
        (
            "impact",
            Impact.MAJOR,
            "A changed order ships to the wrong address.",
            False,
        ),
    ]


def test_the_report_statistics_count_the_levels_of_the_scheme(tmp_path: Path) -> None:
    template = write_template(
        tmp_path / "template",
        '#set document(title: "Risk counts")\n'
        '#let data = json("data.json")\n'
        "#for row in data.statistics.risk ["
        "#row.variant/#row.weight/#row.initial/#row.residual ]",
    )
    pdf = analyze(*matrix_example()).report(template=template, creation_date=DATE)
    assert compact(pdf) == "LOW/1/0/0MEDIUM/2/0/1HIGH/3/1/0CRITICAL/4/1/1"


def test_the_initial_rating_marks_no_factor_as_changed() -> None:
    analysis = analyze(*matrix_example())
    assert [
        (factor.name, factor.changed)
        for factor in analysis.threat(DISCLOSURE).rating.factors  # pyright: ignore[reportOptionalMemberAccess]
    ] == [("likelihood", False), ("impact", False)]


def test_an_elimination_without_a_residual_has_the_lowest_level() -> None:
    # The threat isn't generated, so the elimination survives.
    model = acme_model(rules=False)
    assessment = Assessment(model)
    assessment.threat(REPUDIATION).treat(
        Eliminate("Audit logging is on.", change_reference="ADR-12")
    )
    analysis = analyze(model, assessment)
    assert str(analysis.eliminated[0]) == f"eliminated {REPUDIATION}: ADR-12"
    residual = analysis.eliminated[0].residual
    assert residual is not None
    assert residual.factors == ()
    assert residual.level is AcmeLevel.LOW
    assert residual.value is None


def test_an_elimination_with_a_rating_but_no_residual_is_no_increase() -> None:
    model = acme_model(rules=False)
    assessment = Assessment(model)
    assessment.threat(REPUDIATION).rate(
        acme_risk.rating(likelihood=Likelihood.LIKELY, impact=Impact.MINOR)
    ).treat(Eliminate("Audit logging is on.", change_reference="ADR-12"))
    analysis = analyze(model, assessment)
    assert analysis.eliminated[0].rating.level is M  # pyright: ignore[reportOptionalMemberAccess]
    residual = analysis.eliminated[0].residual
    assert residual is not None
    assert (residual.factors, residual.level) == ((), AcmeLevel.LOW)
    assert Lint.RESIDUAL_ABOVE_RATING not in [item.lint for item in analysis.lints]


def test_an_elimination_with_a_residual_is_computed() -> None:
    model = acme_model(rules=False)
    assessment = Assessment(model)
    assessment.threat(REPUDIATION).rate(
        acme_risk.rating(likelihood=Likelihood.LIKELY, impact=Impact.MODERATE)
    ).treat(
        Eliminate(
            "Audit logging is on.",
            change_reference="ADR-12",
            residual=acme_risk.residual(likelihood=Likelihood.UNLIKELY),
        )
    )
    residual = analyze(model, assessment).eliminated[0].residual
    assert residual is not None
    assert residual.level is AcmeLevel.MEDIUM
    assert [(factor.name, factor.changed) for factor in residual.factors] == [
        ("likelihood", True),
        ("impact", False),
    ]


def test_the_simple_scheme_eliminates_to_none_without_factors() -> None:
    # The `level` factor is no longer listed as changed.
    model = Model(
        "m", "M", profile=three_rules.profile.derive("shop", add=[no_audit_logging])
    )
    assessment = Assessment(model)
    assessment.threat(REPUDIATION).treat(
        Eliminate("Audit logging is on.", change_reference="ADR-12")
    )
    analysis = analyze(model, assessment)
    residual = analysis.eliminated[0].residual
    assert residual is not None
    assert (residual.factors, residual.level) == ((), RiskLevel.NONE)


def test_a_row_of_the_wrong_length_is_a_problem() -> None:
    scheme = matrix(
        "acme.risk-4x4",
        likelihood=Likelihood,
        impact=Impact,
        levels=AcmeLevel,
        cells={
            Likelihood.RARE: (L, L, M),
            Likelihood.UNLIKELY: (L, M, M, H),
            Likelihood.POSSIBLE: (M, M, H, C),
            Likelihood.LIKELY: (M, H, C, C),
        },
    )
    assert lowering_problems(Model("m", "M", rating_scheme=scheme)) == [
        "rating scheme 'acme.risk-4x4': the row of Likelihood.RARE has 3 cells,"
        " Impact has 4 members"
    ]


def test_a_missing_row_and_a_foreign_row_are_problems() -> None:
    scheme = matrix(
        "acme.risk-4x4",
        likelihood=Likelihood,
        impact=Impact,
        levels=AcmeLevel,
        cells={
            Likelihood.RARE: (L, L, M, M),
            Likelihood.UNLIKELY: (L, M, M, H),
            Likelihood.POSSIBLE: (M, M, H, C),
            cast("Any", Impact.MINOR): (M, H, C, C),
            Likelihood.RARE.value: (L, L, L, L),  # pyright: ignore[reportArgumentType]
        },
    )
    assert lowering_problems(Model("m", "M", rating_scheme=scheme)) == [
        "rating scheme 'acme.risk-4x4': the row of Likelihood.LIKELY is missing",
        "rating scheme 'acme.risk-4x4', level: the row Impact.MINOR is not a member"
        " of Likelihood, the scale of the step",
        "rating scheme 'acme.risk-4x4', level: 1 is not a member of a scale",
    ]


def test_a_cell_that_is_not_a_level_is_a_problem() -> None:
    scheme = matrix(
        "acme.risk-4x4",
        likelihood=Likelihood,
        impact=Impact,
        levels=AcmeLevel,
        cells={
            Likelihood.RARE: (L, L, M, RiskLevel.HIGH),
            Likelihood.UNLIKELY: (L, M, M, H),
            Likelihood.POSSIBLE: (M, M, H, C),
            Likelihood.LIKELY: (M, H, C, C),
        },
    )
    assert lowering_problems(Model("m", "M", rating_scheme=scheme)) == [
        "rating scheme 'acme.risk-4x4': the cell RiskLevel.HIGH in the row of"
        " Likelihood.RARE is not a member of AcmeLevel"
    ]


def test_a_rating_of_another_scheme_is_a_problem() -> None:
    model = acme_model()
    assessment = Assessment(model)
    assessment.threat(TAMPERING).rate(cast("Any", SimpleRating(level=RiskLevel.HIGH)))
    assessment.threat(DISCLOSURE).rate(
        acme_risk.rating(
            likelihood=cast("Any", Impact.MINOR),
            impact=Impact.MINOR,
        )
    )
    assert lowering_problems(model, assessment) == [
        f"assessment entry '{TAMPERING}': SimpleRating is not a rating of the scheme"
        " 'acme.risk-4x4'",
        f"assessment entry '{DISCLOSURE}', rating, factor 'likelihood': expected"
        " Likelihood, got <Impact.MINOR: 1>",
    ]


# -- a custom scheme with a risk value -----------------------------------------


class Exposure(Scale):
    REMOTE = 1
    LIMITED = 2
    MODERATE = 3
    LIKELY = 4
    CERTAIN = 5


class Harm(Scale):
    NEGLIGIBLE = 1
    NOTICEABLE = 2
    SERIOUS = 3
    GRAVE = 4
    DISASTROUS = 5


class AcmeRating(Rating):
    exposure: Factor[Exposure]
    safety: Factor[Harm]
    financial: Factor[Harm]


class AcmeResidual(Residual[AcmeRating]):
    exposure: Factor[Exposure] | None = None
    safety: Factor[Harm] | None = None
    financial: Factor[Harm] | None = None


risk_value = Matrix(
    "exposure",
    Max("safety", "financial"),
    cells={
        Exposure.REMOTE: (1, 1, 1, 2, 2),
        Exposure.LIMITED: (1, 1, 2, 2, 3),
        Exposure.MODERATE: (1, 2, 2, 3, 4),
        Exposure.LIKELY: (1, 2, 3, 4, 5),
        Exposure.CERTAIN: (2, 3, 4, 5, 5),
    },
)

acme_5x5 = composed_scheme(
    "acme.risk-5x5",
    rating=AcmeRating,
    residual=AcmeResidual,
    levels=RiskLevel,
    level=Thresholds(
        risk_value,
        below=RiskLevel.NONE,
        at_least={
            1: RiskLevel.LOW,
            3: RiskLevel.MEDIUM,
            5: RiskLevel.HIGH,
        },
    ),
    value=risk_value,
)


def custom_model(scheme: Any = acme_5x5, *, rules: bool = True) -> Model[Any]:
    profile = (
        three_rules.profile.derive("shop", add=[no_audit_logging])
        if rules
        else three_rules.profile
    )
    return Model(
        "shop",
        "Web shop",
        profile=profile,
        rating_scheme=scheme,
        flows=[f_order, f_confirm],
        boundaries=[internet, cloud],
    )


def test_a_custom_scheme_has_a_level_and_a_value() -> None:
    model = custom_model()
    assessment = Assessment(model)
    assessment.threat(three_rules.flow_tampering, f_order).rate(
        acme_5x5.rating(
            exposure=Exposure.LIKELY.because("The flow is on the internet."),
            safety=Harm.NOTICEABLE.because("A wrong delivery harms nobody."),
            financial=Harm.SERIOUS.because("Changed orders cost refunds."),
        )
    ).treat(
        Mitigate(
            "The client signs every order.",
            controls=[order_signing],
            residual=acme_5x5.residual(
                exposure=Exposure.REMOTE.because("Changing an order needs the key.")
            ),
        )
    )
    analysis = analyze(model, assessment)
    threat = analysis.threat(TAMPERING)
    assert threat.rating is not None
    assert threat.residual is not None
    assert (threat.rating.level, threat.rating.value) == (
        RiskLevel.MEDIUM,
        Decimal("3"),
    )
    assert (threat.residual.level, threat.residual.value) == (
        RiskLevel.LOW,
        Decimal("1"),
    )
    assert [factor.name for factor in threat.residual.factors] == [
        "exposure",
        "safety",
        "financial",
    ]
    assert str(threat) == f"{TAMPERING}: treated, mitigate, risk MEDIUM (3) -> LOW (1)"


def test_an_elimination_in_a_scheme_with_a_value_has_no_value() -> None:
    model = custom_model(rules=False)
    assessment = Assessment(model)
    assessment.threat(REPUDIATION).treat(
        Eliminate("Audit logging is on.", change_reference="ADR-12")
    )
    residual = analyze(model, assessment).eliminated[0].residual
    assert residual is not None
    assert (residual.factors, residual.level, residual.value) == (
        (),
        RiskLevel.NONE,
        None,
    )


def test_a_factor_that_nothing_uses_is_reported_by_the_core() -> None:
    scheme = composed_scheme(
        "acme.risk-5x5",
        rating=AcmeRating,
        residual=AcmeResidual,
        levels=RiskLevel,
        level=Thresholds(
            Matrix("exposure", "safety", cells=risk_value.cells),
            below=RiskLevel.NONE,
            at_least={1: RiskLevel.LOW},
        ),
    )
    assert analysis_problems(custom_model(scheme)) == [
        "rating scheme 'acme.risk-5x5': factor 'financial' is used by neither the"
        " level nor the value"
    ]


def test_broken_steps_are_reported_by_the_core() -> None:
    def scheme(level: Any, value: Any = None) -> Any:
        return composed_scheme(
            "acme.risk-5x5",
            rating=AcmeRating,
            residual=AcmeResidual,
            levels=RiskLevel,
            level=level,
            value=value,
        )

    all_factors = Sum("exposure", "safety", "financial")
    missing_member = Lookup(
        "exposure",
        {
            Exposure.REMOTE: RiskLevel.LOW,
            Exposure.LIMITED: RiskLevel.LOW,
            Exposure.MODERATE: RiskLevel.LOW,
            Exposure.LIKELY: RiskLevel.LOW,
        },
    )
    with pytest.raises(ModelError) as info:
        analyze(custom_model(scheme(Sum("safety", "financial"), missing_member)))
    assert any(
        "has no entry for 'CERTAIN'" in problem for problem in info.value.problems
    )
    with pytest.raises(ModelError) as info:
        analyze(
            custom_model(
                scheme(
                    Thresholds(
                        all_factors,
                        below=RiskLevel.NONE,
                        at_least={3: RiskLevel.LOW, 1: RiskLevel.HIGH},
                    )
                )
            )
        )
    assert info.value.problems == [
        "rating scheme 'acme.risk-5x5', level: the bounds of 'thresholds' must be"
        " strictly increasing"
    ]
    with pytest.raises(ModelError) as info:
        analyze(custom_model(scheme(risk_value, risk_value)))
    assert info.value.problems[0].startswith(
        "rating scheme 'acme.risk-5x5', level: the level must give a member"
    )


class Big(Scale):
    SMALL = 1
    BIG = 2**62


class BigRating(Rating):
    first: Factor[Big]
    second: Factor[Big]
    third: Factor[Big]


class BigResidual(Residual[BigRating]):
    first: Factor[Big] | None = None
    second: Factor[Big] | None = None
    third: Factor[Big] | None = None


def test_a_sum_that_could_overflow_is_reported_by_the_core() -> None:
    scheme = composed_scheme(
        "acme.big",
        rating=BigRating,
        residual=BigResidual,
        levels=RiskLevel,
        level=Thresholds(
            Sum("first", "second", "third"),
            below=RiskLevel.NONE,
            at_least={1: RiskLevel.LOW},
        ),
    )
    assert analysis_problems(Model("m", "M", rating_scheme=scheme)) == [
        "rating scheme 'acme.big', level: the sum could leave the range of a 64-bit"
        " integer"
    ]


class NotesRating(Rating):
    exposure: Factor[Exposure]
    note: str


class NotesResidual(Residual[NotesRating]):
    exposure: Factor[Exposure]


class WrongScaleResidual(Residual[AcmeRating]):
    exposure: Factor[Harm] | None = None
    safety: Factor[Harm] | None = None
    financial: Factor[Harm] | None = None
    comment: str | None = None


def test_rating_and_residual_classes_are_checked() -> None:
    notes = composed_scheme(
        "acme.notes",
        rating=NotesRating,
        residual=NotesResidual,
        levels=RiskLevel,
        level="exposure",
    )
    assert lowering_problems(Model("m", "M", rating_scheme=notes)) == [
        "rating scheme 'acme.notes': the field 'note' of NotesRating is not a Factor"
        " of a Scale",
        "rating scheme 'acme.notes': the field 'exposure' of NotesResidual is not"
        " Factor[Exposure] | None",
        "rating scheme 'acme.notes': the field 'exposure' of NotesResidual has no"
        " default None",
    ]
    wrong = composed_scheme(
        "acme.wrong",
        rating=AcmeRating,
        residual=WrongScaleResidual,
        levels=RiskLevel,
        level=Thresholds(risk_value, below=RiskLevel.NONE, at_least={1: RiskLevel.LOW}),
    )
    assert lowering_problems(Model("m", "M", rating_scheme=wrong)) == [
        "rating scheme 'acme.wrong': the field 'exposure' of WrongScaleResidual is not"
        " Factor[Exposure] | None",
        "rating scheme 'acme.wrong': WrongScaleResidual has the field 'comment', which"
        " AcmeRating doesn't have",
    ]
    classes = composed_scheme(
        "acme.classes",
        rating=cast("Any", NotARating),
        residual=cast("Any", int),
        levels=RiskLevel,
        level="exposure",
    )
    assert lowering_problems(Model("m", "M", rating_scheme=classes)) == [
        "rating scheme 'acme.classes': NotARating is not a Rating class",
        "rating scheme 'acme.classes': int is not a Residual class",
    ]


class NotARating:
    pass


def test_steps_that_are_not_part_of_the_vocabulary_are_problems() -> None:
    scheme = composed_scheme(
        "acme.steps",
        rating=BigRating,
        residual=BigResidual,
        levels=RiskLevel,
        level=Thresholds(
            Sum("first", cast("Any", 3), "second"),
            below=RiskLevel.NONE,
            at_least={cast("Any", "1"): RiskLevel.LOW, 2: cast("Any", "high")},
        ),
        value=cast("Any", object()),
    )
    found = lowering_problems(Model("m", "M", rating_scheme=scheme))
    assert "rating scheme 'acme.steps', level: 3 is not a step" in found
    assert "rating scheme 'acme.steps', level: the bound '1' is not an integer" in found
    assert (
        "rating scheme 'acme.steps', level: 'high' is not a number or a scale member"
        in found
    )
    assert [
        problem
        for problem in found
        if problem.startswith("rating scheme 'acme.steps', value: <object object")
    ] == [found[-1]]
    assert found[-1].endswith(" is not a step")


def test_a_scheme_is_lowered_with_its_factors_in_the_order_of_the_class() -> None:
    ir = lower(custom_model())
    scheme = ir["rating_scheme"]
    assert scheme["kind"] == "composed"
    assert [factor["name"] for factor in scheme["factors"]] == [
        "exposure",
        "safety",
        "financial",
    ]
    assert scheme["level"]["op"] == "thresholds"
    assert scheme["level"]["bounds"] == [
        {
            "at_least": bound,
            "result": {
                "type": "enum",
                "id": "threatweaver.rating.RiskLevel",
                "variant": name,
            },
        }
        for bound, name in [(1, "LOW"), (3, "MEDIUM"), (5, "HIGH")]
    ]
    assert scheme["value"] == scheme["level"]["arg"]
    assert scheme["value"]["column"] == {
        "op": "max",
        "args": [
            {"op": "factor", "name": "safety"},
            {"op": "factor", "name": "financial"},
        ],
    }


def test_the_ir_does_not_depend_on_the_order_of_a_table() -> None:
    def value_of(table: dict[Any, int]) -> Any:
        scheme = composed_scheme(
            "acme.table",
            rating=SimpleRating,
            residual=SimpleResidual,
            levels=RiskLevel,
            level="level",
            value=Lookup("level", table),
        )
        return lower(Model("m", "M", rating_scheme=scheme))["rating_scheme"]["value"]

    forward = {RiskLevel.LOW: 1, RiskLevel.HIGH: 2}
    backward = {RiskLevel.HIGH: 2, RiskLevel.LOW: 1}
    assert value_of(forward) == value_of(backward)


def test_analysis_is_deterministic_for_a_matrix() -> None:
    first = analyze(*matrix_example())
    second = analyze(*matrix_example())
    assert isinstance(first, Analysis)
    assert first.text() == second.text()


# -- the report ----------------------------------------------------------------

DATE = datetime.date(2027, 1, 15)


def compact(pdf: bytes) -> str:
    """The text of the report without any white space."""
    return "".join(text_of(pdf).split())


def test_the_report_shows_the_matrix_and_the_marked_changes() -> None:
    # Scenarios E2 and A1 of chapter 10.
    analysis = analyze(*matrix_example())
    pdf = analysis.report(creation_date=DATE)
    text = compact(pdf)
    # The scheme: factors, and the matrix with its rows lowest first.
    assert "RatingschemeFactorValues,lowestfirst" in text
    assert "LikelihoodRARE,UNLIKELY,POSSIBLE,LIKELY" in text
    assert "ImpactMINOR,MODERATE,MAJOR,SEVERE" in text
    for row in [
        "RARELOWLOWMEDIUMMEDIUM",
        "UNLIKELYLOWMEDIUMMEDIUMHIGH",
        "POSSIBLEMEDIUMMEDIUMHIGHCRITICAL",
        "LIKELYMEDIUMHIGHCRITICALCRITICAL",
    ]:
        assert row in text
    # The risk before and after, the original factors and the changed one.
    assert "HIGH→MEDIUM" in text
    assert "Likelihood:POSSIBLE\u2013Orderscrosstheinternet." in text
    assert "Impact:MAJOR\u2013Achangedordershipstothewrongaddress." in text
    assert "Likelihood:RARE(changed)\u2013Changinganorderneedsthekey." in text
    assert "Residualrisk" in text
    assert analysis.report(creation_date=DATE) == pdf


def test_the_report_shows_a_directly_rated_level_with_a_computed_value() -> None:
    scheme = composed_scheme(
        "acme.points",
        rating=SimpleRating,
        residual=SimpleResidual,
        levels=RiskLevel,
        level="level",
        value=Lookup("level", {level: level.value * 10 for level in RiskLevel}),
    )
    model = custom_model(scheme)
    assessment = Assessment(model)
    assessment.threat(TAMPERING).rate(
        SimpleRating(level=RiskLevel.HIGH.because("Orders can be changed."))
    )
    text = compact(analyze(model, assessment).report(creation_date=DATE))
    assert (
        "RatingschemeFactorValues,lowestfirstLevelNONE,LOW,MEDIUM,HIGH,CRITICAL"
        "Ratingsofthisschemehaveariskvalue." in text
    )
    assert "Rating:HIGH(30):Orderscanbechanged." in text
    assert "Level:HIGH" not in text


def test_the_report_of_a_custom_scheme_shows_values() -> None:
    model = custom_model()
    assessment = Assessment(model)
    assessment.threat(three_rules.flow_tampering, f_order).rate(
        acme_5x5.rating(
            exposure=Exposure.LIKELY.because("The flow is on the internet."),
            safety=Harm.NOTICEABLE.because("A wrong delivery harms nobody."),
            financial=Harm.SERIOUS.because("Changed orders cost refunds."),
        )
    ).treat(
        Mitigate(
            "The client signs every order.",
            controls=[order_signing],
            residual=acme_5x5.residual(
                exposure=Exposure.REMOTE.because("Changing an order needs the key.")
            ),
        )
    )
    text = compact(analyze(model, assessment).report(creation_date=DATE))
    assert "Ratingsofthisschemehaveariskvalue" in text
    assert "MEDIUM(3)→LOW(1)" in text
    assert "Exposure:REMOTE(changed)" in text
    # The level of this scheme is no matrix of two factors, so there is no table.
    assert "Safety:NOTICEABLE" in text


def test_the_report_of_a_residual_without_factors_builds() -> None:
    # An elimination without a residual of its own, in a scheme
    # without a value and in one with a value. Typst only reports errors in the
    # branches that run.
    for scheme_model in (acme_model(), custom_model()):
        assessment = Assessment(scheme_model)
        assessment.threat(REPUDIATION).treat(
            Eliminate("Audit logging is on.", change_reference="ADR-12")
        )
        analysis = analyze(scheme_model, assessment)
        residual = analysis.threat(REPUDIATION).residual
        assert residual is not None and residual.factors == ()
        text = compact(analysis.report(creation_date=DATE))
        assert "Residualrisk" in text
        assert "(changed)" not in text


def test_a_custom_template_reads_the_matrix(tmp_path: Path) -> None:
    # Scenario E2 of chapter 10.
    template = write_template(
        tmp_path / "template",
        '#set document(title: "Mine")\n'
        '#let data = json("data.json")\n'
        '#for row in data.rating_scheme.matrix.cells [#row.join(", ") \\ ]\n'
        "#data.rating_scheme.matrix.row, #data.rating_scheme.matrix.column\n",
    )
    pdf = analyze(*matrix_example()).report(template=template, creation_date=DATE)
    text = text_of(pdf)
    assert "LOW, LOW, MEDIUM, MEDIUM" in text
    assert "MEDIUM, HIGH, CRITICAL, CRITICAL" in text
    assert "likelihood, impact" in text
