"""Review findings of the rating schemes: wrong input is a
collected problem, never a crash (AGENTS.md), and a validated scheme never
drops a rating.
"""

from __future__ import annotations

from typing import Any, cast

import pytest

from m0_web_shop import cloud, f_confirm, f_order, internet
from test_cvss import V31, V40
from threatweaver import (
    Assessment,
    Model,
    ModelError,
    Profile,
    RiskLevel,
    SimpleRating,
    analyze,
)
from threatweaver._lower import lower
from threatweaver.profiles import generic, simple
from threatweaver.rating import (
    Factor,
    Lookup,
    Matrix,
    Rated,
    Rating,
    Residual,
    Scale,
    SimpleResidual,
    Sum,
    Thresholds,
    composed_scheme,
    cvss31,
    cvss40,
    matrix,
)

TAMPERING = "STRIDE.T.flow-tampering@f-order"


class Big(Scale):
    MAX = 2**63 - 1


class One(Scale):
    ONE = 1


class Minus(Scale):
    MINUS = -1


class SumRating(Rating):
    big: Factor[Big]
    one: Factor[One]
    minus: Factor[Minus]


class SumResidual(Residual[SumRating]):
    big: Factor[Big] | None = None
    one: Factor[One] | None = None
    minus: Factor[Minus] | None = None


class Pair(Scale):
    FIRST = 1
    SECOND = 2


def problems_of(
    model: Model[Any], assessment: Assessment[Any] | None = None
) -> list[str]:
    with pytest.raises(ModelError) as info:
        lower(model, assessment)
    return info.value.problems


def shop(**keywords: Any) -> Model[Any]:
    return Model(
        "shop",
        "Web shop",
        profile=simple.profile,
        flows=[f_order, f_confirm],
        boundaries=[internet, cloud],
        **keywords,
    )


def test_a_validated_sum_never_drops_the_rating() -> None:
    total = Sum("big", "one", "minus")
    scheme = composed_scheme(
        "test.sum",
        rating=SumRating,
        residual=SumResidual,
        levels=RiskLevel,
        level=Thresholds(total, below=RiskLevel.NONE, at_least={1: RiskLevel.LOW}),
        value=total,
    )
    model = shop(rating_scheme=scheme)
    assessment = Assessment(model)
    assessment.threat(generic.flow_tampering, f_order).rate(
        scheme.rating(big=Big.MAX, one=One.ONE, minus=Minus.MINUS)
    )
    threat = next(
        threat
        for threat in analyze(model, assessment).threats
        if threat.id == TAMPERING
    )
    assert threat.rating is not None
    assert str(threat.rating.value) == str(2**63 - 1)


def test_matrix_cells_that_are_no_mapping_are_a_problem() -> None:
    with pytest.raises(ModelError):
        lower(
            Model(
                "m",
                "M",
                rating_scheme=matrix(
                    "x", likelihood=Pair, impact=Pair, cells=cast("Any", [1])
                ),
            )
        )


def test_a_matrix_row_that_is_no_sequence_is_a_problem() -> None:
    with pytest.raises(ModelError):
        lower(
            Model(
                "m",
                "M",
                rating_scheme=matrix(
                    "x",
                    likelihood=Pair,
                    impact=Pair,
                    cells=cast("Any", {Pair.FIRST: 5, Pair.SECOND: 5}),
                ),
            )
        )


def test_a_matrix_row_that_is_a_string_is_reported_once() -> None:
    low = RiskLevel.LOW
    scheme = matrix(
        "x",
        likelihood=Pair,
        impact=Pair,
        cells=cast("Any", {Pair.FIRST: "ab", Pair.SECOND: (low, low)}),
    )
    found = problems_of(Model("m", "M", rating_scheme=scheme))
    assert len(found) == 1, found


def test_a_matrix_factor_that_is_no_scale_is_a_problem() -> None:
    low = RiskLevel.LOW
    scheme = matrix(
        "x",
        likelihood=cast("Any", "Pair"),
        impact=Pair,
        cells=cast("Any", {Pair.FIRST: (low, low), Pair.SECOND: (low, low)}),
    )
    assert problems_of(Model("m", "M", rating_scheme=scheme)) == [
        "rating scheme 'x': factor 'likelihood': 'Pair' is not a Scale"
    ]


def test_a_profile_scheme_that_is_no_scheme_is_a_problem() -> None:
    profile = Profile("p", rating_scheme=cast("Any", "simple"))
    found = problems_of(Model("m", "M", profile=profile))
    assert len(found) == 1, found
    assert found[0].startswith("profile 'p': "), found


def test_a_matrix_step_row_that_is_no_sequence_is_a_problem() -> None:
    scheme = composed_scheme(
        "x",
        rating=SimpleRating,
        residual=SimpleResidual,
        levels=RiskLevel,
        level="level",
        value=Matrix("level", "level", cells=cast("Any", {RiskLevel.LOW: 3})),
    )
    with pytest.raises(ModelError):
        lower(Model("m", "M", rating_scheme=scheme))


def test_a_rationale_that_is_no_string_names_the_entry() -> None:
    model = shop()
    assessment = Assessment(model)
    assessment.threat(generic.flow_tampering, f_order).rate(
        SimpleRating(level=Rated(RiskLevel.HIGH, cast("Any", 5)))
    )
    with pytest.raises(ModelError) as info:
        analyze(model, assessment)
    found = info.value.problems
    assert not any(problem.startswith("invalid IR") for problem in found), found


def test_a_scheme_id_that_is_no_string_is_a_problem() -> None:
    scheme = composed_scheme(
        cast("Any", 5),
        rating=SimpleRating,
        residual=SimpleResidual,
        levels=RiskLevel,
        level="level",
    )
    with pytest.raises(ModelError) as info:
        analyze(Model("m", "M", rating_scheme=scheme))
    assert not any(
        problem.startswith("invalid IR") for problem in info.value.problems
    ), info.value.problems


def test_a_repeated_wrong_lookup_value_is_reported_once() -> None:
    scheme = composed_scheme(
        "x",
        rating=SimpleRating,
        residual=SimpleResidual,
        levels=RiskLevel,
        level="level",
        value=Lookup("level", cast("Any", {member: 1.5 for member in RiskLevel})),
    )
    found = problems_of(Model("m", "M", rating_scheme=scheme))
    assert len(found) == 1, found


# -- vector strings ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("rating", "vector", "metric"),
    [
        (cvss40.Cvss40Rating, V40.vector + "/E:X/E:X", "E"),
        (cvss31.Cvss31Rating, V31.vector + "/MS:X/MS:X", "MS"),
    ],
    ids=["cvss40", "cvss31"],
)
def test_a_metric_of_another_group_given_twice_is_a_problem(
    rating: Any, vector: str, metric: str
) -> None:
    with pytest.raises(ModelError) as info:
        rating.from_vector(vector)
    assert f"metric '{metric}' is given twice" in info.value.problems[0]


def test_rationales_that_are_no_mapping_are_a_problem() -> None:
    with pytest.raises(ModelError):
        cvss40.Cvss40Rating.from_vector(V40.vector, rationales=cast("Any", "AV"))
    with pytest.raises(ModelError):
        cvss40.Cvss40Rating.residual_from_vector("PR:H", rationales=cast("Any", ["PR"]))


def test_a_rationale_for_a_metric_with_a_wrong_value_is_no_second_problem() -> None:
    with pytest.raises(ModelError) as info:
        cvss40.Cvss40Rating.from_vector(
            V40.vector.replace("AV:N", "AV:Q"), rationales={"AV": "Remote."}
        )
    assert info.value.problems == ["CVSS:4.0 vector: unknown value 'Q' of metric 'AV'"]


def test_the_order_of_a_v40_vector_is_reported_with_its_other_problems() -> None:
    with pytest.raises(ModelError) as info:
        cvss40.Cvss40Rating.from_vector(
            V40.vector.replace("AV:N/AC:L", "AC:L/AV:N") + "/E:A"
        )
    assert info.value.problems == [
        "CVSS:4.0 vector: metric 'E' isn't supported, only Base metrics are",
        "CVSS:4.0 vector: the metrics must come in the order AV, AC, AT, PR, UI, VC,"
        " VI, VA, SC, SI, SA",
    ]
