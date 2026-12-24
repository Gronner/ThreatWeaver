"""Mistakes in rating schemes and ratings: wrong input is a collected problem,
never a crash, and a validated scheme never drops a rating.
"""

from __future__ import annotations

from enum import Flag
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, cast

import pytest

import three_rules
import two_ratings
from helpers import analysis_problems, lowering_problems
from test_cvss import V31, V40
from threatweaver import (
    Assessment,
    LintConfig,
    Model,
    ModelError,
    Profile,
    RiskLevel,
    SimpleRating,
    analyze,
)
from threatweaver._lower import lower
from threatweaver.rating import (
    Factor,
    Lookup,
    Matrix,
    Max,
    Min,
    Rated,
    Rating,
    Residual,
    Scale,
    SimpleResidual,
    Step,
    Sum,
    Thresholds,
    composed_scheme,
    cvss31,
    cvss40,
    matrix,
)
from webshop import cloud, f_confirm, f_order, internet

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


def shop(**keywords: Any) -> Model[Any]:
    return Model(
        "shop",
        "Web shop",
        profile=three_rules.profile,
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
    assessment.threat(three_rules.flow_tampering, f_order).rate(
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
    found = lowering_problems(Model("m", "M", rating_scheme=scheme))
    assert len(found) == 1, found


def test_a_matrix_factor_that_is_no_scale_is_a_problem() -> None:
    low = RiskLevel.LOW
    scheme = matrix(
        "x",
        likelihood=cast("Any", "Pair"),
        impact=Pair,
        cells=cast("Any", {Pair.FIRST: (low, low), Pair.SECOND: (low, low)}),
    )
    assert lowering_problems(Model("m", "M", rating_scheme=scheme)) == [
        "rating scheme 'x': factor 'likelihood': 'Pair' is not a Scale"
    ]


def test_a_profile_scheme_that_is_no_scheme_is_a_problem() -> None:
    profile = Profile("p", rating_scheme=cast("Any", "simple"))
    found = lowering_problems(Model("m", "M", profile=profile))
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
    assessment.threat(three_rules.flow_tampering, f_order).rate(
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
    found = lowering_problems(Model("m", "M", rating_scheme=scheme))
    assert len(found) == 1, found


class Twin(Scale):
    """The names and weights of `Pair`, but another scale."""

    FIRST = 1
    SECOND = 2


class PairRating(Rating):
    pair: Factor[Pair]
    other: Factor[Pair]


class PairResidual(Residual[PairRating]):
    pair: Factor[Pair] | None = None
    other: Factor[Pair] | None = None


class OtherRating(Rating):
    """The factors of `PairRating`, but another rating class."""

    pair: Factor[Pair]
    other: Factor[Pair]


class OtherResidual(Residual[OtherRating]):
    pair: Factor[Pair] | None = None
    other: Factor[Pair] | None = None


class InheritedOtherResidual(OtherResidual):
    pass


class NamedPairResidual(Residual["PairRating"]):
    pair: Factor[Pair] | None = None
    other: Factor[Pair] | None = None


class NamedOtherResidual(Residual["OtherRating"]):
    pair: Factor[Pair] | None = None
    other: Factor[Pair] | None = None


class OpenResidual(Residual):
    pair: Factor[Pair] | None = None
    other: Factor[Pair] | None = None


class AnyResidual(Residual[Any]):
    pair: Factor[Pair] | None = None
    other: Factor[Pair] | None = None


class ExtendedPairRating(PairRating):
    """The same factors, with a method of its own."""


def residual_model(
    residual: type[Residual[Any]], rating: type[Rating] = PairRating
) -> Model[Any]:
    scheme = composed_scheme(
        "x",
        rating=rating,
        residual=residual,
        levels=RiskLevel,
        level=Lookup(Max("pair", "other"), RIGHT_TABLE),
    )
    return Model("m", "M", rating_scheme=scheme)


@pytest.mark.parametrize(
    "residual", [OtherResidual, InheritedOtherResidual, NamedOtherResidual]
)
def test_the_residual_of_another_rating_class_is_a_problem(
    residual: type[Residual[Any]],
) -> None:
    assert lowering_problems(residual_model(residual)) == [
        f"rating scheme 'x': {residual.__name__} is a residual of OtherRating, not of"
        " PairRating"
    ]


@pytest.mark.parametrize(
    ("residual", "rating"),
    [
        (PairResidual, PairRating),
        (NamedPairResidual, PairRating),
        (OpenResidual, PairRating),
        (AnyResidual, PairRating),
        (PairResidual, ExtendedPairRating),
    ],
)
def test_a_residual_that_fits_its_rating_class_is_accepted(
    residual: type[Residual[Any]], rating: type[Rating]
) -> None:
    analyze(residual_model(residual, rating))


LOW, HIGH = RiskLevel.LOW, RiskLevel.HIGH
RIGHT_TABLE: dict[Scale, Scale] = {Pair.FIRST: LOW, Pair.SECOND: HIGH}
WRONG_TABLE: dict[Scale, Scale] = {Twin.FIRST: LOW, Twin.SECOND: HIGH}
TO_TWIN: dict[Scale, Scale] = {Pair.FIRST: Twin.FIRST, Pair.SECOND: Twin.SECOND}


def pair_model(level: Step) -> Model[Any]:
    # The value uses every factor, so `level` can be any step.
    scheme = composed_scheme(
        "x",
        rating=PairRating,
        residual=PairResidual,
        levels=RiskLevel,
        level=level,
        value=Sum("pair", "other"),
    )
    return Model("m", "M", rating_scheme=scheme)


def foreign(kind: str, *names: str, scale: str = "Pair", twin: str = "Twin") -> object:
    return [
        f"rating scheme 'x', level: the {kind} {twin}.{name} is not a member of"
        f" {scale}, the scale of the step"
        for name in names
    ]


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        (Lookup("pair", WRONG_TABLE), foreign("key", "FIRST", "SECOND")),
        (
            Lookup("pair", {Twin.FIRST: LOW, Pair.SECOND: HIGH}),
            foreign("key", "FIRST"),
        ),
        (
            Lookup("pair", {Twin.FIRST: LOW, **RIGHT_TABLE}),
            foreign("key", "FIRST"),
        ),
        (
            Matrix("pair", "other", {Twin.FIRST: (LOW, LOW), Pair.SECOND: (LOW, HIGH)}),
            foreign("row", "FIRST"),
        ),
        (Lookup(Max("pair", "other"), WRONG_TABLE), foreign("key", "FIRST", "SECOND")),
        (
            Lookup(Lookup("pair", TO_TWIN), RIGHT_TABLE),
            foreign("key", "FIRST", "SECOND", scale="Twin", twin="Pair"),
        ),
        (
            Lookup(
                Matrix(
                    "pair",
                    "other",
                    {
                        Pair.FIRST: (Twin.FIRST, Twin.FIRST),
                        Pair.SECOND: (Twin.FIRST, Twin.SECOND),
                    },
                ),
                RIGHT_TABLE,
            ),
            foreign("key", "FIRST", "SECOND", scale="Twin", twin="Pair"),
        ),
        (
            Lookup(
                Thresholds("pair", below=Twin.FIRST, at_least={2: Twin.SECOND}),
                RIGHT_TABLE,
            ),
            foreign("key", "FIRST", "SECOND", scale="Twin", twin="Pair"),
        ),
    ],
)
def test_the_keys_of_a_table_are_members_of_the_scale_of_its_step(
    level: Step, expected: object
) -> None:
    assert lowering_problems(pair_model(level)) == expected


@pytest.mark.parametrize(
    "level",
    [
        Lookup("pair", RIGHT_TABLE),
        Lookup(Min("pair", "other"), RIGHT_TABLE),
        Lookup(Lookup("pair", TO_TWIN), WRONG_TABLE),
        Matrix("pair", "other", {Pair.FIRST: (LOW, LOW), Pair.SECOND: (LOW, HIGH)}),
    ],
)
def test_a_table_with_the_right_keys_is_accepted(level: Step) -> None:
    analyze(pair_model(level))


def test_a_table_over_a_number_is_left_to_the_core() -> None:
    assert analysis_problems(pair_model(Lookup(Sum("pair"), WRONG_TABLE))) == [
        "rating scheme 'x', level: 'lookup' needs a member as its argument, got a"
        " number"
    ]


# The names of two classes in `two_ratings`, the other way round.
FirstRating = two_ratings.SecondRating
SecondRating = two_ratings.FirstRating


class InheritedFirst(two_ratings.NamedFirst):
    pass


class InheritedSecond(two_ratings.NamedSecond):
    pass


class QualifiedFirst(Residual["two_ratings.FirstRating"]):
    amount: Factor[two_ratings.Amount] | None = None


class QualifiedSecond(Residual["two_ratings.SecondRating"]):
    amount: Factor[two_ratings.Amount] | None = None


class GenericResidual[X, R: Rating](Residual[R]):
    amount: Factor[two_ratings.Amount] | None = None


class HalfBound[R: Rating](GenericResidual[int, R]):
    pass


class BoundFirst(GenericResidual[two_ratings.SecondRating, two_ratings.FirstRating]):
    pass


class BoundSecond(GenericResidual[two_ratings.FirstRating, two_ratings.SecondRating]):
    pass


class LaterFirst(HalfBound["two_ratings.FirstRating"]):
    pass


class LaterSecond(HalfBound["two_ratings.SecondRating"]):
    pass


class UnhashableArgument(GenericResidual[Annotated[int, []], two_ratings.FirstRating]):
    pass


class BelowUnhashableArgument(UnhashableArgument):
    pass


class UnknownName(Residual["NoSuchRating"]):  # pyright: ignore
    amount: Factor[two_ratings.Amount] | None = None


def amount_model(residual: type[Residual[Any]]) -> Model[Any]:
    scheme = composed_scheme(
        "x",
        rating=two_ratings.FirstRating,
        residual=residual,
        levels=two_ratings.Amount,
        level="amount",
    )
    return Model("m", "M", rating_scheme=scheme)


@pytest.mark.parametrize(
    "residual",
    [
        two_ratings.NamedFirst,
        InheritedFirst,
        QualifiedFirst,
        BoundFirst,
        LaterFirst,
        BelowUnhashableArgument,
        # Nothing says which rating class these belong to.
        GenericResidual,
        UnknownName,
    ],
)
def test_the_rating_class_of_a_residual_is_found_where_it_is_named(
    residual: type[Residual[Any]],
) -> None:
    analyze(amount_model(residual))


@pytest.mark.parametrize(
    "residual",
    [
        two_ratings.NamedSecond,
        InheritedSecond,
        QualifiedSecond,
        BoundSecond,
        LaterSecond,
    ],
)
def test_another_rating_class_is_found_where_it_is_named(
    residual: type[Residual[Any]],
) -> None:
    assert lowering_problems(amount_model(residual)) == [
        f"rating scheme 'x': {residual.__name__} is a residual of SecondRating, not of"
        " FirstRating"
    ]


calls: list[str] = []


def second_rating() -> type[Rating]:
    calls.append("called")
    return two_ratings.SecondRating


class CallingResidual(Residual["second_rating()"]):
    amount: Factor[two_ratings.Amount] | None = None


def test_a_name_in_quotes_is_never_run() -> None:
    analyze(amount_model(CallingResidual))
    assert calls == []


class TypedRating(Rating):
    """A rating class with a constant of a type that only type checkers know."""

    if TYPE_CHECKING:
        from collections import OrderedDict

    names: ClassVar[OrderedDict[str, str]]
    pair: Factor[Pair]


class TypedResidual(Residual[TypedRating]):
    if TYPE_CHECKING:
        from collections import OrderedDict

    names: ClassVar[OrderedDict[str, str]]
    pair: Factor[Pair] | None = None


def test_the_type_of_a_constant_of_a_rating_class_is_not_resolved() -> None:
    scheme = composed_scheme(
        "x",
        rating=TypedRating,
        residual=TypedResidual,
        levels=Pair,
        level="pair",
    )
    analyze(Model("m", "M", rating_scheme=scheme))


class OwnLookup(Lookup):
    """A step of the user that only adds a name."""


class OwnMax(Max):
    pass


def test_a_subclass_of_a_step_is_that_step() -> None:
    analyze(pair_model(OwnLookup(OwnMax("pair", "other"), RIGHT_TABLE)))
    assert lowering_problems(pair_model(OwnLookup("pair", WRONG_TABLE))) == foreign(
        "key", "FIRST", "SECOND"
    )


def test_a_subclass_of_a_step_can_be_nested_too_deeply() -> None:
    step: Step = OwnLookup("pair", RIGHT_TABLE)
    same: dict[Scale, Scale] = {level: level for level in RiskLevel}
    for _ in range(122):
        step = OwnLookup(step, same)
    assert lowering_problems(pair_model(step)) == [
        "rating scheme 'x', level: the steps are nested too deeply, simplify them"
    ]


class Tags(Scale, Flag):
    A = 1
    B = 2


class TagsRating(Rating):
    tags: Factor[Tags]


class TagsResidual(Residual[TagsRating]):
    tags: Factor[Tags] | None = None


class NamedTags(Scale, Flag):
    NONE = 0
    A = 1
    B = 2
    ALL = 3
    BOTH = 3  # another name of `ALL`, not a member of its own


@pytest.mark.parametrize("likelihood", [NamedTags, Pair])
def test_a_matrix_has_rows_and_cells_for_the_named_flags(
    likelihood: type[Scale],
) -> None:
    rows: list[Scale] = [
        likelihood[name]
        for name in (
            ("NONE", "A", "B", "ALL")
            if likelihood is NamedTags
            else ("FIRST", "SECOND")
        )
    ]
    scheme = matrix(
        "x",
        likelihood=likelihood,
        impact=NamedTags,
        cells={row: (LOW, LOW, LOW, HIGH) for row in rows},
    )
    model = shop(rating_scheme=scheme)
    assessment = Assessment(model)
    assessment.threat(three_rules.flow_tampering, f_order).rate(
        scheme.rating(likelihood=rows[-1], impact=NamedTags.ALL)
    )
    rating = analyze(model, assessment).threat(TAMPERING).rating
    assert rating is not None
    assert rating.level is HIGH


def test_a_matrix_misses_the_row_and_the_cells_of_a_named_flag() -> None:
    scheme = matrix(
        "x",
        likelihood=NamedTags,
        impact=NamedTags,
        cells={
            NamedTags.A: (LOW, LOW),
            NamedTags.B: (LOW, LOW, LOW, LOW),
            NamedTags.ALL: (LOW, LOW, LOW, LOW),
        },
    )
    assert lowering_problems(Model("m", "M", rating_scheme=scheme)) == [
        "rating scheme 'x': the row of NamedTags.A has 2 cells, NamedTags has 4"
        " members",
        "rating scheme 'x': the row of NamedTags.NONE is missing",
    ]


def test_a_threshold_without_a_name_is_a_problem() -> None:
    scheme = composed_scheme(
        "x", rating=TagsRating, residual=TagsResidual, levels=Tags, level="tags"
    )
    lints = LintConfig(untreated_risk_above=Tags(0))
    model = Model("m", "M", rating_scheme=scheme, lints=lints)
    assert lowering_problems(model) == [
        "lint 'untreated-risk-above': <Tags: 0> is not a named member of Tags"
    ]
    profile = Profile("p", rules=[], lints=lints)
    assert lowering_problems(Model("m", "M", profile=profile)) == [
        "profile 'p': untreated_risk_above <Tags: 0> is not on the level scale"
        " RiskLevel of its scheme 'threatweaver.rating.simple'",
        "lint 'untreated-risk-above': <Tags: 0> is not a named member of Tags",
    ]


def test_the_base_classes_have_no_factors() -> None:
    def problems(rating: type[Rating], residual: type[Residual[Any]]) -> list[str]:
        scheme = composed_scheme(
            "x", rating=rating, residual=residual, levels=RiskLevel, level=Sum("pair")
        )
        return list(scheme.problems)

    assert problems(Rating, PairResidual) == [
        "rating scheme 'x': Rating has no factors, use a subclass of it"
    ]
    assert problems(PairRating, Residual) == [
        "rating scheme 'x': Residual has no factors, use a subclass of it"
    ]


def test_a_table_key_without_a_name_is_a_problem() -> None:
    table: dict[Scale, Scale] = {
        Tags.A: LOW,
        Tags.B: HIGH,
        Tags(0): LOW,
        Tags.A | Tags.B: HIGH,
    }
    scheme = composed_scheme(
        "x",
        rating=TagsRating,
        residual=TagsResidual,
        levels=RiskLevel,
        level=Lookup("tags", table),
    )
    assert lowering_problems(Model("m", "M", rating_scheme=scheme)) == [
        "rating scheme 'x', level: <Tags: 0> is not a named member of Tags",
        "rating scheme 'x', level: <Tags.A|B: 3> is not a named member of Tags",
    ]


class NumberScale(int, Scale):
    """A scale whose members are also numbers."""

    LOW = 1
    HIGH = 2


def test_members_that_are_also_numbers_are_the_levels_of_a_scheme() -> None:
    table: Any = {
        RiskLevel.NONE: NumberScale.LOW,
        RiskLevel.LOW: NumberScale.LOW,
        RiskLevel.MEDIUM: NumberScale.HIGH,
        RiskLevel.HIGH: NumberScale.HIGH,
        RiskLevel.CRITICAL: NumberScale.HIGH,
    }
    scheme = composed_scheme(
        "x",
        rating=SimpleRating,
        residual=SimpleResidual,
        levels=NumberScale,
        level=Lookup("level", table),
    )
    model = shop(rating_scheme=scheme)
    assessment = Assessment(model)
    assessment.threat(three_rules.flow_tampering, f_order).rate(
        SimpleRating(level=RiskLevel.HIGH)
    )
    rating = analyze(model, assessment).threat(TAMPERING).rating
    assert rating is not None
    assert rating.level is NumberScale.HIGH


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
