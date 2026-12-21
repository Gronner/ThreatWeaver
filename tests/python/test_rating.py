"""Scales, rated values and the simple scheme (chapter 8.6)."""

import dataclasses
from typing import Any, cast

import pytest

from threatweaver import ExternalEntity, ModelError, Profile, Rule
from threatweaver._lower import lower
from threatweaver.model import Model
from threatweaver.profiles import generic
from threatweaver.profiles import simple as simple_profile
from threatweaver.rating import (
    Rated,
    Rating,
    RatingScheme,
    Residual,
    RiskLevel,
    Scale,
    SimpleRating,
    SimpleResidual,
    cvss40,
    simple,
)


def test_risk_level_weights_order_the_levels() -> None:
    assert [(level.name, level.value) for level in RiskLevel] == [
        ("NONE", 0),
        ("LOW", 1),
        ("MEDIUM", 2),
        ("HIGH", 3),
        ("CRITICAL", 4),
    ]
    assert issubclass(RiskLevel, Scale)


def test_because_pairs_a_member_with_its_rationale() -> None:
    rated = RiskLevel.HIGH.because("Reachable from the internet.")
    assert rated == Rated(RiskLevel.HIGH, "Reachable from the internet.")
    assert rated.value is RiskLevel.HIGH
    assert Rated(RiskLevel.LOW).rationale is None


def test_a_rating_has_one_field_per_factor() -> None:
    rating = SimpleRating(level=RiskLevel.HIGH.because("why"))
    assert rating.factors() == {"level": Rated(RiskLevel.HIGH, "why")}
    assert isinstance(rating, Rating)
    with pytest.raises(dataclasses.FrozenInstanceError):
        rating.level = RiskLevel.LOW  # pyright: ignore[reportAttributeAccessIssue]


def test_a_residual_only_has_the_factors_it_gives() -> None:
    assert SimpleRating.residual().factors() == {}
    residual = SimpleRating.residual(level=RiskLevel.LOW)
    assert isinstance(residual, SimpleResidual)
    assert not isinstance(residual, Rating)
    assert residual.factors() == {"level": RiskLevel.LOW}


def test_the_simple_scheme_describes_itself() -> None:
    assert simple.id == "threatweaver.rating.simple"
    assert simple.kind == "composed"
    assert simple.level == "level"
    assert simple.value is None
    assert simple.problems == ()
    assert simple.levels is RiskLevel
    assert simple.factors == {"level": RiskLevel}
    assert simple.rating is SimpleRating
    assert simple.residual is SimpleResidual


def test_the_generic_profile_prescribes_cvss_40() -> None:
    assert generic.profile.rating_scheme is cvss40.scheme
    assert simple_profile.profile.rating_scheme is simple
    assert Profile("bare").rating_scheme is simple


def test_extended_profiles_keep_the_scheme() -> None:
    mine = Rule(id="MINE.rule", target=ExternalEntity, title="Mine")
    extended = generic.profile.extended("mine", mine)
    assert extended.rating_scheme is cvss40.scheme
    assert Profile("other", rating_scheme=simple).extended("x").rating_scheme is simple


def test_the_simple_profile_has_the_rules_of_generic() -> None:
    assert simple_profile.profile.id == "simple"
    assert simple_profile.profile.rules == generic.profile.rules
    assert all(
        left is right
        for left, right in zip(
            simple_profile.profile.rules, generic.profile.rules, strict=True
        )
    )
    assert simple_profile.profile.rating_scheme is simple


class OtherLevel(Scale):
    LOW = 1
    HIGH = 2


class OtherRating(Rating):
    level: OtherLevel


class OtherResidual(Residual[OtherRating]):
    level: OtherLevel | None = None


other_scheme = RatingScheme(
    id="test.other",
    kind="composed",
    level="level",
    levels=OtherLevel,
    factors={"level": OtherLevel},
    rating=OtherRating,
    residual=OtherResidual,
)


def test_a_model_rates_with_its_own_scheme_first() -> None:
    def scheme_of(model: Model[Any]) -> str:
        return lower(model)["rating_scheme"]["id"]

    assert scheme_of(Model("m", "M")) == "threatweaver.rating.simple"
    own = Model("m", "M", rating_scheme=other_scheme)
    assert scheme_of(own) == "test.other"
    profile = Profile("p", rating_scheme=other_scheme)
    assert scheme_of(Model("m", "M", profile=profile)) == "test.other"
    replaced = Model("m", "M", profile=profile, rating_scheme=simple)
    assert scheme_of(replaced) == "threatweaver.rating.simple"


def test_a_rating_scheme_that_is_not_one_is_reported() -> None:
    model = Model("m", "M", rating_scheme=cast("Any", "simple"))
    with pytest.raises(ModelError) as info:
        lower(model)
    assert info.value.problems == ["'simple' is not a rating scheme"]
