"""Scales, rated values and the simple scheme (chapter 8.6)."""

import dataclasses

import pytest

from threatweaver import Profile
from threatweaver.profiles import generic
from threatweaver.rating import (
    Rated,
    Rating,
    RiskLevel,
    Scale,
    SimpleRating,
    SimpleResidual,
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
    assert simple.kind == "simple"
    assert simple.levels is RiskLevel
    assert simple.factors == {"level": RiskLevel}
    assert simple.rating is SimpleRating
    assert simple.residual is SimpleResidual


def test_the_generic_profile_prescribes_the_simple_scheme() -> None:
    assert generic.profile.rating_scheme is simple
    assert Profile("bare").rating_scheme is None


def test_extended_profiles_keep_the_scheme() -> None:
    extended = generic.profile.extended("mine", generic.spoofing)
    assert extended.rating_scheme is simple
    assert Profile("other", rating_scheme=simple).extended("x").rating_scheme is simple
