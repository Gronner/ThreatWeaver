"""Rating scales, rated factor values and the rating schemes (chapter 8.6).

A scale is an `enum.Enum` whose member values are integer weights. A rating
class has one field per factor of its scheme. The core computes the risk level
and the residual risk from the factors, so nothing is calculated here.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, fields
from enum import Enum
from typing import Self

__all__ = [
    "Rated",
    "Rating",
    "RatingScheme",
    "Residual",
    "RiskLevel",
    "Scale",
    "SimpleRating",
    "SimpleResidual",
    "simple",
]


class Scale(Enum):
    """Base of factor scales. The member values are integer weights.

    Lowering checks that the values are integers. Members are ordered by their
    weights, as enum values are in rule conditions.
    """

    def because(self, rationale: str) -> Rated[Self]:
        """This member together with the reason for choosing it."""
        return Rated(self, rationale)


@dataclass(frozen=True, slots=True)
class Rated[S: Scale]:
    """A factor value with its rationale (ADR-0024)."""

    value: S
    rationale: str | None = None


class RiskLevel(Scale):
    """The level scale of the simple scheme. The lowest member is `NONE`."""

    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True, slots=True, kw_only=True)
class Rating:
    """Base of the rating classes. A scheme's class has one field per factor."""

    def factors(self) -> dict[str, object]:
        """The factor values by name."""
        return {item.name: getattr(self, item.name) for item in fields(self)}


@dataclass(frozen=True, slots=True, kw_only=True)
class Residual:
    """Base of the residual classes: the factors a treatment changes.

    A residual is not a rating, so `rate()` rejects it.
    """

    def factors(self) -> dict[str, object]:
        """The factor values by name, without the ones that aren't given."""
        return {
            item.name: value
            for item in fields(self)
            if (value := getattr(self, item.name)) is not None
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class SimpleResidual(Residual):
    """The residual of the simple scheme."""

    level: RiskLevel | Rated[RiskLevel] | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class SimpleRating(Rating):
    """A rating of the simple scheme: the risk level is the only factor."""

    level: RiskLevel | Rated[RiskLevel]

    @classmethod
    def residual(
        cls, *, level: RiskLevel | Rated[RiskLevel] | None = None
    ) -> SimpleResidual:
        """The residual: the factors that change, the others keep their value."""
        return SimpleResidual(level=level)


@dataclass(frozen=True, slots=True)
class RatingScheme:
    """What the front end knows about a scheme. The core does the arithmetic."""

    id: str
    kind: str
    levels: type[Scale]
    """The scale of the risk level."""
    factors: Mapping[str, type[Scale]]
    """The scale of each factor."""
    rating: type[Rating]
    residual: type[Residual]


simple = RatingScheme(
    id="threatweaver.rating.simple",
    kind="simple",
    levels=RiskLevel,
    factors={"level": RiskLevel},
    rating=SimpleRating,
    residual=SimpleResidual,
)
