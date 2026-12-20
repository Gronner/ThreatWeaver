"""Rating scales, rated factor values and the rating schemes (chapter 8.6).

A scale is an `enum.Enum` whose member values are integer weights. A rating
class has one field per factor of its scheme. The core computes the risk level
and the residual risk from the factors, so nothing is calculated here.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, fields
from enum import Enum
from typing import Any, Generic, Self, dataclass_transform

from typing_extensions import TypeVar

__all__ = [
    "Factor",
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

type Factor[S: Scale] = S | Rated[S]
"""A factor value: a member of the scale, or the member with its rationale."""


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


@dataclass_transform(frozen_default=True, kw_only_default=True)
class Rating:
    """Base of the rating classes. A scheme's class has one field per factor.

    Subclasses become frozen, keyword-only dataclasses.
    """

    def __init_subclass__(cls, **options: Any) -> None:
        super().__init_subclass__(**options)
        dataclass(frozen=True, kw_only=True)(cls)

    def factors(self) -> dict[str, object]:
        """The factor values by name."""
        return {item.name: getattr(self, item.name) for item in fields(self)}  # pyright: ignore[reportArgumentType]


RatingT = TypeVar("RatingT", bound=Rating, default=Any)
"""The rating class of a scheme. Invariant, so a scheme can't be mixed up."""


@dataclass_transform(frozen_default=True, kw_only_default=True)
class Residual(Generic[RatingT]):
    """Base of the residual classes: the factors a treatment changes.

    `RatingT` is the rating class it modifies. A residual is not a rating, so
    `rate()` rejects it. Subclasses become frozen, keyword-only dataclasses.
    """

    def __init_subclass__(cls, **options: Any) -> None:
        super().__init_subclass__(**options)
        dataclass(frozen=True, kw_only=True)(cls)

    def factors(self) -> dict[str, object]:
        """The factor values by name, without the ones that aren't given."""
        return {
            item.name: value
            for item in fields(self)  # pyright: ignore[reportArgumentType]
            if (value := getattr(self, item.name)) is not None
        }


class SimpleRating(Rating):
    """A rating of the simple scheme: the risk level is the only factor."""

    level: Factor[RiskLevel]

    @classmethod
    def residual(cls, *, level: Factor[RiskLevel] | None = None) -> SimpleResidual:
        """The residual: the factors that change, the others keep their value."""
        return SimpleResidual(level=level)


class SimpleResidual(Residual[SimpleRating]):
    """The residual of the simple scheme."""

    level: Factor[RiskLevel] | None = None


SchemeRatingT = TypeVar("SchemeRatingT", bound=Rating)
"""For the overloads of `Model` and `Profile`, which pick the type parameter."""

ResidualT = TypeVar("ResidualT", bound=Residual[Any], default=Any)
"""The residual class of a scheme."""


@dataclass(frozen=True, slots=True)
class RatingScheme(Generic[RatingT, ResidualT]):
    """What the front end knows about a scheme. The core does the arithmetic."""

    id: str
    kind: str
    levels: type[Scale]
    """The scale of the risk level."""
    factors: Mapping[str, type[Scale]]
    """The scale of each factor."""
    rating: type[RatingT]
    residual: type[ResidualT]


simple = RatingScheme(
    id="threatweaver.rating.simple",
    kind="simple",
    levels=RiskLevel,
    factors={"level": RiskLevel},
    rating=SimpleRating,
    residual=SimpleResidual,
)
