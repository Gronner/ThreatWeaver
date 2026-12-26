"""Scales, ratings and rating schemes.

A scheme computes the risk level from the factors of a rating. A scale has the values
of a factor, and a rating class has one field for each factor.
"""

# The core computes the risk level, the risk value and the residual risk from the
# factors, so nothing is calculated here. A scheme written in the combination
# vocabulary (`Sum`, `Max`, `Min`, `Lookup`, `Matrix`, `Thresholds`) is only
# described here and evaluated in the core. The simple scheme and the matrix are
# written in it.

from __future__ import annotations

import types
import typing
from collections.abc import Mapping, Sequence
from dataclasses import MISSING, dataclass, fields
from enum import Enum
from typing import Any, Generic, Self, cast, dataclass_transform

from typing_extensions import TypeVar

from threatweaver._annotations import look_up, module_names
from threatweaver._fields import id_text, shown

__all__ = [
    "Factor",
    "Lookup",
    "Matrix",
    "MatrixRating",
    "MatrixResidual",
    "Max",
    "Min",
    "Rated",
    "Rating",
    "RatingScheme",
    "Residual",
    "RiskLevel",
    "Scale",
    "SimpleRating",
    "SimpleResidual",
    "Step",
    "Sum",
    "Thresholds",
    "composed_scheme",
    "matrix",
    "simple",
]

type Factor[S: Scale] = S | Rated[S]
"""The value of a factor: a member of the scale `S`, or a `Rated` one with a rationale.

The fields of a rating class have this type, e.g. `Factor[RiskLevel]`.
"""


class Scale(Enum):
    """Base class of the scales of factors and risk levels.

    A scale is an enum with integers as values. They are the weights that the steps of
    a scheme compute with, and they give the order of the members.

    >>> from threatweaver import Scale
    >>> class Likelihood(Scale):
    ...     RARE = 1
    ...     LIKELY = 2

    `analyze` reports a value that isn't an integer.
    """

    def because(self, rationale: str) -> Rated[Self]:
        """This member with the reason for choosing it, as the value of a factor."""
        return Rated(self, rationale)


@dataclass(frozen=True, slots=True)
class Rated[S: Scale]:
    """The value of a factor with a rationale. `Scale.because` creates it."""

    value: S
    """The member of the scale."""
    rationale: str | None = None
    """The reason for choosing it."""


class RiskLevel(Scale):
    """The risk levels of the simple scheme and of CVSS, and by default of a
    `matrix`."""

    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass_transform(frozen_default=True, kw_only_default=True)
class Rating:
    """Base class of the ratings. A scheme has a subclass with a field for each factor.

    A subclass becomes a frozen dataclass whose arguments are keywords.
    `composed_scheme` shows one.
    """

    def __init_subclass__(cls, **options: Any) -> None:
        super().__init_subclass__(**options)
        dataclass(frozen=True, kw_only=True)(cls)

    def factors(self) -> dict[str, object]:
        """The values by the names of the factors, as they were given."""
        return {item.name: getattr(self, item.name) for item in fields(self)}  # pyright: ignore[reportArgumentType]


RatingT = TypeVar("RatingT", bound=Rating, default=Any)
"""The rating class of a scheme. Invariant, so a scheme can't be mixed up."""


@dataclass_transform(frozen_default=True, kw_only_default=True)
class Residual(Generic[RatingT]):
    """Base class of the residuals. A residual has new values for factors of a rating.
    The factors that it doesn't give stay as they were rated.

    `RatingT` is the rating class that it belongs to. A subclass has the same fields as
    that class, all optional. It becomes a frozen dataclass whose arguments are
    keywords. `composed_scheme` shows one.
    """

    def __init_subclass__(cls, **options: Any) -> None:
        super().__init_subclass__(**options)
        dataclass(frozen=True, kw_only=True)(cls)

    def factors(self) -> dict[str, object]:
        """The values by the names of the factors, without the factors that aren't
        given. A value can be the same as in the rating."""
        return {
            item.name: value
            for item in fields(self)  # pyright: ignore[reportArgumentType]
            if (value := getattr(self, item.name)) is not None
        }


class SimpleRating(Rating):
    """A rating of the simple scheme. The risk level is its only factor."""

    level: Factor[RiskLevel]

    @classmethod
    def residual(cls, *, level: Factor[RiskLevel] | None = None) -> SimpleResidual:
        """A residual for a treatment. Without `level`, the risk level stays."""
        return SimpleResidual(level=level)


class SimpleResidual(Residual[SimpleRating]):
    """A residual of the simple scheme, as `SimpleRating.residual` creates it."""

    level: Factor[RiskLevel] | None = None


SchemeRatingT = TypeVar("SchemeRatingT", bound=Rating)
"""For the overloads of `Model` and `Profile`, which pick the type parameter."""

ResidualT = TypeVar("ResidualT", bound=Residual[Any], default=Any)
"""The residual class of a scheme."""


# --------------------------------------------------------------------------
# The combination vocabulary
# --------------------------------------------------------------------------

type Result = int | Scale
"""What a table cell or a bound gives: a number or a member of a scale."""

type Step = str | Sum | Max | Min | Lookup | Matrix | Thresholds
"""A step of a `composed_scheme`: the name of a factor or a combination of steps."""


@dataclass(frozen=True, slots=True, init=False)
class Sum:
    """A step that gives the sum of its steps.

    A member of a scale counts with its value.
    """

    args: tuple[Step, ...]

    def __init__(self, *args: Step) -> None:
        object.__setattr__(self, "args", tuple(args))


@dataclass(frozen=True, slots=True, init=False)
class Max:
    """A step that gives the highest value of its steps.

    It is a member if all of them give members of the same scale, else a number.
    """

    args: tuple[Step, ...]

    def __init__(self, *args: Step) -> None:
        object.__setattr__(self, "args", tuple(args))


@dataclass(frozen=True, slots=True, init=False)
class Min:
    """A step that gives the lowest value of its steps.

    It is a member if all of them give members of the same scale, else a number.
    """

    args: tuple[Step, ...]

    def __init__(self, *args: Step) -> None:
        object.__setattr__(self, "args", tuple(args))


@dataclass(frozen=True, slots=True)
class Lookup:
    """A step that gives a value for each member of a scale."""

    step: Step
    """The step that gives the member."""
    table: Mapping[Scale, Result]
    """The value for each member of its scale."""


@dataclass(frozen=True, slots=True)
class Matrix:
    """A step that looks up a value in a table with two scales."""

    row: Step
    """The step that gives the row."""
    column: Step
    """The step that gives the column."""
    cells: Mapping[Scale, Sequence[Result]]
    """A row for each member of the scale of `row`. A row has a cell for each member of
    the scale of `column`, the lowest first."""


@dataclass(frozen=True, slots=True)
class Thresholds:
    """A step that turns a number into a member of a scale."""

    step: Step
    """The step that gives the number."""
    below: Result
    """The member for a number below all bounds."""
    at_least: Mapping[int, Result]
    """The member from each bound on, the lowest bound first. A number that is equal to
    a bound belongs to it."""


# --------------------------------------------------------------------------
# Schemes
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RatingScheme(Generic[RatingT, ResidualT]):
    """A rating scheme. `matrix` and `composed_scheme` create one.

    `simple` and the CVSS schemes exist already. The type parameters are the rating
    class and the residual class.
    """

    id: str
    """The ID, which messages and reports show."""
    kind: str
    levels: type[Scale]
    """The scale of the risk level."""
    factors: Mapping[str, type[Scale]]
    """The scale of each factor by its name."""
    rating: type[RatingT]
    """The rating class. Call it to rate a threat: `scheme.rating(...)`."""
    residual: type[ResidualT]
    """The residual class. Call it for a treatment: `scheme.residual(...)`."""
    level: Step | None = None
    """The step that gives the risk level. `None` for CVSS."""
    value: Step | None = None
    """The step that gives the risk value. `None` for CVSS and if there is no such
    value."""
    problems: tuple[str, ...] = ()
    """What is wrong with the scheme, reported when a model is lowered."""


simple = RatingScheme(
    id="threatweaver.rating.simple",
    kind="composed",
    levels=RiskLevel,
    factors={"level": RiskLevel},
    rating=SimpleRating,
    residual=SimpleResidual,
    level="level",
)
"""The simple scheme. Its only factor is the risk level, a `RiskLevel`. Its ratings are
`SimpleRating`."""


class MatrixRating[L: Scale, I: Scale](Rating):
    """A rating of a `matrix`. Create it with `scheme.rating(...)`.

    `L` is the scale of the likelihood and `I` the one of the impact.
    """

    likelihood: Factor[L]
    """How likely it is."""
    impact: Factor[I]
    """How bad it would be."""


class MatrixResidual[L: Scale, I: Scale](Residual[MatrixRating[L, I]]):
    """A residual of a `matrix`. Create it with `scheme.residual(...)`."""

    likelihood: Factor[L] | None = None
    """The likelihood after the treatment, or `None` if it stays the same."""
    impact: Factor[I] | None = None
    """The impact after the treatment, or `None` if it stays the same."""


def member_name(member: object) -> str:
    """A member as in the source, ``Scale.MEMBER``. Anything else as Python shows it."""
    return (
        f"{type(member).__name__}.{member.name}"
        if isinstance(member, Scale) and member.name in type(member).__members__
        else shown(member)
    )


def named_members[E: Enum](cls: type[E]) -> list[E]:
    """The members that an enum class declares, in that order, without aliases.

    These are the variants of the enum in the IR. Iterating a `Flag` class leaves
    out `NONE = 0` and `FULL = 3`.
    """
    return [member for name, member in cls.__members__.items() if member.name == name]


def matrix[L: Scale, I: Scale](
    id: str,
    *,
    likelihood: type[L],
    impact: type[I],
    cells: Mapping[L, Sequence[Scale]],
    levels: type[Scale] = RiskLevel,
) -> RatingScheme[MatrixRating[L, I], MatrixResidual[L, I]]:
    """Create a rating scheme from a matrix of likelihood and impact.

    `cells` has a row for each member of `likelihood`. A row has a cell for each member
    of `impact`, the lowest first. A cell is a member of `levels`.

    >>> from threatweaver import RiskLevel, Scale
    >>> from threatweaver.rating import matrix
    >>> class Likelihood(Scale):
    ...     RARE = 1
    ...     LIKELY = 2
    >>> class Impact(Scale):
    ...     MINOR = 1
    ...     MAJOR = 2
    >>> risk = matrix(
    ...     "shop.risk",
    ...     likelihood=Likelihood,
    ...     impact=Impact,
    ...     cells={
    ...         Likelihood.RARE: [RiskLevel.LOW, RiskLevel.MEDIUM],
    ...         Likelihood.LIKELY: [RiskLevel.MEDIUM, RiskLevel.HIGH],
    ...     },
    ... )
    >>> rating = risk.rating(likelihood=Likelihood.RARE, impact=Impact.MAJOR)

    It doesn't raise an exception for a mistake, e.g. a row that is too short.
    `analyze` reports the mistakes for a model with the scheme.
    """
    problems: list[str] = []
    prefix = f"rating scheme '{id_text(id)}'"
    # A scale that isn't one, cells that aren't a mapping, and a row that isn't
    # a sequence are reported once, when a model with the scheme is lowered.
    wrong_input: Any = cells
    scales: list[Any] = [likelihood, impact, levels]
    scales_fine = all(
        isinstance(scale, type) and issubclass(scale, Scale) for scale in scales
    )
    if scales_fine and isinstance(wrong_input, Mapping):
        impact_count = len(named_members(impact))
        given_cells = cast("Mapping[Any, Any]", cells)
        for row, given_row in given_cells.items():
            if not isinstance(row, likelihood):
                continue  # Lowering reports the key of a table.
            if isinstance(given_row, str):
                continue
            try:
                row_cells = list(given_row)
            except TypeError:
                continue
            if len(row_cells) != impact_count:
                problems.append(
                    f"{prefix}: the row of {member_name(row)} has {len(row_cells)}"
                    f" cells, {impact.__name__} has {impact_count} members"
                )
            for cell in row_cells:
                if isinstance(cell, Scale) and not isinstance(cell, levels):
                    problems.append(
                        f"{prefix}: the cell {member_name(cell)} in the row of"
                        f" {member_name(row)} is not a member of {levels.__name__}"
                    )
        for member in named_members(likelihood):
            if member not in cells:
                problems.append(
                    f"{prefix}: the row of {member_name(member)} is missing"
                )
    level = Matrix(
        "likelihood", "impact", cells=cast("Mapping[Scale, Sequence[Result]]", cells)
    )
    return RatingScheme(
        id=id,
        kind="composed",
        levels=levels,
        factors={"likelihood": likelihood, "impact": impact},
        rating=cast("type[MatrixRating[L, I]]", MatrixRating),
        residual=cast("type[MatrixResidual[L, I]]", MatrixResidual),
        level=level,
        problems=tuple(problems),
    )


def _factor_scale(annotation: object) -> type[Scale] | None:
    """The scale `S` of an annotation `Factor[S]`, else `None`."""
    if typing.get_origin(annotation) is not Factor:
        return None
    (scale,) = typing.get_args(annotation)
    return scale if isinstance(scale, type) and issubclass(scale, Scale) else None


def _optional_factor_scale(annotation: object) -> type[Scale] | None:
    """The scale `S` of an annotation `Factor[S] | None`, else `None`."""
    arguments = typing.get_args(annotation)
    # `X | None` is a `types.UnionType` before Python 3.14, a `typing.Union` after.
    if typing.get_origin(annotation) not in (typing.Union, types.UnionType):
        return None
    if len(arguments) != 2:
        return None
    if type(None) not in arguments:
        return None
    (other,) = (argument for argument in arguments if argument is not type(None))
    return _factor_scale(other)


def _factors_of(
    scheme_id: str, rating: object, residual: object
) -> tuple[dict[str, type[Scale]], list[str]]:
    """The factors of a rating class, and what is wrong with it and its residual."""
    prefix = f"rating scheme '{id_text(scheme_id)}'"
    problems: list[str] = []
    factors: dict[str, type[Scale]] = {}
    rating_name = getattr(rating, "__name__", None) or shown(rating)
    residual_name = getattr(residual, "__name__", None) or shown(residual)
    rating_fine = isinstance(rating, type) and issubclass(rating, Rating)
    if not rating_fine:
        problems.append(f"{prefix}: {rating_name} is not a Rating class")
    residual_fine = isinstance(residual, type) and issubclass(residual, Residual)
    if not residual_fine:
        problems.append(f"{prefix}: {residual_name} is not a Residual class")
    if rating is Rating:
        problems.append(f"{prefix}: Rating has no factors, use a subclass of it")
    if residual is Residual:
        problems.append(f"{prefix}: Residual has no factors, use a subclass of it")
    if not rating_fine or rating is Rating:
        return factors, problems
    rating_class = cast("type[Rating]", rating)
    try:
        hints = typing.get_type_hints(rating_class)
    except Exception as error:
        problems.append(
            f"{prefix}: the annotations of {rating_name} can't be resolved: {error}"
        )
        return factors, problems
    for item in fields(cast("Any", rating_class)):
        scale = _factor_scale(hints.get(item.name))
        if scale is None:
            problems.append(
                f"{prefix}: the field '{item.name}' of {rating_name} is not a"
                " Factor of a Scale"
            )
        else:
            factors[item.name] = scale
    if not residual_fine or residual is Residual:
        return factors, problems
    residual_class = cast("type[Residual[Any]]", residual)
    try:
        residual_hints = typing.get_type_hints(residual_class)
    except Exception as error:
        problems.append(
            f"{prefix}: the annotations of {residual_name} can't be resolved: {error}"
        )
        return factors, problems
    other = _rating_of(residual_class)
    # The residual of a base class fits, too: it changes the same factors.
    if (
        isinstance(other, type)
        and issubclass(other, Rating)
        and not issubclass(rating_class, other)
    ):
        problems.append(
            f"{prefix}: {residual_name} is a residual of {other.__name__}, not of"
            f" {rating_name}"
        )
    residual_fields = {item.name: item for item in fields(cast("Any", residual_class))}
    for name, scale in factors.items():
        item = residual_fields.get(name)
        if item is None:
            problems.append(
                f"{prefix}: {residual_name} lacks the field '{name}' of {rating_name}"
            )
            continue
        if _optional_factor_scale(residual_hints.get(name)) is not scale:
            problems.append(
                f"{prefix}: the field '{name}' of {residual_name} is not"
                f" Factor[{scale.__name__}] | None"
            )
        if item.default is MISSING or item.default is not None:
            problems.append(
                f"{prefix}: the field '{name}' of {residual_name} has no default None"
            )
    for name in residual_fields:
        if name not in factors:
            problems.append(
                f"{prefix}: {residual_name} has the field '{name}', which"
                f" {rating_name} doesn't have"
            )
    return factors, problems


def _rating_of(
    residual: type[Any], given: Mapping[typing.TypeVar, object] | None = None
) -> object:
    """The rating class that a residual class names, `R` of `Residual[R]`.

    `given` are the arguments for the type parameters of the class. `None` if the
    class names no rating class, as `class MyResidual(Residual)`, or one that can't
    be found.
    """
    for base in types.get_original_bases(residual):
        origin: Any = typing.get_origin(base) or base
        if not (isinstance(origin, type) and issubclass(origin, Residual)):
            continue
        arguments = [
            _resolved(argument, residual) for argument in typing.get_args(base)
        ]
        if given is not None:
            arguments = [
                given.get(argument)
                if isinstance(argument, typing.TypeVar)
                else argument
                for argument in arguments
            ]
        if origin is Residual:
            found = arguments[0] if arguments else None
            # A generic rating class, e.g. `MatrixRating[L, I]`.
            found = typing.get_origin(found) or found
        else:
            parameters = getattr(cast("Any", origin), "__parameters__", ())
            found = _rating_of(
                cast("type[Any]", origin),
                dict(zip(parameters, arguments, strict=False)),
            )
        if isinstance(found, type):
            return found
    return None


def _resolved(argument: object, cls: type[Any]) -> object:
    """A type argument in the bases of `cls`. A name in quotes is looked up there.

    Only the name counts, without type arguments of its own. `None` if it is
    unknown, or if the text is something else than a name.
    """
    if not isinstance(argument, typing.ForwardRef):
        return argument
    name = argument.__forward_arg__.partition("[")[0].strip()
    parameters = {parameter.__name__: parameter for parameter in cls.__type_params__}
    return look_up(name, parameters, module_names(cls))


def composed_scheme[R: Rating, X: Residual[Any]](
    id: str,
    *,
    rating: type[R],
    residual: type[X],
    levels: type[Scale],
    level: Step,
    value: Step | None = None,
) -> RatingScheme[R, X]:
    """Create a rating scheme from steps.

    - `rating`: the rating class. Each of its fields is a factor.
    - `residual`: the residual class with the same fields. They are optional and have
      the default `None`.
    - `levels`: the scale of the risk level.
    - `level`: the step that gives the risk level, a member of `levels`.
    - `value`: the step that gives the risk value, a number. A scheme doesn't need one.

    Every factor has to be used by `level` or `value`.

    >>> from threatweaver import RiskLevel, Scale
    >>> from threatweaver.rating import (
    ...     Factor, Rating, Residual, Sum, Thresholds, composed_scheme
    ... )
    >>> class Harm(Scale):
    ...     MINOR = 1
    ...     MAJOR = 3
    >>> class ShopRating(Rating):
    ...     safety: Factor[Harm]
    ...     money: Factor[Harm]
    >>> class ShopResidual(Residual[ShopRating]):
    ...     safety: Factor[Harm] | None = None
    ...     money: Factor[Harm] | None = None
    >>> harm = Sum("safety", "money")
    >>> scheme = composed_scheme(
    ...     "shop.harm",
    ...     rating=ShopRating,
    ...     residual=ShopResidual,
    ...     levels=RiskLevel,
    ...     level=Thresholds(
    ...         harm,
    ...         below=RiskLevel.LOW,
    ...         at_least={4: RiskLevel.MEDIUM, 6: RiskLevel.HIGH},
    ...     ),
    ...     value=harm,
    ... )
    >>> list(scheme.factors)
    ['safety', 'money']

    Define the classes at the top level of a module. It doesn't raise an exception for
    a mistake. `analyze` reports the mistakes for a model with the scheme.
    """
    factors, problems = _factors_of(id, rating, residual)
    return RatingScheme(
        id=id,
        kind="composed",
        levels=levels,
        factors=factors,
        rating=rating,
        residual=residual,
        level=level,
        value=value,
        problems=tuple(problems),
    )
