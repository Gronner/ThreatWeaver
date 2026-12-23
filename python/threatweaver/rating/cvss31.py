"""CVSS v3.1 Base metrics: scales, rating classes and scheme (chapter 8.6).

Generated from the table of the core (`src/rating/cvss.rs`), don't edit it. The
test `tests/integration/cvss_modules.rs` fails if it differs from the table, and
`UPDATE_GOLDEN=1 cargo test --test integration cvss_modules` writes it again. The
score is computed by the core, with the `cvss` crate (ADR-0028).
"""

from __future__ import annotations

from collections.abc import Mapping

from threatweaver.rating import (
    Factor,
    Rating,
    RatingScheme,
    Residual,
    RiskLevel,
    Scale,
)
from threatweaver.rating._cvss import (
    Metric,
    Specification,
    parse_residual,
    parse_vector,
)

__all__ = [
    "AttackComplexity",
    "AttackVector",
    "Cvss31Rating",
    "Cvss31Residual",
    "Impact",
    "PrivilegesRequired",
    "Scope",
    "UserInteraction",
    "scheme",
]


class AttackVector(Scale):
    """The values of the metric AV. Higher is more severe."""

    NETWORK = 4
    ADJACENT = 3
    LOCAL = 2
    PHYSICAL = 1


class AttackComplexity(Scale):
    """The values of the metric AC. Higher is more severe."""

    LOW = 2
    HIGH = 1


class PrivilegesRequired(Scale):
    """The values of the metric PR. Higher is more severe."""

    NONE = 3
    LOW = 2
    HIGH = 1


class UserInteraction(Scale):
    """The values of the metric UI. Higher is more severe."""

    NONE = 2
    REQUIRED = 1


class Scope(Scale):
    """The values of the metric S. Higher is more severe."""

    UNCHANGED = 1
    CHANGED = 2


class Impact(Scale):
    """The values of the metrics C, I and A. Higher is more severe."""

    HIGH = 3
    LOW = 2
    NONE = 1


class Cvss31Rating(Rating):
    """A CVSS v3.1 rating: the Base metrics, one factor each."""

    attack_vector: Factor[AttackVector]
    attack_complexity: Factor[AttackComplexity]
    privileges_required: Factor[PrivilegesRequired]
    user_interaction: Factor[UserInteraction]
    scope: Factor[Scope]
    confidentiality: Factor[Impact]
    integrity: Factor[Impact]
    availability: Factor[Impact]

    @classmethod
    def residual(
        cls,
        *,
        attack_vector: Factor[AttackVector] | None = None,
        attack_complexity: Factor[AttackComplexity] | None = None,
        privileges_required: Factor[PrivilegesRequired] | None = None,
        user_interaction: Factor[UserInteraction] | None = None,
        scope: Factor[Scope] | None = None,
        confidentiality: Factor[Impact] | None = None,
        integrity: Factor[Impact] | None = None,
        availability: Factor[Impact] | None = None,
    ) -> Cvss31Residual:
        """The residual: the metrics that change, the others keep their value."""
        return Cvss31Residual(
            attack_vector=attack_vector,
            attack_complexity=attack_complexity,
            privileges_required=privileges_required,
            user_interaction=user_interaction,
            scope=scope,
            confidentiality=confidentiality,
            integrity=integrity,
            availability=availability,
        )

    @classmethod
    def from_vector(
        cls, vector: str, *, rationales: Mapping[str, str] | None = None
    ) -> Cvss31Rating:
        """The rating of a vector string, with a rationale per metric abbreviation.

        The vector needs every Base metric. The metrics
        come in any order. Raises `ModelError` with
        every problem of the vector.
        """
        return cls(**parse_vector(_SPECIFICATION, vector, rationales))

    @classmethod
    def residual_from_vector(
        cls, vector: str, *, rationales: Mapping[str, str] | None = None
    ) -> Cvss31Residual:
        """The residual of the metrics of a vector string, without the prefix.

        Raises `ModelError` with every problem of the vector.
        """
        return Cvss31Residual(**parse_residual(_SPECIFICATION, vector, rationales))


class Cvss31Residual(Residual[Cvss31Rating]):
    """The residual of a CVSS v3.1 rating: the metrics a treatment changes."""

    attack_vector: Factor[AttackVector] | None = None
    attack_complexity: Factor[AttackComplexity] | None = None
    privileges_required: Factor[PrivilegesRequired] | None = None
    user_interaction: Factor[UserInteraction] | None = None
    scope: Factor[Scope] | None = None
    confidentiality: Factor[Impact] | None = None
    integrity: Factor[Impact] | None = None
    availability: Factor[Impact] | None = None


_SPECIFICATION = Specification(
    prefix="CVSS:3.1",
    ordered=False,
    metrics=(
        Metric(
            "AV",
            "attack_vector",
            {
                "N": AttackVector.NETWORK,
                "A": AttackVector.ADJACENT,
                "L": AttackVector.LOCAL,
                "P": AttackVector.PHYSICAL,
            },
        ),
        Metric(
            "AC",
            "attack_complexity",
            {
                "L": AttackComplexity.LOW,
                "H": AttackComplexity.HIGH,
            },
        ),
        Metric(
            "PR",
            "privileges_required",
            {
                "N": PrivilegesRequired.NONE,
                "L": PrivilegesRequired.LOW,
                "H": PrivilegesRequired.HIGH,
            },
        ),
        Metric(
            "UI",
            "user_interaction",
            {
                "N": UserInteraction.NONE,
                "R": UserInteraction.REQUIRED,
            },
        ),
        Metric(
            "S",
            "scope",
            {
                "U": Scope.UNCHANGED,
                "C": Scope.CHANGED,
            },
        ),
        Metric(
            "C",
            "confidentiality",
            {
                "H": Impact.HIGH,
                "L": Impact.LOW,
                "N": Impact.NONE,
            },
        ),
        Metric(
            "I",
            "integrity",
            {
                "H": Impact.HIGH,
                "L": Impact.LOW,
                "N": Impact.NONE,
            },
        ),
        Metric(
            "A",
            "availability",
            {
                "H": Impact.HIGH,
                "L": Impact.LOW,
                "N": Impact.NONE,
            },
        ),
    ),
    other_metrics=(
        "E",
        "RL",
        "RC",
        "CR",
        "IR",
        "AR",
        "MAV",
        "MAC",
        "MPR",
        "MUI",
        "MS",
        "MC",
        "MI",
        "MA",
    ),
)

scheme = RatingScheme(
    id="threatweaver.rating.cvss31",
    kind="cvss-3.1",
    levels=RiskLevel,
    factors={
        "attack_vector": AttackVector,
        "attack_complexity": AttackComplexity,
        "privileges_required": PrivilegesRequired,
        "user_interaction": UserInteraction,
        "scope": Scope,
        "confidentiality": Impact,
        "integrity": Impact,
        "availability": Impact,
    },
    rating=Cvss31Rating,
    residual=Cvss31Residual,
)
