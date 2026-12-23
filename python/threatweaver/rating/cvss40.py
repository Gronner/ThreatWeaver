"""CVSS v4.0 Base metrics: scales, rating classes and scheme (chapter 8.6).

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
    "AttackRequirements",
    "AttackVector",
    "Cvss40Rating",
    "Cvss40Residual",
    "Impact",
    "PrivilegesRequired",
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


class AttackRequirements(Scale):
    """The values of the metric AT. Higher is more severe."""

    NONE = 2
    PRESENT = 1


class PrivilegesRequired(Scale):
    """The values of the metric PR. Higher is more severe."""

    NONE = 3
    LOW = 2
    HIGH = 1


class UserInteraction(Scale):
    """The values of the metric UI. Higher is more severe."""

    NONE = 3
    PASSIVE = 2
    ACTIVE = 1


class Impact(Scale):
    """The values of the metrics VC, VI, VA, SC, SI and SA. Higher is more severe."""

    HIGH = 3
    LOW = 2
    NONE = 1


class Cvss40Rating(Rating):
    """A CVSS v4.0 rating: the Base metrics, one factor each."""

    attack_vector: Factor[AttackVector]
    attack_complexity: Factor[AttackComplexity]
    attack_requirements: Factor[AttackRequirements]
    privileges_required: Factor[PrivilegesRequired]
    user_interaction: Factor[UserInteraction]
    vulnerable_confidentiality: Factor[Impact]
    vulnerable_integrity: Factor[Impact]
    vulnerable_availability: Factor[Impact]
    subsequent_confidentiality: Factor[Impact]
    subsequent_integrity: Factor[Impact]
    subsequent_availability: Factor[Impact]

    @classmethod
    def residual(
        cls,
        *,
        attack_vector: Factor[AttackVector] | None = None,
        attack_complexity: Factor[AttackComplexity] | None = None,
        attack_requirements: Factor[AttackRequirements] | None = None,
        privileges_required: Factor[PrivilegesRequired] | None = None,
        user_interaction: Factor[UserInteraction] | None = None,
        vulnerable_confidentiality: Factor[Impact] | None = None,
        vulnerable_integrity: Factor[Impact] | None = None,
        vulnerable_availability: Factor[Impact] | None = None,
        subsequent_confidentiality: Factor[Impact] | None = None,
        subsequent_integrity: Factor[Impact] | None = None,
        subsequent_availability: Factor[Impact] | None = None,
    ) -> Cvss40Residual:
        """The residual: the metrics that change, the others keep their value."""
        return Cvss40Residual(
            attack_vector=attack_vector,
            attack_complexity=attack_complexity,
            attack_requirements=attack_requirements,
            privileges_required=privileges_required,
            user_interaction=user_interaction,
            vulnerable_confidentiality=vulnerable_confidentiality,
            vulnerable_integrity=vulnerable_integrity,
            vulnerable_availability=vulnerable_availability,
            subsequent_confidentiality=subsequent_confidentiality,
            subsequent_integrity=subsequent_integrity,
            subsequent_availability=subsequent_availability,
        )

    @classmethod
    def from_vector(
        cls, vector: str, *, rationales: Mapping[str, str] | None = None
    ) -> Cvss40Rating:
        """The rating of a vector string, with a rationale per metric abbreviation.

        The vector needs every Base metric. The metrics
        come in the order of the specification. Raises `ModelError` with
        every problem of the vector.
        """
        return cls(**parse_vector(_SPECIFICATION, vector, rationales))

    @classmethod
    def residual_from_vector(
        cls, vector: str, *, rationales: Mapping[str, str] | None = None
    ) -> Cvss40Residual:
        """The residual of the metrics of a vector string, without the prefix.

        Raises `ModelError` with every problem of the vector.
        """
        return Cvss40Residual(**parse_residual(_SPECIFICATION, vector, rationales))


class Cvss40Residual(Residual[Cvss40Rating]):
    """The residual of a CVSS v4.0 rating: the metrics a treatment changes."""

    attack_vector: Factor[AttackVector] | None = None
    attack_complexity: Factor[AttackComplexity] | None = None
    attack_requirements: Factor[AttackRequirements] | None = None
    privileges_required: Factor[PrivilegesRequired] | None = None
    user_interaction: Factor[UserInteraction] | None = None
    vulnerable_confidentiality: Factor[Impact] | None = None
    vulnerable_integrity: Factor[Impact] | None = None
    vulnerable_availability: Factor[Impact] | None = None
    subsequent_confidentiality: Factor[Impact] | None = None
    subsequent_integrity: Factor[Impact] | None = None
    subsequent_availability: Factor[Impact] | None = None


_SPECIFICATION = Specification(
    prefix="CVSS:4.0",
    ordered=True,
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
            "AT",
            "attack_requirements",
            {
                "N": AttackRequirements.NONE,
                "P": AttackRequirements.PRESENT,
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
                "P": UserInteraction.PASSIVE,
                "A": UserInteraction.ACTIVE,
            },
        ),
        Metric(
            "VC",
            "vulnerable_confidentiality",
            {
                "H": Impact.HIGH,
                "L": Impact.LOW,
                "N": Impact.NONE,
            },
        ),
        Metric(
            "VI",
            "vulnerable_integrity",
            {
                "H": Impact.HIGH,
                "L": Impact.LOW,
                "N": Impact.NONE,
            },
        ),
        Metric(
            "VA",
            "vulnerable_availability",
            {
                "H": Impact.HIGH,
                "L": Impact.LOW,
                "N": Impact.NONE,
            },
        ),
        Metric(
            "SC",
            "subsequent_confidentiality",
            {
                "H": Impact.HIGH,
                "L": Impact.LOW,
                "N": Impact.NONE,
            },
        ),
        Metric(
            "SI",
            "subsequent_integrity",
            {
                "H": Impact.HIGH,
                "L": Impact.LOW,
                "N": Impact.NONE,
            },
        ),
        Metric(
            "SA",
            "subsequent_availability",
            {
                "H": Impact.HIGH,
                "L": Impact.LOW,
                "N": Impact.NONE,
            },
        ),
    ),
    other_metrics=(
        "E",
        "CR",
        "IR",
        "AR",
        "MAV",
        "MAC",
        "MAT",
        "MPR",
        "MUI",
        "MVC",
        "MVI",
        "MVA",
        "MSC",
        "MSI",
        "MSA",
        "S",
        "AU",
        "R",
        "V",
        "RE",
        "U",
    ),
)

scheme = RatingScheme(
    id="threatweaver.rating.cvss40",
    kind="cvss-4.0",
    levels=RiskLevel,
    factors={
        "attack_vector": AttackVector,
        "attack_complexity": AttackComplexity,
        "attack_requirements": AttackRequirements,
        "privileges_required": PrivilegesRequired,
        "user_interaction": UserInteraction,
        "vulnerable_confidentiality": Impact,
        "vulnerable_integrity": Impact,
        "vulnerable_availability": Impact,
        "subsequent_confidentiality": Impact,
        "subsequent_integrity": Impact,
        "subsequent_availability": Impact,
    },
    rating=Cvss40Rating,
    residual=Cvss40Residual,
)
