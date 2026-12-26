"""Lints: the IDs of the checks over the model and the assessment, and their levels.

`Analysis.lints` has their findings.
"""

from __future__ import annotations

import contextlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import cast

from threatweaver._fields import shown
from threatweaver.rating import Scale

__all__ = ["Lint", "LintConfig", "LintLevel"]


class LintLevel(Enum):
    """How serious the findings of a lint are."""

    ALLOW = "allow"
    """The lint isn't evaluated."""
    WARN = "warn"
    """The findings are reported."""
    DENY = "deny"
    """The findings are reported, and `analyze` raises `LintError`."""


class Lint(StrEnum):
    """The IDs of the lints, which are checks over the model and the assessment.

    The IDs don't change. Each member says which level the lint has by default."""

    MISSING_REQUIRED_PROPERTY = "missing-required-property"
    """Required properties without a value. Default: deny."""
    UNASSESSED_THREAT = "unassessed-threat"
    """Threats without a valid assessment entry. Default: warn. Without any
    entry, a single finding counts the threats and names none of them."""
    ORPHANED_ASSESSMENT = "orphaned-assessment"
    """Entries whose threat doesn't exist, except eliminations, and duplicates of a
    threat that doesn't exist. Default: warn."""
    ELIMINATED_THREAT_STILL_PRESENT = "eliminated-threat-still-present"
    """`Eliminate` entries whose threat is still generated. Default: warn."""
    DISCONNECTED_ELEMENT = "disconnected-element"
    """Elements without any flow. Default: warn."""
    DATA_STORE_WITHOUT_DATA = "data-store-without-data"
    """Data stores without an asset in `data`. Assets the store only names with
    `assets` don't count. Default: warn."""
    PAIRED_FLOWS_NOT_OPPOSITE = "paired-flows-not-opposite"
    """Request/response pairs whose flows don't run in opposite directions.
    Default: warn."""
    FLOW_WITHOUT_DATA = "flow-without-data"
    """Flows that carry no asset. Default: warn."""
    FACTOR_WITHOUT_RATIONALE = "factor-without-rationale"
    """Rated factor values without a rationale. Default: warn."""
    UNVERIFIED_TREATMENT = "unverified-treatment"
    """`Mitigate`, `Transfer` and `Eliminate` treatments that aren't verified yet. An
    elimination whose threat is gone doesn't count. Default: allow."""
    UNTREATED_RISK_ABOVE = "untreated-risk-above"
    """Untreated threats at or above `LintConfig.untreated_risk_above`.
    Default: allow."""
    RESIDUAL_ABOVE_RATING = "residual-above-rating"
    """Residual risk above the original rating. Default: warn."""
    MITIGATION_WITHOUT_CONTROL = "mitigation-without-control"
    """`Mitigate` treatments that reference no control. Default: warn."""
    UNVALIDATED_ASSUMPTION = "unvalidated-assumption"
    """Assumptions with status unvalidated. Default: warn."""
    TREATMENT_RELIES_ON_INVALID_ASSUMPTION = "treatment-relies-on-invalid-assumption"
    """Treatments that rely on an invalid assumption. Default: deny."""
    NO_THREAT_SOURCES = "no-threat-sources"
    """A model with elements, but without rules and manual threats, so that no
    threat is possible. Often a forgotten `profile=`. Default: warn."""
    LINT_CONFIG_NOT_APPLICABLE = "lint-config-not-applicable"
    """The profile's `untreated_risk_above` is on another level scale than the
    model's scheme, so `untreated-risk-above` doesn't run. Default: warn."""


@dataclass(frozen=True)
class LintConfig:
    """Sets the levels of lints. The others keep their level.

    A profile, a model and a call of `analyze` can each have a configuration. For each
    lint, the call wins over the model, the model over the profile, and the profile
    over the default.

    >>> from threatweaver import Lint, LintConfig, LintLevel, RiskLevel
    >>> strict = LintConfig(
    ...     {
    ...         Lint.UNASSESSED_THREAT: LintLevel.DENY,
    ...         Lint.UNTREATED_RISK_ABOVE: LintLevel.DENY,
    ...     },
    ...     untreated_risk_above=RiskLevel.HIGH,
    ... )

    `analyze` raises `ModelError` for an unknown ID or level.
    """

    levels: Mapping[Lint | str, LintLevel] = field(default_factory=lambda: {})
    """The level of each lint that is set, by a member of `Lint` or by its ID."""
    untreated_risk_above: Scale | None = field(default=None, kw_only=True)
    """The lowest risk level that `Lint.UNTREATED_RISK_ABOVE` reports.

    The lint needs it at the levels `warn` and `deny`. It has to be a member of the
    level scale of the rating scheme. If a model replaces the scheme of its profile by
    one with another scale, the one of the profile doesn't count, and
    `Lint.LINT_CONFIG_NOT_APPLICABLE` says so.
    """

    def __post_init__(self) -> None:
        # A plain copy, so that the config doesn't change with the caller's
        # dict, and stays picklable (a mapping proxy isn't). Something else is
        # kept, and reported where the configuration is used.
        with contextlib.suppress(TypeError, ValueError):
            object.__setattr__(self, "levels", dict(self.levels))

    def on_scale(self, levels: type[Scale]) -> LintConfig:
        """This configuration for a rating scheme with the level scale `levels`.

        A threshold that isn't a member of `levels` was written for another
        scale. It is dropped, and so is the level of `untreated-risk-above`,
        which needs a threshold. Everything else stays.
        """
        threshold = self.untreated_risk_above
        if threshold is None or isinstance(threshold, levels):
            return self
        return LintConfig(
            {
                str(lint): level
                for lint, level in self.levels.items()
                if str(lint) != Lint.UNTREATED_RISK_ABOVE
            }
        )

    def over(self, base: LintConfig) -> LintConfig:
        """This configuration layered over `base`: this one wins."""
        return LintConfig(
            {
                **{str(lint): level for lint, level in base.levels.items()},
                **{str(lint): level for lint, level in self.levels.items()},
            },
            untreated_risk_above=(
                self.untreated_risk_above
                if self.untreated_risk_above is not None
                else base.untreated_risk_above
            ),
        )


def lints_problem(value: object) -> str | None:
    """What is wrong with a lint configuration as a whole, else `None`."""
    if not isinstance(value, LintConfig):
        return f"the lints must be a LintConfig, got {shown(value)}"
    levels = cast("object", value.levels)
    if not isinstance(levels, Mapping):
        return f"the levels of the lints must be a mapping, got {shown(levels)}"
    for lint in cast("Mapping[object, object]", levels):
        if not isinstance(lint, str):
            return f"the ID of a lint must be a string, got {shown(lint)}"
    return None
