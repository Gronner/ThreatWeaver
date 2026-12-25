"""Lint IDs and level configuration (chapter 8.8).

A lint is a named check over the model and the assessment. This module only
holds the IDs and the configuration. The core runs the checks, and the findings
are read from `Analysis.lints`.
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
    """The IDs of the lints. They are a public interface and stay stable."""

    MISSING_REQUIRED_PROPERTY = "missing-required-property"
    """Required properties without a value. Default: deny."""
    UNASSESSED_THREAT = "unassessed-threat"
    """Threats without a valid assessment entry. Default: warn. Without any
    entry, a single finding counts the threats and names none of them."""
    ORPHANED_ASSESSMENT = "orphaned-assessment"
    """Entries without a threat, except eliminations. Default: warn."""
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
    """Treatments that aren't verified yet. Default: allow."""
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
    """The levels that are set for lints; the others keep the defaults.

    Configurations are layered, and a later one wins per lint: the defaults of
    the core, then the profile (`Profile(lints=...)`), then the model
    (`Model(lints=...)`), then the analysis call (`analyze(lints=...)`).
    Unknown lint IDs are reported as `ModelError` by `analyze`.
    """

    levels: Mapping[Lint | str, LintLevel] = field(default_factory=lambda: {})
    untreated_risk_above: Scale | None = field(default=None, kw_only=True)
    """The lowest risk level `untreated-risk-above` reports. Needed as soon as
    that lint isn't `allow`. It must be a member of the level scale of the
    rating scheme. The threshold of a profile may be on the scale of the
    profile's own scheme only; a model that replaces the scheme then gets
    `lint-config-not-applicable` instead of a threshold."""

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
