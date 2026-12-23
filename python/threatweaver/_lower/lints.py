# pyright: reportUnnecessaryIsInstance=false
"""The lint levels, layered from the profile, the model and the analysis call."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from threatweaver._lower.scheme import Schemes
from threatweaver._lower.state import IR
from threatweaver.lints import LintConfig, LintLevel
from threatweaver.rating import Scale

if TYPE_CHECKING:
    from threatweaver.profiles import Profile


class Lints(Schemes):
    """Lowers the lint configuration. Thresholds refer to the rating scheme."""

    def _lints(self) -> IR:
        """The lint levels: profile, then model, then the analysis call."""
        profile = self.model.profile
        layers = [
            ("profile", None if profile is None else profile.lints),
            ("model", self.model.lints),
            ("call", self.lint_config),
        ]
        config = LintConfig()
        threshold_layer = "profile"
        for name, layer in layers:
            if layer is not None:
                config = layer.over(config)
                if layer.untreated_risk_above is not None:
                    threshold_layer = name
        levels: dict[str, str] = {}
        for lint, level in sorted(config.levels.items(), key=lambda item: str(item[0])):
            if not isinstance(level, LintLevel):
                self.problems.append(
                    f"lint '{lint}': expected a LintLevel, got {level!r}"
                )
                continue
            levels[str(lint)] = level.value
        if profile is not None:
            self._check_profile_threshold(profile)
        threshold: IR | None = None
        member = config.untreated_risk_above
        if member is not None:
            if isinstance(member, Scale):
                self._enum(type(member))
                threshold = {
                    "id": self._type_id_of(type(member)),
                    "variant": member.name,
                    "layer": threshold_layer,
                }
            else:
                self.problems.append(
                    "lint 'untreated-risk-above': expected a member of a Scale,"
                    f" got {member!r}"
                )
        return {"levels": levels, "untreated_risk_above": threshold}

    def _check_profile_threshold(self, profile: Profile[Any]) -> None:
        """The threshold of a profile is on the level scale of its own scheme."""
        member = profile.lints.untreated_risk_above
        if not isinstance(member, Scale):
            return  # Reported with the merged configuration.
        scheme = self._profile_scheme()
        if scheme is None:
            return  # Reported with the scheme.
        levels = scheme.levels
        if not (isinstance(levels, type) and issubclass(levels, Scale)):
            return  # Reported with the scheme of the model, if it is the same.
        if not isinstance(member, levels):
            self.problems.append(
                f"profile '{profile.id}': untreated_risk_above"
                f" {type(member).__name__}.{member.name} is not on the level scale"
                f" {levels.__name__} of its scheme '{scheme.id}'"
            )
