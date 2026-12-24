# pyright: reportUnnecessaryIsInstance=false
"""The lint levels, layered from the profile, the model and the analysis call."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from threatweaver._fields import id_text, shown
from threatweaver._lower.scheme import Schemes
from threatweaver._lower.state import IR
from threatweaver.lints import LintConfig, LintLevel, lints_problem
from threatweaver.rating import Scale, member_name

if TYPE_CHECKING:
    from threatweaver.profiles import Profile


class Lints(Schemes):
    """Lowers the lint configuration. Thresholds refer to the rating scheme."""

    def _lints(self) -> IR:
        """The lint levels: profile, then model, then the analysis call."""
        profile = self.profile
        layers: list[tuple[str, str, LintConfig | None]] = [
            ("model", f"model '{id_text(self.model.id)}'", self.model.lints),
            ("call", "analyze", self.lint_config),
        ]
        if profile is not None:
            layers.insert(
                0, ("profile", f"profile '{id_text(profile.id)}'", profile.lints)
            )
        config = LintConfig()
        threshold_layer = "profile"
        for name, where, layer in layers:
            if layer is not None:
                problem = lints_problem(layer)
                if problem is not None:
                    self.problems.append(f"{where}: {problem}")
                    continue
                config = layer.over(config)
                if layer.untreated_risk_above is not None:
                    threshold_layer = name
        levels: dict[str, str] = {}
        for lint, level in sorted(
            config.levels.items(), key=lambda item: id_text(item[0])
        ):
            if not isinstance(level, LintLevel):
                self.problems.append(
                    f"lint '{id_text(lint)}': expected a LintLevel, got {shown(level)}"
                )
                continue
            name = self._readable(
                id_text(lint), f"lint {shown(id_text(lint))}", "the ID"
            )
            levels[name] = level.value
        if profile is not None and isinstance(profile.lints, LintConfig):
            self._check_profile_threshold(profile)
        threshold: IR | None = None
        member = config.untreated_risk_above
        if member is not None:
            if isinstance(member, Scale):
                if self._has_name(member, "lint 'untreated-risk-above'"):
                    self._enum(type(member))
                    threshold = {
                        "id": self._type_id_of(type(member)),
                        "variant": member.name,
                        "layer": threshold_layer,
                    }
            else:
                self.problems.append(
                    "lint 'untreated-risk-above': expected a member of a Scale,"
                    f" got {shown(member)}"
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
                f"profile '{id_text(profile.id)}': untreated_risk_above"
                f" {member_name(member)} is not on the level scale"
                f" {levels.__name__} of its scheme '{id_text(scheme.id)}'"
            )
