"""Profiles bundle rules and defaults for a standard or method."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from threatweaver._fields import as_items
from threatweaver.lints import LintConfig
from threatweaver.rating import RatingScheme
from threatweaver.rules import Rule


class Profile:
    """A named set of rules, the rating scheme they come with and lint defaults."""

    def __init__(
        self,
        id: str,
        *,
        rules: Sequence[Rule[Any]] = (),
        rating_scheme: RatingScheme | None = None,
        lints: LintConfig | None = None,
    ) -> None:
        self.id = id
        self.rules = as_items(rules)
        self.rating_scheme = rating_scheme
        self.lints = LintConfig() if lints is None else lints

    def extended(self, id: str, *rules: Rule[Any]) -> Profile:
        """A new profile with the rules of this one plus `rules`.

        It keeps the rating scheme and the lint defaults.
        """
        return Profile(
            id,
            rules=[*self.rules, *rules],
            rating_scheme=self.rating_scheme,
            lints=self.lints,
        )
