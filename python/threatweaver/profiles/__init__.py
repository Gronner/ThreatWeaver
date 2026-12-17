"""Profiles bundle rules and defaults for a standard or method."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from threatweaver.rating import RatingScheme
from threatweaver.rules import Rule


class Profile:
    """A named set of rules and the rating scheme they come with."""

    def __init__(
        self,
        id: str,
        *,
        rules: Sequence[Rule[Any]] = (),
        rating_scheme: RatingScheme | None = None,
    ) -> None:
        self.id = id
        self.rules = list(rules)
        self.rating_scheme = rating_scheme

    def extended(self, id: str, *rules: Rule[Any]) -> Profile:
        """A new profile with the rules of this one plus `rules`.

        It keeps the rating scheme.
        """
        return Profile(
            id, rules=[*self.rules, *rules], rating_scheme=self.rating_scheme
        )
