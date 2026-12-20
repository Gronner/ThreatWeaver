"""Profiles bundle rules and defaults for a standard or method."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Generic, overload

from threatweaver._fields import as_items
from threatweaver.lints import LintConfig
from threatweaver.rating import RatingScheme, RatingT, SchemeRatingT, SimpleRating
from threatweaver.rating import simple as simple_scheme
from threatweaver.rules import Rule


class Profile(Generic[RatingT]):
    """A named set of rules, the rating scheme they come with and lint defaults.

    The type parameter is the rating class of the scheme. Without
    `rating_scheme`, the profile rates with the simple scheme.
    """

    @overload
    def __init__(
        self: Profile[SimpleRating],
        id: str,
        *,
        rules: Sequence[Rule[Any]] = (),
        rating_scheme: None = None,
        lints: LintConfig | None = None,
    ) -> None: ...
    @overload
    def __init__(
        self: Profile[SchemeRatingT],
        id: str,
        *,
        rules: Sequence[Rule[Any]] = (),
        rating_scheme: RatingScheme[SchemeRatingT, Any],
        lints: LintConfig | None = None,
    ) -> None: ...
    def __init__(
        self,
        id: str,
        *,
        rules: Sequence[Rule[Any]] = (),
        rating_scheme: RatingScheme[Any, Any] | None = None,
        lints: LintConfig | None = None,
    ) -> None:
        self.id = id
        self.rules = as_items(rules)
        scheme: RatingScheme[Any, Any] = (
            simple_scheme if rating_scheme is None else rating_scheme
        )
        self.rating_scheme: RatingScheme[RatingT, Any] = scheme
        self.lints = LintConfig() if lints is None else lints

    def extended(self, id: str, *rules: Rule[Any]) -> Profile[RatingT]:
        """A new profile with the rules of this one plus `rules`.

        It keeps the rating scheme and the lint defaults.
        """
        return Profile(
            id,
            rules=[*self.rules, *rules],
            rating_scheme=self.rating_scheme,
            lints=self.lints,
        )
