"""Profiles bundle rules and defaults for a standard or method."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from threatweaver.rules import Rule


class Profile:
    """A named set of rules."""

    def __init__(self, id: str, *, rules: Sequence[Rule[Any]] = ()) -> None:
        self.id = id
        self.rules = list(rules)

    def extended(self, id: str, *rules: Rule[Any]) -> Profile:
        """A new profile with the rules of this one plus `rules`."""
        return Profile(id, rules=[*self.rules, *rules])
