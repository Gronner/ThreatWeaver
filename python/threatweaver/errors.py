"""Exceptions of the front end."""

from __future__ import annotations

from collections.abc import Sequence


class ModelError(Exception):
    """The model is invalid. Carries every problem found, not just the first."""

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems = list(problems)
        count = len(self.problems)
        lines = "\n".join(f"  - {problem}" for problem in self.problems)
        super().__init__(
            f"{count} problem{'s' if count != 1 else ''} in the model:\n{lines}"
        )
