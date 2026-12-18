"""Exceptions of the front end."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from threatweaver.analysis import Analysis, LintFinding


class ModelError(Exception):
    """The model is invalid. Carries every problem found, not just the first."""

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems = list(problems)
        count = len(self.problems)
        lines = "\n".join(f"  - {problem}" for problem in self.problems)
        super().__init__(
            f"{count} problem{'s' if count != 1 else ''} in the model:\n{lines}"
        )


class ReportError(Exception):
    """The report couldn't be generated. Carries every problem found.

    A problem in a custom template names the file, line and column.
    """

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems = list(problems)
        count = len(self.problems)
        lines = "\n".join(f"  - {problem}" for problem in self.problems)
        super().__init__(
            f"{count} problem{'s' if count != 1 else ''} generating the report:\n"
            f"{lines}"
        )


class LintError(Exception):
    """Lints at level `deny` have findings. Carries all of them.

    `findings` are the findings at level `deny`. `analysis` is the complete
    result, including the findings at other levels, so a report can still be
    generated from it.
    """

    def __init__(self, findings: Sequence[LintFinding], analysis: Analysis) -> None:
        self.findings = tuple(findings)
        self.analysis = analysis
        count = len(self.findings)
        lines = "\n".join(
            f"  - {finding.lint}: {finding.message}" for finding in self.findings
        )
        super().__init__(
            f"{count} lint finding{'s' if count != 1 else ''} at level deny:\n{lines}"
        )
