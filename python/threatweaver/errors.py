"""Exceptions of the front end."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from threatweaver.analysis import Analysis, LintFinding

__all__ = ["LintError", "ModelError", "ReportError", "ThreatWeaverError"]


def _printable(problems: Sequence[str]) -> list[str]:
    """The problems with each half of a surrogate pair as an escape.

    A problem names its object by an ID or a path of the user, which can have one.
    Writing it to a terminal or a file would fail.
    """
    return [problem.encode(errors="backslashreplace").decode() for problem in problems]


class ThreatWeaverError(Exception):
    """Base class of the exceptions that ThreatWeaver raises on its own.

    `except ThreatWeaverError` catches an invalid model, a report that can't be
    generated and denied lint findings. The subclasses say which one it is and
    carry the details. Misuse of the API in Python code (a `TypeError`, an unknown
    port) isn't part of it.
    """

    def __reduce__(self) -> tuple[Any, ...]:
        """Pickle and copy the arguments and the attributes as they are.

        By default Python calls the constructor with the arguments, which hold
        the finished text and not what the constructor takes.
        """
        return Exception.__new__, (type(self), *self.args), self.__dict__


class ModelError(ThreatWeaverError):
    """The model, the assessment or another argument is invalid.

    Carries every problem found, not just the first.
    """

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems = _printable(problems)
        count = len(self.problems)
        lines = "\n".join(f"  - {problem}" for problem in self.problems)
        super().__init__(f"{count} problem{'s' if count != 1 else ''} found:\n{lines}")


class ReportError(ThreatWeaverError):
    """The report couldn't be generated. Carries every problem found.

    A problem in a custom template names the file, line and column.
    """

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems = _printable(problems)
        count = len(self.problems)
        lines = "\n".join(f"  - {problem}" for problem in self.problems)
        super().__init__(
            f"{count} problem{'s' if count != 1 else ''} generating the report:\n"
            f"{lines}"
        )


class LintError(ThreatWeaverError):
    """Lints at level `deny` have findings. Carries all of them.

    `findings` are the findings at level `deny`. `analysis` is the complete
    result, including the findings at other levels, so a report can still be
    generated from it.

    It can't be pickled, since it holds the analysis (ADR-0002). A worker process
    calls `analyze` with `raise_on_deny=False` and returns the findings as text.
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
