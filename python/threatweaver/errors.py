"""The exceptions."""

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
    """Base class of the exceptions of ThreatWeaver.

    `except ThreatWeaverError` catches an invalid model, a report that can't be
    generated and lint findings at level `deny`. The subclasses say which of these it
    is and have the details. Some calls also raise built-in exceptions, e.g.
    `KeyError` for an unknown port.
    """

    def __reduce__(self) -> tuple[Any, ...]:
        """Pickle and copy the arguments and the attributes as they are.

        By default Python calls the constructor with the arguments, which hold
        the finished text and not what the constructor takes.
        """
        return Exception.__new__, (type(self), *self.args), self.__dict__


class ModelError(ThreatWeaverError):
    """The model, the assessment or an argument is invalid.

    `analyze` raises it, and so do some constructors and functions, e.g. `Component`.
    It has all problems that were found and not only the first. The next call can find
    others, since some checks only run if the ones before find nothing.

    >>> from threatweaver import Model, ModelError, Process, analyze
    >>> model = Model("shop", "Shop", elements=[Process("API", "API")])
    >>> try:
    ...     analyze(model)
    ... except ModelError as error:
    ...     print(len(error.problems))
    1
    """

    problems: list[str]
    """The problems, one text each. Most name the ID of the object that is wrong."""

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems = _printable(problems)
        count = len(self.problems)
        lines = "\n".join(f"  - {problem}" for problem in self.problems)
        super().__init__(f"{count} problem{'s' if count != 1 else ''} found:\n{lines}")


class ReportError(ThreatWeaverError):
    """The report can't be generated. `Analysis.report` raises it."""

    problems: list[str]
    """The problems, one text each. An error in a template has the file, line and
    column if they are known."""

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems = _printable(problems)
        count = len(self.problems)
        lines = "\n".join(f"  - {problem}" for problem in self.problems)
        super().__init__(
            f"{count} problem{'s' if count != 1 else ''} generating the report:\n"
            f"{lines}"
        )


class LintError(ThreatWeaverError):
    """Lints at level `deny` have findings.

    `analyze` raises it, unless `raise_on_deny` is false. It can't be pickled. A
    worker process can call `analyze` with `raise_on_deny=False` and return the
    findings as text.
    """

    findings: tuple[LintFinding, ...]
    """The findings at level `deny`."""
    analysis: Analysis
    """The complete result with all findings, e.g. to create a report from it."""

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
