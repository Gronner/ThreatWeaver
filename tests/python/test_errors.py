"""The exceptions (chapter 8.11)."""

from __future__ import annotations

import copy
import pickle
from collections.abc import Callable

import pytest

import webshop
from threatweaver import (
    Lint,
    LintConfig,
    LintError,
    LintLevel,
    Model,
    ModelError,
    Process,
    ReportError,
    ThreatWeaverError,
    analyze,
)


def invalid_model() -> object:
    return analyze(Model("m", "M", elements=[Process("x", "X"), Process("x", "Y")]))


def invalid_ir() -> object:
    return analyze(Model("Not an ID", "M", elements=[Process("Not an ID", "X")]))


def denied_lint() -> object:
    denied = LintConfig({Lint.DISCONNECTED_ELEMENT: LintLevel.DENY})
    return analyze(Model("m", "M", elements=[Process("x", "X")]), lints=denied)


def impossible_report() -> object:
    return analyze(webshop.model).report(language="not a code")


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        (invalid_model, ModelError),
        (invalid_ir, ModelError),
        (denied_lint, LintError),
        (impossible_report, ReportError),
    ],
)
def test_every_exception_has_the_common_base_class(
    call: Callable[[], object], expected: type[Exception]
) -> None:
    with pytest.raises(ThreatWeaverError) as raised:
        call()
    assert type(raised.value) is expected


def _pickled(error: ThreatWeaverError) -> ThreatWeaverError:
    return pickle.loads(pickle.dumps(error))


class ShopError(ModelError):
    """An exception of a user."""


class OneProblemError(ModelError):
    """One that takes a text and sets the arguments that Python pickles."""

    def __init__(self, text: str) -> None:
        super().__init__([text])
        self.args = (text,)


class BranchError(ReportError):
    """One that takes several arguments."""

    def __init__(self, branch: str, text: str) -> None:
        super().__init__([f"{branch}: {text}"])
        self.branch = branch


@pytest.mark.parametrize("copied", [_pickled, copy.copy, copy.deepcopy])
@pytest.mark.parametrize(
    "error",
    [
        ModelError(["element 'a': one", "half of a pair: \udc80"]),
        ReportError(["no such font"]),
        ShopError(["element 'a': one"]),
        OneProblemError("element 'a': one"),
        BranchError("berlin", "no such font"),
    ],
    ids=lambda error: type(error).__name__,
)
def test_a_pickled_or_copied_error_keeps_its_problems_and_its_text(
    copied: Callable[[ThreatWeaverError], ThreatWeaverError],
    error: ModelError | ReportError,
) -> None:
    error.add_note("while checking the shop")
    other = copied(error)
    assert type(other) is type(error)
    assert other.args == error.args
    assert str(other) == str(error)
    assert vars(other) == vars(error)


def test_a_lint_error_cannot_be_pickled() -> None:
    # It holds the analysis (ADR-0002). A worker process returns the findings.
    with pytest.raises(LintError) as raised:
        denied_lint()
    with pytest.raises(TypeError, match="Analysis"):
        pickle.dumps(raised.value)
