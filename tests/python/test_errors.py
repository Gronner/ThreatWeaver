"""The exceptions (chapter 8.11)."""

from __future__ import annotations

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
