"""Rule conditions from the Python expression to the threat (chapter 8.4)."""

from __future__ import annotations

from typing import Any

import pytest

from threatweaver import (
    Expr,
    Model,
    Process,
    ProcessProps,
    Profile,
    Prop,
    Rule,
    analyze,
    prop,
)


class ValueProps(ProcessProps):
    ratio: Prop[float] = prop()


class ValueProcess(Process[ValueProps]):
    pass


def model_with(when: Expr[bool], **values: Any) -> Model:
    """A process `p` with these values, and a rule `r` on it."""
    rule = Rule(id="r", target=ValueProcess, title="T", when=when)
    process = ValueProcess("p", "P", ValueProps(**values))
    return Model("m", "M", elements=[process], profile=Profile("q", rules=[rule]))


def outcome(when: Expr[bool], **values: Any) -> bool | None:
    """Whether the condition is true. `None` if it is unknown."""
    threats = analyze(model_with(when, **values)).threats
    if not threats:
        return False
    return None if threats[0].undecided else True


# -- numbers -------------------------------------------------------------------

BELOW_ONE = 0.9999999999999999
"""The largest float below 1.0."""


@pytest.mark.parametrize(
    ("when", "value"),
    [
        (ValueProps.ratio < 1.0, BELOW_ONE),
        (1.0 > ValueProps.ratio, BELOW_ONE),  # noqa: SIM300
        (ValueProps.ratio != 1.0, BELOW_ONE),
        (~(ValueProps.ratio == 1.0), BELOW_ONE),
        (~ValueProps.ratio.in_([1.0]), BELOW_ONE),
        (ValueProps.ratio > BELOW_ONE, 1.0),
        (BELOW_ONE < ValueProps.ratio, 1.0),  # noqa: SIM300
        (ValueProps.ratio != BELOW_ONE, 1.0),
        (~ValueProps.ratio.in_([BELOW_ONE]), 1.0),
        (ValueProps.ratio == BELOW_ONE, BELOW_ONE),
    ],
)
def test_neighboring_floats_are_told_apart(when: Expr[bool], value: float) -> None:
    assert outcome(when, ratio=value) is True
