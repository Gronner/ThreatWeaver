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
    count: Prop[int] = prop()
    ratios: Prop[list[float]] = prop()
    counts: Prop[list[int]] = prop()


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


LIMIT = 2**53
"""From here on, a float doesn't have every integer."""


@pytest.mark.parametrize("sign", [1, -1])
def test_a_large_integer_is_not_rounded_to_a_float(sign: int) -> None:
    count = sign * (LIMIT + 1)
    # pyright doesn't let an `Expr[int]` be compared with a float.
    near: Any = float(sign * LIMIT)
    further = ValueProps.count > near if sign > 0 else ValueProps.count < near
    assert outcome(further, count=count) is True
    assert outcome(ValueProps.count == near, count=count) is False
    assert outcome(ValueProps.count != near, count=count) is True
    assert outcome(ValueProps.count.in_([near]), count=count) is False
    assert outcome(ValueProps.count.in_([near]), count=sign * LIMIT) is True
    assert outcome(ValueProps.counts == [near], counts=[count]) is False
    # The other way around, with the integer in the rule.
    assert outcome(ValueProps.ratio == count, ratio=near) is False
    assert outcome(ValueProps.ratio.in_([count]), ratio=near) is False
    integers: list[Any] = [count]
    assert outcome(ValueProps.ratios == integers, ratios=[near]) is False


def test_an_integer_given_to_a_float_property_is_not_rounded() -> None:
    integers: list[Any] = [LIMIT]
    assert outcome(ValueProps.ratio > LIMIT, ratio=LIMIT + 1) is True
    assert outcome(ValueProps.ratio == LIMIT + 1, ratio=LIMIT + 1) is True
    assert outcome(ValueProps.ratios == integers, ratios=[LIMIT + 1]) is False
