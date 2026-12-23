"""Rule conditions from the Python expression to the threat (chapter 8.4)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from helpers import analysis_problems
from threatweaver import (
    Asset,
    Expr,
    Flow,
    FlowProps,
    Model,
    Process,
    ProcessProps,
    Profile,
    Prop,
    Rule,
    analyze,
    prop,
    request_response,
)


class ValueProps(ProcessProps):
    ratio: Prop[float] = prop()
    count: Prop[int] = prop()
    ratios: Prop[list[float]] = prop()
    counts: Prop[list[int]] = prop()
    flag: Prop[bool | None] = prop()
    other: Prop[bool] = prop()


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


# -- an optional bool that is None ----------------------------------------------

FLAG: Expr[Any] = ValueProps.flag
"""pyright doesn't take an `Expr[bool | None]` for a condition."""


@pytest.mark.parametrize(
    ("when", "expected"),
    [
        (FLAG, None),
        (~FLAG, None),
        (FLAG & ValueProps.other, None),
        (ValueProps.other & FLAG, None),
        (FLAG & ~ValueProps.other, False),
        (~ValueProps.other & FLAG, False),
        (FLAG | ValueProps.other, True),
        (ValueProps.other | FLAG, True),
        (FLAG | ~ValueProps.other, None),
        (~ValueProps.other | FLAG, None),
        (FLAG == None, True),  # noqa: E711
        (FLAG != None, False),  # noqa: E711
        (FLAG == True, False),  # noqa: E712
        (FLAG == False, False),  # noqa: E712
        (FLAG.is_set(), True),
    ],
)
def test_a_flag_that_is_none_is_unknown_as_a_condition(
    when: Expr[bool], expected: bool | None
) -> None:
    assert outcome(when, flag=None, other=True) is expected


class Reviewed(Asset):
    approved: Prop[bool | None] = prop()


@pytest.mark.parametrize(
    ("approvals", "expected_any", "expected_all"),
    [
        ([None], None, None),
        ([None, True], True, None),
        ([None, False], None, False),
    ],
)
def test_a_flag_that_is_none_is_unknown_in_a_predicate(
    approvals: list[bool | None], expected_any: bool | None, expected_all: bool | None
) -> None:
    approved: Expr[Any] = Reviewed.approved
    reviewed = Flow.data.of_type(Reviewed)
    request, response = request_response(
        "f",
        "F",
        Process("a", "A"),
        Process("b", "B"),
        response_data=[
            Reviewed(f"d{index}", "D", approved=value)
            for index, value in enumerate(approvals)
        ],
    )
    for predicate, expected in [
        (reviewed.any(approved), expected_any),
        (reviewed.all(approved), expected_all),
    ]:
        # On the flow itself, and on the counterpart of its pair.
        for when, flow in [
            (predicate, response),
            (Flow.pair.where(predicate), request),
        ]:
            rule = Rule(id="r", target=Flow, title="T", when=when)
            profile = Profile("q", rules=[rule])
            threats = analyze(Model("m", "M", flows=[request], profile=profile)).threats
            found = {threat.element_id: threat.undecided for threat in threats}
            if expected is False:
                assert flow.id not in found
            else:
                assert found[flow.id] is (expected is None)


def test_a_literal_none_is_a_mistake_in_a_condition() -> None:
    nothing: Any = None
    assert analysis_problems(model_with(ValueProps.other | nothing)) == [
        "rule 'r': 'or' needs a bool, got none"
    ]


# -- a pair or a relation that isn't asked anything -----------------------------

# Python would drop the left side of `and`, and `==` would be plain `False`.
PAIR_MISUSE = "a pair has no value of its own, use is_set() or where()"
RELATION_MISUSE = "a relation has no value of its own, use any() or all()"
MISUSES: dict[str, Callable[[Any], object]] = {
    "and": lambda related: related and FlowProps.encrypted,
    "or": lambda related: related or FlowProps.encrypted,
    "not": lambda related: not related,
    "if": lambda related: 1 if related else 2,
    "== None": lambda related: related == None,  # noqa: E711
    "!= None": lambda related: related != None,  # noqa: E711
    "== []": lambda related: related == [],
    "None ==": lambda related: None == related,  # noqa: E711, SIM300
    "in": lambda related: related in [None],
}


@pytest.mark.parametrize("misuse", MISUSES)
@pytest.mark.parametrize(
    ("related", "message"),
    [
        (Flow.pair, PAIR_MISUSE),
        (Flow.data, RELATION_MISUSE),
        (Flow.affected_assets, RELATION_MISUSE),
        (Flow.data.of_type(Reviewed), RELATION_MISUSE),
    ],
    ids=["pair", "data", "affected_assets", "of_type"],
)
def test_a_pair_or_a_relation_is_no_value(
    related: Any, message: str, misuse: str
) -> None:
    with pytest.raises(TypeError) as raised:
        MISUSES[misuse](related)
    assert str(raised.value) == message


def test_a_pair_and_a_relation_say_what_they_are() -> None:
    owner = repr(Flow)
    assert repr(Flow.pair) == f"PairExpr(rel, ({owner}, 'pair'))"
    assert repr(Flow.data) == f"ListExpr(rel, ({owner}, 'data'))"
    # Also in the message for a relation as an operand.
    operand: Any = Flow.data
    rule = Rule(id="r", target=Flow, title="T", when=FlowProps.encrypted & operand)
    model = Model("m", "M", profile=Profile("q", rules=[rule]))
    assert analysis_problems(model) == [f"rule 'r': unsupported literal {Flow.data!r}"]


# -- list literals ---------------------------------------------------------------


@pytest.mark.parametrize("literal", [[["x"], []], [[], ["x"]]])
@pytest.mark.parametrize("value", [[], [1]])
def test_the_items_of_a_list_literal_are_checked_in_any_order(
    literal: Any, value: list[int]
) -> None:
    assert analysis_problems(
        model_with(ValueProps.counts.in_(literal), counts=value)
    ) == ["rule 'r': can't look for list of int in a list of list of str"]
