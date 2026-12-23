"""Rule conditions from the Python expression to the threat (chapter 8.4)."""

from __future__ import annotations

import functools
from collections.abc import Callable, Sequence
from enum import Enum, IntEnum, IntFlag, StrEnum
from typing import Any

import pytest

from helpers import analysis_problems, lowering_problems
from threatweaver import (
    Asset,
    Control,
    Expr,
    Flow,
    FlowProps,
    Level,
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
from threatweaver._lower import lower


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


# -- enums whose members are also strings or numbers -------------------------------


class Color(StrEnum):
    RED = "red"
    BLUE = "blue"


class Size(IntEnum):
    SMALL = 10
    LARGE = 20


class Shape(str, Enum):  # noqa: UP042
    ROUND = "round"
    FLAT = "flat"


class MixedEnumProps(ProcessProps):
    color: Prop[Color] = prop(default=Color.RED)
    size: Prop[Size] = prop(default=Size.SMALL)
    shape: Prop[Shape] = prop(default=Shape.ROUND)
    maybe: Prop[Color | None] = prop(default=None)
    colors: Prop[list[Color]] = prop(default=[Color.RED])
    text: Prop[str] = prop(default="red")
    maybe_text: Prop[str | None] = prop(default="red")
    texts: Prop[list[str]] = prop(default=["red"])
    number: Prop[int] = prop(default=10)
    ratio: Prop[float] = prop(default=10.0)


class MixedEnumProcess(Process[MixedEnumProps]):
    pass


def mixed_outcome(when: Expr[bool], **values: Any) -> bool:
    rule = Rule(id="r", target=MixedEnumProcess, title="T", when=when)
    process = MixedEnumProcess("p", "P", MixedEnumProps(**values))
    model = Model("m", "M", elements=[process], profile=Profile("q", rules=[rule]))
    return len(analyze(model).threats) == 1


@pytest.mark.parametrize(
    ("when", "matching", "other"),
    [
        (MixedEnumProps.color == Color.RED, Color.RED, Color.BLUE),
        (Color.RED == MixedEnumProps.color, Color.RED, Color.BLUE),  # noqa: SIM300
        (MixedEnumProps.color != Color.RED, Color.BLUE, Color.RED),
        (MixedEnumProps.color.is_(Color.RED), Color.RED, Color.BLUE),
        (MixedEnumProps.color.in_([Color.RED]), Color.RED, Color.BLUE),
        (MixedEnumProps.color >= Color.BLUE, Color.BLUE, Color.RED),
    ],
)
def test_a_member_of_a_str_enum_is_a_member(
    when: Expr[bool], matching: Color, other: Color
) -> None:
    assert mixed_outcome(when, color=matching)
    assert not mixed_outcome(when, color=other)


@pytest.mark.parametrize(
    ("when", "matching", "other"),
    [
        (MixedEnumProps.size == Size.LARGE, Size.LARGE, Size.SMALL),
        (Size.LARGE == MixedEnumProps.size, Size.LARGE, Size.SMALL),  # noqa: SIM300
        (MixedEnumProps.size >= Size.LARGE, Size.LARGE, Size.SMALL),
        (Size.LARGE <= MixedEnumProps.size, Size.LARGE, Size.SMALL),  # noqa: SIM300
        (MixedEnumProps.size < Size.LARGE, Size.SMALL, Size.LARGE),
        (MixedEnumProps.size.in_([Size.LARGE]), Size.LARGE, Size.SMALL),
    ],
)
def test_a_member_of_an_int_enum_is_a_member(
    when: Expr[bool], matching: Size, other: Size
) -> None:
    assert mixed_outcome(when, size=matching)
    assert not mixed_outcome(when, size=other)


def test_other_places_of_a_member_with_a_plain_value() -> None:
    assert mixed_outcome(MixedEnumProps.color == Color.RED)  # the default
    assert mixed_outcome(MixedEnumProps.shape == Shape.ROUND)
    assert mixed_outcome(MixedEnumProps.maybe == Color.BLUE, maybe=Color.BLUE)
    assert mixed_outcome(MixedEnumProps.colors == [Color.RED])
    assert not mixed_outcome(MixedEnumProps.colors == [Color.RED], colors=[Color.BLUE])


@pytest.mark.parametrize(
    ("when", "values"),
    [
        (MixedEnumProps.text == Color.BLUE, {"text": "blue"}),
        (Color.BLUE == MixedEnumProps.text, {"text": "blue"}),  # noqa: SIM300
        (MixedEnumProps.text.in_([Color.BLUE, "green"]), {"text": "blue"}),
        (MixedEnumProps.text == "blue", {"text": Color.BLUE}),
        (MixedEnumProps.maybe_text == Color.BLUE, {"maybe_text": "blue"}),
        (MixedEnumProps.texts == [Color.BLUE], {"texts": ["blue"]}),
        (MixedEnumProps.number == Size.LARGE, {"number": 20}),
        (MixedEnumProps.number >= Size.LARGE, {"number": 20}),
        (Size.LARGE <= MixedEnumProps.number, {"number": 20}),  # noqa: SIM300
        (MixedEnumProps.number.in_([Size.LARGE, 7]), {"number": 20}),
        (MixedEnumProps.number == 20, {"number": Size.LARGE}),
        (MixedEnumProps.ratio >= Size.LARGE, {"ratio": 20.0}),
        (MixedEnumProps.ratio == 20.0, {"ratio": Size.LARGE}),
    ],
)
def test_a_member_still_compares_with_a_property_of_its_plain_type(
    when: Expr[bool], values: dict[str, Any]
) -> None:
    assert not mixed_outcome(when)
    assert mixed_outcome(when, **values)


def test_a_plain_value_is_no_member() -> None:
    plain: Any = "red"
    rule = Rule(
        id="r", target=MixedEnumProcess, title="T", when=MixedEnumProps.color == plain
    )
    assert analysis_problems(Model("m", "M", profile=Profile("q", rules=[rule]))) == [
        f"rule 'r': can't compare enum {__name__}.Color with str"
    ]


class Access(IntFlag):
    READ = 1
    WRITE = 2


class NamedAccess(IntFlag):
    NONE = 0
    READ = 1
    WRITE = 2
    FULL = 3


class AccessProps(ProcessProps):
    access: Prop[Access] = prop(default=Access.READ)
    named: Prop[NamedAccess] = prop(default=NamedAccess.NONE)
    number: Prop[int] = prop(default=3)


class AccessProcess(Process[AccessProps]):
    pass


def access_model(props: AccessProps | None = None, **arguments: Any) -> Model[Any]:
    rule = Rule(id="r", target=AccessProcess, title="T", **arguments)
    return Model(
        "m",
        "M",
        elements=[AccessProcess("p", "P", props or AccessProps())],
        profile=Profile("q", rules=[rule]),
    )


NO_ACCESS, FULL_ACCESS = Access(0), Access.READ | Access.WRITE


@pytest.mark.parametrize(
    ("model", "where"),
    [
        (access_model(when=AccessProps.access == NO_ACCESS), "rule 'r'"),
        (access_model(when=AccessProps.access.in_([NO_ACCESS])), "rule 'r'"),
        (access_model(category=NO_ACCESS), "rule 'r'"),
        (access_model(addressed_by=[NO_ACCESS, Access.READ]), "rule 'r'"),
        (access_model(AccessProps(access=NO_ACCESS)), "'p' property 'access'"),
        (
            Model(
                "m",
                "M",
                elements=[
                    Process(
                        "p",
                        "P",
                        controls=[Control("c", "C", kinds=[NO_ACCESS, Access.READ])],
                    )
                ],
            ),
            "control 'c'",
        ),
    ],
)
def test_a_flag_without_a_name_is_a_problem(model: Model[Any], where: str) -> None:
    assert lowering_problems(model) == [
        f"{where}: <Access: 0> is not a named member of Access"
    ]


def test_a_combination_of_flags_without_a_name_is_a_problem() -> None:
    model = access_model(
        AccessProps(access=FULL_ACCESS), when=AccessProps.access == FULL_ACCESS
    )
    assert lowering_problems(model) == [
        f"{where}: <Access.READ|WRITE: 3> is not a named member of Access"
        for where in ("'p' property 'access'", "rule 'r'")
    ]


def test_flags_with_a_name_and_flags_as_numbers_are_accepted() -> None:
    for props, when in (
        (AccessProps(), AccessProps.named == NamedAccess.NONE),
        (AccessProps(named=NamedAccess.FULL), AccessProps.named == NamedAccess.FULL),
        (AccessProps(named=NamedAccess.FULL), AccessProps.named > NamedAccess.WRITE),
        (AccessProps(), AccessProps.number == FULL_ACCESS),
    ):
        assert len(analyze(access_model(props, when=when)).threats) == 1
    model = access_model(addressed_by=[NamedAccess.FULL], category=NamedAccess.NONE)
    assert analyze(model).threats[0].category is NamedAccess.NONE


def test_a_category_and_control_kinds_may_have_plain_values() -> None:
    rule = Rule(
        id="r",
        target=Process,
        title="T",
        category=Color.RED,
        addressed_by=[Color.BLUE, Size.SMALL],
    )
    control = Control("c", "C", kinds=[Size.SMALL])
    model = Model(
        "m",
        "M",
        elements=[Process("p", "P", controls=[control])],
        profile=Profile("q", rules=[rule]),
    )
    (threat,) = analyze(model).threats
    assert threat.category is Color.RED
    assert [view.kinds for view in threat.relevant_controls] == [(Size.SMALL,)]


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
    "expression ==": lambda related: FlowProps.encrypted == related,
    "expression !=": lambda related: FlowProps.encrypted != related,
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


# -- long chains and deep nesting --------------------------------------------------

TOO_DEEP = "rule 'r': the condition is nested too deeply, simplify it or split the rule"


def both(left: Any, right: Any) -> Any:
    return left & right


def either(left: Any, right: Any) -> Any:
    return left | right


def chain(
    connect: Callable[[Any, Any], Any], operands: Sequence[Expr[bool]]
) -> Expr[bool]:
    """The operands connected from left to right, as `a & b & c` does it."""
    return functools.reduce(connect, operands)


def alternating(leaf: Expr[bool], depth: int) -> Expr[bool]:
    """`((leaf | leaf) & leaf) | ...`, which has no chain to balance."""
    when = leaf
    for index in range(depth):
        when = when & leaf if index % 2 else when | leaf
    return when


def lowered(when: Expr[bool]) -> dict[str, Any]:
    return lower(model_with(when))["rules"][0]["when"]


def counts_in(ir: dict[str, Any], op: str) -> list[int]:
    """The numbers that a chain of `count == number` compares, in its order."""
    if ir["op"] != op:
        return [ir["args"][1]["value"]["value"]]
    return [number for side in ir["args"] for number in counts_in(side, op)]


def depth_of(ir: dict[str, Any], op: str) -> int:
    if ir["op"] != op:
        return 0
    return 1 + max(depth_of(side, op) for side in ir["args"])


@pytest.mark.parametrize("length", [61, 62, 63, 200, 3000])
def test_a_chain_can_have_any_length(length: int) -> None:
    others = [ValueProps.count != number for number in range(1, length)]
    match = ValueProps.count == 0
    # The last operand decides, so none may get lost.
    assert outcome(chain(both, [*others, match]), count=0) is True
    assert outcome(chain(both, [*others, ~match]), count=0) is False
    assert (
        outcome(chain(either, [*(~other for other in others), match]), count=0) is True
    )
    assert (
        outcome(chain(either, [*(~other for other in others), ~match]), count=0)
        is False
    )
    assert outcome(chain(both, [*others, match])) is None


@pytest.mark.parametrize(("connect", "op"), [(both, "and"), (either, "or")])
def test_a_long_chain_is_a_balanced_tree_in_the_same_order(
    connect: Callable[[Any, Any], Any], op: str
) -> None:
    operands = [ValueProps.count == number for number in range(1000)]
    from_the_left = chain(connect, operands)
    from_the_right = functools.reduce(
        lambda right, left: connect(left, right), reversed(operands)
    )
    halves = connect(chain(connect, operands[:300]), chain(connect, operands[300:]))
    for when in (from_the_left, from_the_right, halves):
        ir = lowered(when)
        assert counts_in(ir, op) == list(range(1000))
        assert depth_of(ir, op) == 10


def test_a_chain_that_fits_keeps_its_tree() -> None:
    operands = [ValueProps.count == number for number in range(61)]
    ir = lowered(chain(both, operands))
    assert depth_of(ir, "and") == 60
    assert counts_in(ir, "and") == list(range(61))


def test_long_chains_below_other_operators_are_balanced() -> None:
    numbers = [ValueProps.count != number for number in range(1, 100)]
    assert outcome(~chain(both, numbers), count=0) is False
    assert outcome(~chain(either, [~number for number in numbers]), count=0) is True
    level = Asset.confidentiality
    predicate = chain(both, [level != Level.HIGH, *[level.is_set()] * 100])
    data = [Asset("d", "D", confidentiality=Level.LOW)]
    ends = Process("a", "A"), Process("b", "B")
    pair = request_response("f", "F", *ends, response_data=data)
    for when, flow in [
        (Flow.data.any(predicate), pair.response),
        (Flow.pair.where(Flow.data.any(predicate)), pair.request),
    ]:
        rule = Rule(id="r", target=Flow, title="T", when=when)
        profile = Profile("q", rules=[rule])
        analysis = analyze(Model("m", "M", flows=[*pair], profile=profile))
        assert [threat.element_id for threat in analysis.threats] == [flow.id]


def test_a_deep_operand_of_a_chain_that_fits_is_not_moved_down() -> None:
    # Balancing would put the last operand of the chain below four operators.
    deep = alternating(ValueProps.other, 60)
    when = chain(both, [ValueProps.other] * 16) & deep
    assert outcome(when, other=True) is True


@pytest.mark.parametrize(
    ("before", "after"), [(62, 0), (0, 62), (31, 31), (62, 62), (3000, 0), (1500, 1500)]
)
def test_a_deep_operand_of_a_long_chain_stays_near_the_top(
    before: int, after: int
) -> None:
    # It ends with `|`, so it is one operand of the chain. Two operators fit
    # above it, one for each side.
    deep = alternating(ValueProps.other, 59)
    others = [ValueProps.count != number for number in range(1, before + after + 1)]
    operands = [*others[:before], deep, *others[before:]]
    when = chain(both, operands)
    assert outcome(when, other=True, count=0) is True
    assert outcome(when, other=False, count=0) is False
    assert outcome(when, other=True, count=before + after) is False


NEAREST_LEAVES: dict[str, tuple[Expr[bool], int]] = {
    "property": (ValueProps.other, 61),
    "comparison": (ValueProps.count == 1, 60),
    "list": (ValueProps.count.in_([1]), 59),
    "empty list": (ValueProps.count.in_([]), 59),
}
"""Leaves, and how many alternating operators fit above each."""


@pytest.mark.parametrize("leaf", NEAREST_LEAVES)
def test_nesting_that_is_too_deep_names_the_rule(leaf: str) -> None:
    condition, limit = NEAREST_LEAVES[leaf]
    analyze(model_with(alternating(condition, limit), count=1, other=True))
    for depth in (limit + 1, 3000):
        model = model_with(alternating(condition, depth), count=1, other=True)
        assert lowering_problems(model) == [TOO_DEEP]


def test_a_deeply_nested_list_literal_names_the_rule() -> None:
    nested: Any = []
    for _ in range(3000):
        nested = [nested]
    endless: list[Any] = []
    endless.append(endless)
    for literal in (nested, endless):
        model = model_with(ValueProps.counts == literal)
        assert lowering_problems(model) == [TOO_DEEP]


@pytest.mark.parametrize("position", [0, 50, 99])
def test_the_wrong_operands_of_a_long_chain_are_all_reported_in_order(
    position: int,
) -> None:
    operands: list[Any] = [ValueProps.other] * 100
    operands[position] = ValueProps.count == b"first"
    operands.append(ValueProps.count == b"second")
    assert lowering_problems(model_with(chain(both, operands))) == [
        "rule 'r': unsupported literal b'first'",
        "rule 'r': unsupported literal b'second'",
    ]
    # The same for the problems that the core finds.
    operands[position] = ValueProps.count
    operands[100] = ValueProps.ratio
    assert analysis_problems(model_with(chain(either, operands))) == [
        "rule 'r': 'or' needs a bool, got int",
        "rule 'r': 'or' needs a bool, got float",
    ]


def test_problems_above_nesting_that_is_too_deep_are_reported_with_it() -> None:
    wrong: Any = b"x"
    when = alternating(ValueProps.other, 100) & (ValueProps.count == wrong)
    assert lowering_problems(model_with(when)) == [
        TOO_DEEP,
        "rule 'r': unsupported literal b'x'",
    ]
