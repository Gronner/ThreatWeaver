"""Arguments of a wrong type or with an impossible value (chapter 8.11).

They are problems that name their object, never an error of Python and never a
problem of the IR.
"""

from __future__ import annotations

from collections.abc import Callable
from enum import Enum
from pathlib import Path
from typing import Any

import pytest

import threatweaver.profiles.simple
from helpers import TWIN, analysis_problems, duplicate_id, problems_of
from threatweaver import (
    Accept,
    Assessment,
    Asset,
    Assumption,
    Boundary,
    Component,
    Control,
    DataStore,
    Eliminate,
    Flow,
    FlowProps,
    LintConfig,
    LintLevel,
    ManualThreat,
    Mitigate,
    Model,
    ModelError,
    Process,
    ProcessProps,
    Profile,
    Prop,
    RiskLevel,
    Rule,
    SimpleRating,
    Transfer,
    Treatment,
    Verification,
    analyze,
    prop,
)
from threatweaver.rating import (
    Lookup,
    Matrix,
    Max,
    Scale,
    SimpleResidual,
    Step,
    Thresholds,
    composed_scheme,
)

RULE = Rule(id="r", target=Process, title="t")
TLS = Control("tls", "TLS")
VPN = Assumption("vpn", "VPN")
P = Process("p", "P", controls=[TLS])
RATING = SimpleRating(level=RiskLevel.HIGH)
RESIDUAL = SimpleRating.residual(level=RiskLevel.LOW)
ENTRY = "assessment entry 'r@p'"


def small_model(**arguments: Any) -> Model[Any]:
    given: dict[str, Any] = {
        "elements": [P],
        "profile": Profile("x", rules=[RULE]),
        "assumptions": [VPN],
        **arguments,
    }
    return Model("m", "M", **given)


def assessed(model: Model[Any], treatment: Treatment[Any]) -> Assessment[Any]:
    assessment = Assessment(model)
    assessment.threat(RULE, P).rate(RATING).treat(treatment)
    return assessment


# -- something else than a list ---------------------------------------------------


def rule_problems(**arguments: Any) -> list[str]:
    rule = Rule(id="r", target=Process, title="t", **arguments)
    return analysis_problems(small_model(profile=Profile("x", rules=[rule])))


def threat_problems(**arguments: Any) -> list[str]:
    threat = ManualThreat("t", "T", element=P, **arguments)
    return analysis_problems(small_model(threats=[threat]))


def element_problems(cls: type[Process[Any]], **arguments: Any) -> list[str]:
    return analysis_problems(Model("m", "M", elements=[cls("q", "Q", **arguments)]))


def flow_problems(data: Any) -> list[str]:
    return analysis_problems(Model("m", "M", flows=[Flow("f", "F", P, P, data=data)]))


def store_problems(data: Any) -> list[str]:
    store = DataStore("d", "D", data=data)
    return analysis_problems(Model("m", "M", elements=[store]))


def control_problems(**arguments: Any) -> list[str]:
    control = Control("c", "C", **arguments)
    element = Process("q", "Q", controls=[control])
    return analysis_problems(Model("m", "M", elements=[element]))


def assumption_problems(**arguments: Any) -> list[str]:
    assumption = Assumption("a", "A", **arguments)
    return analysis_problems(Model("m", "M", assumptions=[assumption]))


def boundary_problems(children: Any) -> list[str]:
    boundary = Boundary("b", "B", children)
    return analysis_problems(Model("m", "M", boundaries=[boundary]))


def treatment_problems(cls: Callable[..., Treatment[Any]], **more: Any) -> list[str]:
    model = small_model()
    return analysis_problems(model, assessed(model, cls("Because.", **more)))


def verification_problems(evidence: Any) -> list[str]:
    model = small_model()
    assessment = Assessment(model)
    assessment.threat(RULE, P).rate(RATING).treat(Transfer("Because.")).verify(
        Verification(evidence=evidence)
    )
    return analysis_problems(model, assessment)


WRONG: Any = TLS
"""One object where a list is expected, the most likely mistake."""


@pytest.mark.parametrize(
    ("problems", "expected"),
    [
        (lambda: element_problems(Process, controls=WRONG), "'q': LIST controls"),
        (lambda: element_problems(Process, assets=WRONG), "'q': LIST assets"),
        (lambda: flow_problems(WRONG), "'f': LIST assets"),
        (lambda: store_problems(WRONG), "'d': LIST assets"),
        (lambda: control_problems(kinds=WRONG), "control 'c': LIST enum members"),
        (
            lambda: control_problems(evidence=WRONG),
            "control 'c': evidence must be a list of strings",
        ),
        (
            lambda: assumption_problems(relates_to=WRONG),
            "assumption 'a': LIST model elements",
        ),
        (
            lambda: assumption_problems(evidence=WRONG),
            "assumption 'a': evidence must be a list of strings",
        ),
        (lambda: boundary_problems(WRONG), "boundary 'b': LIST model elements"),
        (lambda: rule_problems(addressed_by=WRONG), "rule 'r': LIST enum members"),
        (
            lambda: rule_problems(references=WRONG),
            "rule 'r': references must be a list of strings",
        ),
        (
            lambda: threat_problems(addressed_by=WRONG),
            "manual threat 't': LIST enum members",
        ),
        (
            lambda: threat_problems(references=WRONG),
            "manual threat 't': references must be a list of strings",
        ),
        (
            lambda: analysis_problems(small_model(profile=Profile("x", rules=WRONG))),
            "profile 'x': LIST rules",
        ),
        *(
            (
                lambda name=name: analysis_problems(small_model(**{name: WRONG})),
                f"model 'm': LIST {items}",
            )
            for name, items in {
                "flows": "model elements",
                "elements": "model elements",
                "components": "model elements",
                "boundaries": "model elements",
                "assumptions": "assumptions",
                "threats": "manual threats",
                "assets": "assets",
            }.items()
        ),
        (
            lambda: treatment_problems(Mitigate, residual=RESIDUAL, controls=WRONG),
            f"{ENTRY}: LIST controls",
        ),
        *(
            (
                lambda cls=cls, more=more: treatment_problems(
                    cls, assumptions=WRONG, **more
                ),
                f"{ENTRY}: LIST assumptions",
            )
            for cls, more in (
                (Accept, {}),
                (Mitigate, {"residual": RESIDUAL}),
                (Transfer, {}),
                (Eliminate, {"change_reference": "ADR-1"}),
            )
        ),
        (
            lambda: treatment_problems(Accept, references=WRONG),
            f"{ENTRY}, treatment: references must be a list of strings",
        ),
        (
            lambda: verification_problems(WRONG),
            f"{ENTRY}, verification: evidence must be a list of strings",
        ),
    ],
)
def test_one_object_instead_of_a_list_is_a_problem(
    problems: Callable[[], list[str]], expected: str
) -> None:
    expected = expected.replace("LIST", "expected a list of")
    assert problems() == [f"{expected}, got Control('tls')"]


@pytest.mark.parametrize("value", [5, None])
def test_a_number_or_none_instead_of_a_list_is_a_problem(value: Any) -> None:
    assert element_problems(Process, controls=value) == [
        f"'q': expected a list of controls, got {value}"
    ]


@pytest.mark.parametrize(
    ("name", "items"),
    [
        ("elements", "elements"),
        ("flows", "flows"),
        ("components", "components"),
        ("controls", "controls"),
        ("assets", "assets"),
    ],
)
def test_a_component_raises_for_something_else_than_a_list(
    name: str, items: str
) -> None:
    wrong: dict[str, Any] = {name: 5}
    assert problems_of(lambda: Component("c", "C", **wrong)) == [
        f"component 'c': expected a list of {items}, got 5"
    ]


@pytest.mark.parametrize("ports", [5, "api", [P], 0])
def test_the_ports_of_a_component_must_be_a_mapping(ports: Any) -> None:
    assert problems_of(lambda: Component("c", "C", elements=[], ports=ports)) == [
        "component 'c': the ports must be a mapping of names to elements,"
        f" got {ports!r}"
    ]


def test_a_derived_profile_reports_something_else_than_a_list() -> None:
    wrong: Any = RULE
    profile = Profile("x", rules=[])
    assert problems_of(
        lambda: profile.derive("y", add=wrong, replace=wrong, remove=wrong)
    ) == [
        "profile 'y': remove: expected a list of rules or rule IDs, got Rule('r')",
        "profile 'y': replace: expected a list of rules, got Rule('r')",
        "profile 'y': add: expected a list of rules, got Rule('r')",
    ]


def test_a_wrong_child_of_two_boundaries_is_reported_once() -> None:
    children: list[Any] = [3]
    boundaries = [Boundary(id, "B", children) for id in ("a", "b")]
    assert analysis_problems(Model("m", "M", boundaries=boundaries)) == [
        "3 is not a model element"
    ]


# -- iterators ---------------------------------------------------------------------


def iterated(*items: Any) -> Any:
    return iter(items)


@pytest.mark.parametrize(
    "make",
    [
        lambda: Accept("A", references=iterated("R1"), assumptions=iterated(VPN)),
        lambda: Mitigate(
            "M",
            residual=RESIDUAL,
            references=iterated("R1"),
            assumptions=iterated(VPN),
            controls=iterated(TLS),
        ),
        lambda: Transfer("T", references=iterated("R1"), assumptions=iterated(VPN)),
        lambda: Eliminate(
            "E",
            change_reference="ADR-1",
            references=iterated("R1"),
            assumptions=iterated(VPN),
        ),
    ],
)
def test_an_iterator_given_to_a_treatment_is_read_once(
    make: Callable[[], Treatment[Any]],
) -> None:
    model = small_model()
    assessment = assessed(model, make())
    for _ in range(2):
        treatment = analyze(model, assessment).threats[0].treatment
        assert treatment is not None
        assert treatment.references == ("R1",)
        assert [assumption.id for assumption in treatment.assumptions] == ["vpn"]
        controls = [control.id for control in treatment.controls]
        assert controls == (["tls"] if treatment.kind == "mitigate" else [])


def test_an_iterator_given_to_a_verification_is_read_once() -> None:
    model = small_model()
    assessment = Assessment(model)
    assessment.threat(RULE, P).rate(RATING).treat(Transfer("T")).verify(
        Verification(evidence=iterated("TEST-1"))
    )
    for _ in range(2):
        verification = analyze(model, assessment).threats[0].verification
        assert verification is not None
        assert verification.evidence == ("TEST-1",)


def test_a_treatment_does_not_change_with_the_list_it_was_given() -> None:
    references = ["R1"]
    treatment = Accept("A", references=references)
    references.append("R2")
    assert treatment.references == ["R1"]


def test_a_treatment_with_tuples_stays_hashable() -> None:
    first, second = (Accept("A", references=("R1",)) for _ in range(2))
    assert len({first, second}) == 1


# -- the objects of an analysis ----------------------------------------------------


def test_a_model_rejects_a_list_of_two_profiles() -> None:
    profiles = [Profile("first", rules=[RULE]), Profile("second", rules=[])]
    assert analysis_problems(small_model(profile=profiles)) == [
        f"model 'm': the profile must be a Profile, got {profiles!r}"
    ]


def test_a_module_as_the_profile_names_the_profile_in_it() -> None:
    module: Any = threatweaver.profiles.simple
    assert analysis_problems(small_model(profile=module)) == [
        f"model 'm': the profile must be a Profile, got {module!r}"
        " (did you mean its 'profile'?)"
    ]


def test_a_wrong_profile_is_no_second_problem_of_an_entry() -> None:
    model = small_model(profile="simple")
    assert analysis_problems(model, assessed(model, Accept("A"))) == [
        "model 'm': the profile must be a Profile, got 'simple'"
    ]


def test_something_else_than_a_model_is_a_problem() -> None:
    call: Any = analyze
    model = small_model()
    assert problems_of(lambda: call(None)) == ["the model must be a Model, got None"]
    swapped = (
        "the model must be a Model, got Assessment(Model('m')) (the model is the first"
        " argument, the assessment the second)"
    )
    assert problems_of(lambda: call(Assessment(model))) == [swapped]
    assert problems_of(lambda: call(Assessment(model), model)) == [swapped]


def test_something_else_than_an_assessment_is_a_problem() -> None:
    wrong: Any = "assessment"
    model = small_model()
    assert analysis_problems(model, wrong) == [
        "the assessment must be an Assessment, got 'assessment'"
    ]
    assert analysis_problems(model, Assessment(wrong)) == [
        "the assessment must be created for a Model, got 'assessment'"
    ]


def test_something_else_than_a_verification_is_a_problem() -> None:
    model = small_model()
    assessment = assessed(model, Transfer("T"))
    wrong: Any = "me"
    assessment.entries[0].verify(wrong)
    assert analysis_problems(model, assessment) == [
        f"{ENTRY}: 'me' is not a verification"
    ]


def test_something_else_than_a_lint_configuration_is_a_problem() -> None:
    wrong: Any = 5
    profile = Profile("x", rules=[RULE], lints=wrong)
    model = small_model(profile=profile, lints=wrong)
    assert problems_of(lambda: analyze(model, lints=wrong)) == [
        "profile 'x': the lints must be a LintConfig, got 5",
        "model 'm': the lints must be a LintConfig, got 5",
        "analyze: the lints must be a LintConfig, got 5",
    ]
    assert problems_of(lambda: profile.derive("y", lints=wrong)) == [
        "profile 'x': the lints must be a LintConfig, got 5",
        "profile 'y': the lints must be a LintConfig, got 5",
    ]


def test_lint_levels_that_are_no_mapping_are_a_problem() -> None:
    wrong: Any = 5
    assert analysis_problems(small_model(lints=LintConfig(wrong))) == [
        "model 'm': the levels of the lints must be a mapping, got 5"
    ]


class LintLike:
    """Looks like the ID of a lint in a message, but isn't a string."""

    def __str__(self) -> str:
        raise ValueError("no text")

    def __repr__(self) -> str:
        return "unassessed-threat"


@pytest.mark.parametrize("key", [LintLike(), Path("unassessed-threat"), 5])
def test_the_id_of_a_lint_must_be_a_string(key: Any) -> None:
    lints = LintConfig({key: LintLevel.WARN})
    problem = f"the ID of a lint must be a string, got {key!r}"
    model = small_model(profile=Profile("x", rules=[RULE], lints=lints), lints=lints)
    assert problems_of(lambda: analyze(model, lints=lints)) == [
        f"profile 'x': {problem}",
        f"model 'm': {problem}",
        f"analyze: {problem}",
    ]
    profile = Profile("x", rules=[RULE])
    assert problems_of(lambda: profile.derive("y", lints=lints)) == [
        f"profile 'y': {problem}"
    ]


API: Any = Path("api")


@pytest.mark.parametrize("ids", [(API, "api"), ("api", API)])
def test_an_id_that_is_no_string_is_no_duplicate(ids: tuple[Any, Any]) -> None:
    def named(*problems: str) -> list[str]:
        return [
            f"{problem} has an ID that is not a string: {API!r}" for problem in problems
        ]

    rules = [Rule(id=id, target=Process, title="t") for id in ids]
    assert analysis_problems(small_model(profile=Profile("x", rules=rules))) == named(
        f"Rule({API!r})"
    )
    elements = [Process(id, "P") for id in ids]
    assert analysis_problems(Model("m", "M", elements=elements)) == named(
        f"Process({API!r})"
    )
    # Two components with an element of the same ID, which is in both full IDs.
    components = [Component(id, "C", elements=[Process("p", "P")]) for id in ids]
    assert analysis_problems(Model("m", "M", components=components)) == named(
        f"Component({API!r})"
    )
    threats = [ManualThreat("t", "T", element=each.elements[0]) for each in components]
    model = Model("m", "M", components=components, threats=threats)
    assert analysis_problems(model) == named(f"Component({API!r})")


A_THREAT = "expected a threat ID string, a manual threat, or a rule and an element"


@pytest.mark.parametrize("arguments", [(), ("r@p",), (RULE, P), (RULE, "Same.")])
def test_a_duplicate_needs_a_threat_and_a_justification(
    arguments: tuple[Any, ...],
) -> None:
    entry: Any = Assessment(small_model()).threat("r@p")
    with pytest.raises(TypeError) as raised:
        entry.duplicate_of(*arguments)
    assert str(raised.value) == f"{A_THREAT}, and then a justification"


@pytest.mark.parametrize("arguments", [(), (3,), (P, RULE), ("r@p", "Same.")])
def test_an_entry_needs_a_threat(arguments: tuple[Any, ...]) -> None:
    assessment: Any = Assessment(small_model())
    with pytest.raises(TypeError) as raised:
        assessment.threat(*arguments)
    assert str(raised.value) == A_THREAT


def test_an_asset_is_no_list_of_assets() -> None:
    asset: Any = Asset("a", "A")
    assert flow_problems(asset) == ["'f': expected a list of assets, got Asset('a')"]


# -- integers beyond 64 bits --------------------------------------------------------


class NumberProps(ProcessProps):
    count: Prop[int] = prop()
    counts: Prop[list[int]] = prop()
    ratio: Prop[float] = prop()


class Numbered(Process[NumberProps]):
    pass


def numbered(when: Any = None, **values: Any) -> Model[Any]:
    rule = Rule(id="r", target=Numbered, title="t", when=when)
    return Model(
        "m",
        "M",
        elements=[Numbered("p", "P", NumberProps(**values))],
        profile=Profile("x", rules=[rule]),
    )


def matches(when: Any, **values: Any) -> bool:
    return len(analyze(numbered(when, **values)).threats) == 1


LARGEST, SMALLEST = 2**63 - 1, -(2**63)


@pytest.mark.parametrize("value", [LARGEST, SMALLEST])
def test_the_64_bit_integers_are_exact(value: int) -> None:
    assert matches(NumberProps.count == value, count=value)
    assert matches(NumberProps.ratio == value, ratio=value)
    assert not matches(
        NumberProps.count == value, count=value - (1 if value > 0 else -1)
    )


@pytest.mark.parametrize(
    ("value", "digits"),
    [
        (LARGEST + 1, "9223372036854775808"),
        (SMALLEST - 1, "-9223372036854775809"),
        (10**400, "with 1329 bits"),
        (10**5000, "with 16610 bits"),
    ],
    ids=["one more", "one less", "large", "too long to print"],
)
def test_an_integer_property_has_64_bits(value: int, digits: str) -> None:
    problem = f"the integer {digits} doesn't fit into 64 bits"
    assert analysis_problems(numbered(count=value)) == [
        f"'p' property 'count': {problem}"
    ]
    assert analysis_problems(numbered(counts=[1, value])) == [
        f"'p' property 'counts': {problem}"
    ]


INEXACT = [
    (LARGEST + 2, "9223372036854775809"),
    (-(2**64) - 1, "-18446744073709551617"),
    (10**400, "with 1329 bits"),
]


@pytest.mark.parametrize(
    ("value", "digits"), INEXACT, ids=["positive", "negative", "large"]
)
def test_a_float_property_is_never_rounded(value: int, digits: str) -> None:
    problem = (
        f"the integer {digits} doesn't fit into 64 bits, and a float can't hold it"
        " exactly"
    )
    assert analysis_problems(numbered(ratio=value)) == [
        f"'p' property 'ratio': {problem}"
    ]


@pytest.mark.parametrize(
    ("value", "digits"), INEXACT, ids=["positive", "negative", "large"]
)
def test_an_integer_in_a_condition_is_never_rounded(value: int, digits: str) -> None:
    expected = [
        f"rule 'r': the integer {digits} doesn't fit into 64 bits, and a float can't"
        " hold it exactly"
    ]
    assert analysis_problems(numbered(NumberProps.count == value)) == expected
    assert analysis_problems(numbered(NumberProps.ratio < value)) == expected
    assert analysis_problems(numbered(NumberProps.count.in_([1, value]))) == expected


def test_a_large_integer_that_a_float_holds_exactly_is_accepted() -> None:
    assert matches(NumberProps.ratio == 2**64, ratio=2**64)
    assert matches(NumberProps.ratio == 2.0**64, ratio=2**64)
    assert matches(NumberProps.ratio.in_([2**64]), ratio=2**64)
    assert matches(NumberProps.count < 2**64, count=LARGEST)
    assert not matches(NumberProps.count == 2**63, count=LARGEST)


def test_a_wrong_value_that_can_not_be_printed_is_a_problem() -> None:
    model = numbered(count=[10**5000])
    assert analysis_problems(model) == [
        "'p' property 'count': expected int, got a value of the type list that can't be"
        " printed"
    ]


class Huge(Enum):
    ONE = 1
    LARGE = 2**64


class HugeProps(ProcessProps):
    size: Prop[Huge] = prop()


class HugeProcess(Process[HugeProps]):
    pass


def test_the_value_of_an_enum_member_has_64_bits() -> None:
    model = Model("m", "M", elements=[HugeProcess("p", "P", HugeProps(size=Huge.ONE))])
    assert analysis_problems(model) == [
        f"enum '{__name__}.Huge', LARGE: the integer 18446744073709551616 doesn't fit"
        " into 64 bits"
    ]


class HugeScale(Scale):
    LOW = 0
    HIGH = 2**63


def schemed(level: Step, value: Step | None = None, **more: Any) -> Model[Any]:
    arguments: dict[str, Any] = {"levels": RiskLevel, **more}
    scheme = composed_scheme(
        "s",
        rating=SimpleRating,
        residual=SimpleResidual,
        level=level,
        value=value,
        **arguments,
    )
    return Model("m", "M", rating_scheme=scheme)


def test_the_numbers_of_a_rating_scheme_have_64_bits() -> None:
    problem = "the integer 9223372036854775808 doesn't fit into 64 bits"
    table: dict[Scale, int] = dict.fromkeys(RiskLevel, 2**63)
    assert analysis_problems(schemed("level", Lookup("level", table))) == [
        f"rating scheme 's', value: {problem}"
    ]
    bounds = Thresholds("level", below=RiskLevel.LOW, at_least={2**63: RiskLevel.HIGH})
    assert analysis_problems(schemed(bounds)) == [
        f"rating scheme 's', level, a bound: {problem}"
    ]
    levels = Lookup("level", dict.fromkeys(RiskLevel, HugeScale.LOW))
    assert analysis_problems(schemed(levels, levels=HugeScale)) == [
        f"enum '{__name__}.HugeScale', HIGH: {problem}"
    ]


# -- texts that aren't Unicode --------------------------------------------------------

HALF: Any = "x\ud800"
"""What Python makes of a file name that isn't UTF-8, for example."""

NO_CHARACTER = "contains '\\ud800', which is no character but half of a surrogate pair"


def entry_with(record: Callable[[Any], object]) -> list[str]:
    model = small_model()
    assessment = Assessment(model)
    record(assessment)
    return analysis_problems(model, assessment)


@pytest.mark.parametrize(
    ("problems", "expected"),
    [
        (
            lambda: element_problems(Process, description=HALF),
            "'q': the description",
        ),
        (
            lambda: analysis_problems(Model("m", "M", elements=[Process(HALF, "P")])),
            "Process('x\\ud800'): the ID",
        ),
        (lambda: control_problems(evidence=[HALF]), "control 'c': evidence"),
        (
            lambda: analysis_problems(
                Model(
                    "m",
                    "M",
                    components=[
                        Component(
                            "c",
                            "C",
                            elements=[(q := Process("q", "Q"))],
                            ports={HALF: q},
                        )
                    ],
                )
            ),
            "component 'c': the name of a port",
        ),
        (
            lambda: analysis_problems(
                Model(
                    "m",
                    "M",
                    flows=[Flow("f", "F", P, P, props=FlowProps(protocol=HALF))],
                )
            ),
            "'f' property 'protocol': the text",
        ),
        (
            lambda: analysis_problems(
                Model(
                    "m",
                    "M",
                    profile=Profile(
                        "x",
                        rules=[
                            Rule(
                                id="r",
                                target=Flow,
                                title="t",
                                when=FlowProps.protocol == HALF,
                            )
                        ],
                    ),
                )
            ),
            "rule 'r': a text of the condition",
        ),
        (
            lambda: entry_with(lambda a: a.threat(f"r@{HALF}").not_applicable("No.")),
            "assessment entry 'r@x\\ud800': the threat ID",
        ),
        (
            lambda: entry_with(
                lambda a: a.threat(RULE, P).rate(
                    SimpleRating(level=RiskLevel.HIGH.because(HALF))
                )
            ),
            f"{ENTRY}, rating, factor 'level': the rationale",
        ),
        (
            lambda: entry_with(
                lambda a: (
                    a.threat(RULE, P)
                    .rate(RATING)
                    .treat(Transfer("T"))
                    .verify(Verification(["e"], date=HALF))
                )
            ),
            f"{ENTRY}, verification: the date",
        ),
        (
            lambda: analysis_problems(
                small_model(lints=LintConfig({HALF: LintLevel.WARN}))
            ),
            "lint 'x\\ud800': the ID",
        ),
    ],
)
def test_a_text_that_is_not_unicode_is_a_problem(
    problems: Callable[[], list[str]], expected: str
) -> None:
    assert problems() == [f"{expected} {NO_CHARACTER}"]


def test_the_texts_of_a_rating_scheme_are_checked() -> None:
    scheme = composed_scheme(
        HALF,
        rating=SimpleRating,
        residual=SimpleResidual,
        levels=RiskLevel,
        level="level",
    )
    found = analysis_problems(Model("m", "M", rating_scheme=scheme))
    assert found == [f"rating scheme 'x\\ud800': the id {NO_CHARACTER}"]
    assert analysis_problems(schemed(HALF)) == [
        f"rating scheme 's', level: the name of a factor {NO_CHARACTER}"
    ]


def test_other_characters_outside_the_basic_plane_are_accepted() -> None:
    assert analyze(Model("m", "M \U0001f512", elements=[P])).threats == ()


# -- steps nested too deeply ----------------------------------------------------------


def nested(wrap: Callable[[Step], Step], count: int, inner: Step = "level") -> Step:
    for _ in range(count):
        inner = wrap(inner)
    return inner


SAME: dict[Scale, Scale] = {member: member for member in RiskLevel}
ROWS: dict[Scale, list[Scale]] = {member: list(RiskLevel) for member in RiskLevel}


def max_of(step: Step) -> Step:
    return Max(step)


def max_of_twice(step: Step) -> Step:
    return Max(step, step)


def lookup_of(step: Step) -> Step:
    return Lookup(step, SAME)


def matrix_of(step: Step) -> Step:
    return Matrix("level", step, ROWS)


def thresholds_of(step: Step) -> Step:
    return Thresholds(step, RiskLevel.NONE, {1: RiskLevel.LOW})


@pytest.mark.parametrize(
    ("wrap", "inner", "deepest"),
    [
        (max_of, "level", 62),
        (max_of, Lookup("level", SAME), 60),
        (lookup_of, "level", 122),
        (matrix_of, "level", 121),
        (thresholds_of, "level", 122),
    ],
)
def test_steps_that_are_nested_too_deeply_name_the_scheme(
    wrap: Callable[[Step], Step], inner: Step, deepest: int
) -> None:
    analyze(schemed(nested(wrap, deepest, inner)))
    for count in (deepest + 1, 2000):
        assert analysis_problems(schemed(nested(wrap, count, inner))) == [
            "rating scheme 's', level: the steps are nested too deeply, simplify them"
        ]


def test_a_step_used_twice_at_each_level_is_reported_at_once() -> None:
    steps = nested(max_of_twice, 2000)
    assert analysis_problems(schemed("level", steps)) == [
        "rating scheme 's', value: the steps are nested too deeply, simplify them"
    ]


# -- objects and values that are hard to print ------------------------------------


class SecretAsset(Asset):
    size: Prop[int] = prop()

    def __repr__(self) -> str:
        return f"SecretAsset({self.size})"  # raises while the property is unset


UNPRINTABLE = "a value of the type SecretAsset that can't be printed"


def test_a_valid_object_is_never_printed() -> None:
    analyze(Model("m", "M", assets=[SecretAsset("a", "A")]))


def test_a_wrong_object_that_can_not_be_printed_is_a_problem() -> None:
    wrong: Any = [1]
    assert analysis_problems(Model("m", "M", assets=[SecretAsset(HALF, "A")])) == [
        f"{UNPRINTABLE}: the ID {NO_CHARACTER}"
    ]
    assert analysis_problems(Model("m", "M", assets=[SecretAsset(wrong, "A")])) == [
        f"{UNPRINTABLE} has an ID that is not a string: [1]"
    ]


TOO_LONG: Any = 10**5000
"""Python refuses to print it."""

LONG = "a value of the type int that can't be printed"

LONG_RULE = Rule(id=TOO_LONG, target=Process, title="t")


@pytest.mark.parametrize(
    ("problems", "expected"),
    [
        (
            lambda: analysis_problems(Model("m", "M", elements=[TOO_LONG])),
            f"{LONG} is not a model element",
        ),
        (
            lambda: analysis_problems(Model("m", "M", elements=TOO_LONG)),
            f"model 'm': expected a list of model elements, got {LONG}",
        ),
        (
            lambda: element_problems(Process, description=TOO_LONG),
            f"'q': the description must be a string, got {LONG}",
        ),
        (
            lambda: treatment_problems(Accept, references=[TOO_LONG]),
            f"{ENTRY}, treatment: references must be a list of strings, got a value of"
            " the type list that can't be printed",
        ),
        (
            lambda: problems_of(lambda: Component("c", "C", elements=[TOO_LONG])),
            f"component 'c': {LONG} is not an element",
        ),
        (
            lambda: analysis_problems(schemed(TOO_LONG)),
            f"rating scheme 's', level: {LONG} is not a step",
        ),
    ],
    ids=["item", "no list", "text", "strings", "component", "step"],
)
def test_a_value_that_is_too_long_to_print_is_a_problem(
    problems: Callable[[], list[str]], expected: str
) -> None:
    assert problems() == [expected]


def entry_problems(record: Callable[[Assessment[Any]], object]) -> list[str]:
    model = small_model()
    assessment = Assessment(model)
    record(assessment)
    return analysis_problems(model, assessment)


@pytest.mark.parametrize(
    "problems",
    [
        lambda: problems_of(lambda: analyze(Model(TOO_LONG, "M"))),
        lambda: analysis_problems(
            small_model(profile=Profile(TOO_LONG, rules=[RULE, WRONG]))
        ),
        lambda: analysis_problems(
            Model(
                "m",
                "M",
                profile=Profile("x", rules=[LONG_RULE]),
            )
        ),
        lambda: assumption_problems(relates_to=[Boundary(TOO_LONG, "B", [])]),
        lambda: analysis_problems(
            Model("m", "M", boundaries=[Boundary(TOO_LONG, "B", WRONG)])
        ),
        lambda: analysis_problems(
            Model(
                "m",
                "M",
                boundaries=[Boundary(TOO_LONG, "B", [Flow(TOO_LONG, "F", P, P)])],
            )
        ),
        lambda: analysis_problems(
            small_model(lints=LintConfig({TOO_LONG: LintLevel.WARN}))
        ),
        lambda: analysis_problems(small_model(lints=LintConfig({TOO_LONG: WRONG}))),
        lambda: problems_of(lambda: Component(TOO_LONG, "C", elements=WRONG)),
        lambda: problems_of(lambda: Component("c", "C", ports={TOO_LONG: P})),
        lambda: problems_of(lambda: Flow(TOO_LONG, "F", P, P, pair=WRONG)),
        lambda: problems_of(
            lambda: Profile(TOO_LONG, rules=[]).derive(TOO_LONG, add=WRONG)
        ),
        lambda: problems_of(
            lambda: Profile("x", rules=[]).derive("y", remove=[LONG_RULE])
        ),
        lambda: analysis_problems(
            Model(
                "m",
                "M",
                rating_scheme=composed_scheme(
                    TOO_LONG,
                    rating=WRONG,
                    residual=SimpleResidual,
                    levels=RiskLevel,
                    level="level",
                ),
            )
        ),
        lambda: entry_problems(
            lambda assessment: assessment.threat(LONG_RULE, P).not_applicable("No.")
        ),
        lambda: entry_problems(
            lambda assessment: assessment.threat(
                ManualThreat(TOO_LONG, "T", element=P)
            ).not_applicable("No.")
        ),
        lambda: treatment_problems(Accept, assumptions=[Assumption(TOO_LONG, "A")]),
        lambda: treatment_problems(
            Mitigate, residual=RESIDUAL, controls=[Control(TOO_LONG, "C")]
        ),
        lambda: analysis_problems(small_model(), Assessment(Model(TOO_LONG, "M"))),
    ],
)
def test_an_id_that_is_too_long_to_print_is_a_problem(
    problems: Callable[[], list[str]],
) -> None:
    assert any("that can't be printed" in problem for problem in problems())


def test_every_problem_can_be_printed() -> None:
    wrong: Any = 4
    # The other problems name the object by its wrong ID.
    for make in (
        lambda: analyze(Model(HALF, wrong)),
        lambda: analyze(Model("m", "M", profile=Profile(HALF, rules=wrong))),
        lambda: Component(HALF, "C", elements=wrong),
    ):
        with pytest.raises(ModelError) as raised:
            make()
        assert "x\\ud800'" in str(raised.value)
        str(raised.value).encode()
        "".join(raised.value.problems).encode()


class LazyProfile:
    @property
    def profile(self) -> Profile[Any]:
        raise ValueError("not loaded")

    def __repr__(self) -> str:
        return "LazyProfile()"


def test_no_attribute_of_a_wrong_profile_is_read() -> None:
    assert analysis_problems(small_model(profile=LazyProfile())) == [
        "model 'm': the profile must be a Profile, got LazyProfile()"
    ]


# -- a model that is built twice ------------------------------------------------------


class LinkedProps(ProcessProps):
    uses: Prop[Process] = prop()


class Linked(Process[LinkedProps]):
    pass


class Built:
    """What a function that builds a model makes anew each time it is called."""

    def __init__(self) -> None:
        self.rule = Rule(id="r", target=Process, title="t")
        self.control = Control("c", "C")
        self.element = Process("p", "P", controls=[self.control])
        self.component = Component("k", "K", elements=[Process("inner", "I")])
        self.boundary = Boundary("b", "B", [self.element])
        self.assumption = Assumption("a", "A")
        self.threat = ManualThreat("t", "T", element=self.element)
        self.arguments: dict[str, Any] = {
            "profile": Profile("x", rules=[self.rule]),
            "elements": [self.element],
            "components": [self.component],
            "boundaries": [self.boundary],
            "assumptions": [self.assumption],
            "threats": [self.threat],
        }
        self.model = Model("m", "M", **self.arguments)


def test_an_assessment_of_the_same_model_built_twice_says_so() -> None:
    assert analysis_problems(Built().model, Assessment(Built().model)) == [
        "the assessment was created for another model object with the same ID 'm'."
        " Create the model once and use it for both"
    ]


def test_an_element_built_twice_is_two_objects_with_one_id() -> None:
    first, second = Built(), Built()
    model = Model("m", "M", elements=[first.element], boundaries=[second.boundary])
    assert duplicate_id("element", "p") in analysis_problems(model)


def test_an_object_of_the_other_build_has_a_twin_in_the_model() -> None:
    first, second = Built(), Built()
    assessment = Assessment(first.model)
    treatment = Mitigate(
        "M",
        residual=RESIDUAL,
        controls=[second.control],
        assumptions=[second.assumption],
    )
    assessment.threat(second.rule, second.element).rate(RATING).treat(treatment)
    assessment.threat(second.threat).not_applicable("No.")
    assert analysis_problems(first.model, assessment) == [
        f"{ENTRY}: element 'p' is not part of the model{TWIN}",
        f"{ENTRY}: rule 'r' is not in the profile 'x'{TWIN}",
        f"{ENTRY}: control 'c' is not attached to any element of the model{TWIN}",
        f"{ENTRY}: assumption 'a' is not part of the model{TWIN}",
        f"assessment entry 't@p': manual threat 't' is not part of the model{TWIN}",
    ]


def test_references_inside_a_model_name_the_twin_too() -> None:
    first, second = Built(), Built()
    inner: Any = second.component.elements[0]
    related = [second.element, second.component, second.boundary, second.control]
    arguments: dict[str, Any] = {
        **first.arguments,
        "elements": [first.element, Linked("l", "L", LinkedProps(uses=inner))],
        "assumptions": [Assumption("a", "A", relates_to=related)],
        "threats": [ManualThreat("t", "T", element=inner)],
    }
    model = Model("m", "M", **arguments)
    assert analysis_problems(model) == [
        f"'l' property 'uses': Process('inner') is not part of the model{TWIN}",
        f"assumption 'a': element 'p' is not part of the model{TWIN}",
        f"assumption 'a': component 'k' is not part of the model{TWIN}",
        f"assumption 'a': boundary 'b' is not part of the model{TWIN}",
        f"assumption 'a': control 'c' is not part of the model{TWIN}",
        f"manual threat 'k/t': element 'k/inner' is not part of the model{TWIN}",
    ]


def test_an_owned_control_of_a_component_built_twice_names_the_twin() -> None:
    def build() -> tuple[Component, Control]:
        control = Control("c", "C")
        element = Process("p", "P", controls=[control])
        return Component("k", "K", elements=[element], controls=[control]), control

    component, _ = build()
    _, stray = build()
    model = Model(
        "m", "M", components=[component], elements=[Process("q", "Q", controls=[stray])]
    )
    assert analysis_problems(model) == [
        duplicate_id("control", "k/c"),
        f"control 'c' belongs to component 'k', which isn't part of the model{TWIN}",
    ]


def test_an_object_outside_the_model_may_have_a_wrong_id() -> None:
    wrong: Any = [1]
    assert assumption_problems(relates_to=[Boundary(wrong, "B", [])]) == [
        "assumption 'a': boundary '[1]' is not part of the model"
    ]
    assert treatment_problems(Accept, assumptions=[Assumption(wrong, "A")]) == [
        f"{ENTRY}: assumption '[1]' is not part of the model"
    ]
