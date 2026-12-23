"""Arguments of a wrong type or with an impossible value (chapter 8.11).

They are problems that name their object, never an error of Python and never a
problem of the IR.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

import threatweaver.profiles.simple
from helpers import analysis_problems, problems_of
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
    LintConfig,
    ManualThreat,
    Mitigate,
    Model,
    Process,
    Profile,
    RiskLevel,
    Rule,
    SimpleRating,
    Transfer,
    Treatment,
    Verification,
    analyze,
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


def test_a_duplicate_without_arguments_is_a_type_error() -> None:
    entry: Any = Assessment(small_model()).threat(RULE, P)
    with pytest.raises(TypeError, match="expected a threat ID string"):
        entry.duplicate_of()


def test_an_asset_is_no_list_of_assets() -> None:
    asset: Any = Asset("a", "A")
    assert flow_problems(asset) == ["'f': expected a list of assets, got Asset('a')"]
