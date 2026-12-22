"""Control kinds, evidence and `addressed_by` (v1 work package 2,
model-features.md, variations 15 to 20)."""

from collections.abc import Sequence
from enum import Enum
from typing import Any

import pytest

from threatweaver import (
    Analysis,
    Assessment,
    Category,
    Control,
    ControlKind,
    ExternalEntity,
    Flow,
    ManualThreat,
    Mitigate,
    Model,
    ModelError,
    Process,
    Profile,
    RiskLevel,
    Rule,
    SimpleRating,
    Stride,
    analyze,
)
from threatweaver._lower import lower


class Other(Enum):
    INTEGRITY = 1


class Custom(Enum):
    SIGNED = 1
    SEALED = 2


class Domain(Enum):
    SAFETY = 1


def kind(variant: str, enum: str = "threatweaver.model.ControlKind") -> dict[str, str]:
    return {"type": "enum", "id": enum, "variant": variant}


def ctl(id: str, *kinds: Enum, evidence: list[str] | None = None) -> Control:
    return Control(id, id, kinds=list(kinds), evidence=evidence or [])


def rule(
    id: str,
    category: Enum | None = None,
    addressed_by: Sequence[Enum] | None = None,
) -> Rule[Flow[Any]]:
    return Rule(
        id=id, target=Flow, title=id, category=category, addressed_by=addressed_by
    )


def model_of(
    rules: list[Rule[Flow[Any]]],
    controls: list[Control],
    threats: list[Any] | None = None,
) -> Model[Any]:
    entity, process = ExternalEntity("x", "X"), Process("y", "Y")
    flow = Flow("f", "F", entity, process, controls=controls)
    return Model(
        "m",
        "M",
        profile=Profile("p", rules=rules),
        flows=[flow],
        threats=threats or [],
    )


def relevant(analysis: Analysis, rule_id: str) -> list[str]:
    threat = next(t for t in analysis.threats if t.rule_id == rule_id)
    return [control.id for control in threat.relevant_controls]


# ----------------------------------------------------------- the enum, the class


def test_the_six_kinds_of_the_stride_properties() -> None:
    assert [member.name for member in ControlKind] == [
        "AUTHENTICATION",
        "INTEGRITY",
        "NON_REPUDIATION",
        "CONFIDENTIALITY",
        "AVAILABILITY",
        "AUTHORIZATION",
    ]


def test_a_control_has_no_kinds_and_no_evidence_by_default() -> None:
    control = Control("a", "A")
    assert list(control.kinds) == []
    assert list(control.evidence) == []
    ir = lower(model_of([], [control]))
    assert ir["controls"][0]["kinds"] == []
    assert ir["controls"][0]["evidence"] == []


def test_kinds_are_enum_values_sorted_and_without_repeats() -> None:
    control = ctl("a", ControlKind.INTEGRITY, ControlKind.AUTHENTICATION)
    control_twice = ctl("b", ControlKind.INTEGRITY, ControlKind.INTEGRITY)
    ir = lower(model_of([], [control, control_twice]))
    by_id = {item["id"]: item for item in ir["controls"]}
    assert by_id["a"]["kinds"] == [kind("AUTHENTICATION"), kind("INTEGRITY")]
    assert by_id["b"]["kinds"] == [kind("INTEGRITY")]


def test_evidence_keeps_the_order_of_the_user() -> None:
    control = ctl("a", evidence=["DOC-31", "AUDIT-2", "DOC-1"])
    assert lower(model_of([], [control]))["controls"][0]["evidence"] == [
        "DOC-31",
        "AUDIT-2",
        "DOC-1",
    ]


def test_the_lists_are_copied() -> None:
    kinds = [ControlKind.INTEGRITY]
    evidence = ["DOC-1"]
    control = Control("a", "A", kinds=kinds, evidence=evidence)
    kinds.append(ControlKind.AVAILABILITY)
    evidence.append("DOC-2")
    assert list(control.kinds) == [ControlKind.INTEGRITY]
    assert list(control.evidence) == ["DOC-1"]


# --------------------------------------------------------------- variation 15


def test_a_string_is_not_a_kind() -> None:
    control = Control("lock-auth", "A", kinds=["integrity"])  # pyright: ignore[reportArgumentType]
    with pytest.raises(ModelError) as info:
        lower(model_of([], [control]))
    assert info.value.problems == [
        "control 'lock-auth': 'integrity' is not an enum member"
    ]


def test_a_bare_string_as_kinds_is_reported_once() -> None:
    control = Control("lock-auth", "A", kinds="integrity")  # pyright: ignore[reportArgumentType]
    with pytest.raises(ModelError) as info:
        lower(model_of([], [control]))
    assert info.value.problems == [
        "control 'lock-auth': 'integrity' is not an enum member"
    ]


def test_evidence_must_be_a_list_of_strings() -> None:
    control = Control("lock-auth", "A", evidence="DOC-31")
    with pytest.raises(ModelError) as info:
        lower(model_of([], [control]))
    assert info.value.problems == [
        "control 'lock-auth': evidence must be a list of strings, got 'DOC-31'"
    ]


def test_an_empty_evidence_entry_is_a_problem() -> None:
    control = Control("lock-auth", "A", evidence=["DOC-1", ""])
    with pytest.raises(ModelError) as info:
        analyze(model_of([], [control]))
    assert info.value.problems == ["control 'lock-auth': an evidence entry is empty"]


# --------------------------------------------------------------- variation 16


@pytest.mark.parametrize(
    ("category", "expected"),
    [
        (Stride.SPOOFING, "AUTHENTICATION"),
        (Stride.TAMPERING, "INTEGRITY"),
        (Stride.REPUDIATION, "NON_REPUDIATION"),
        (Stride.INFORMATION_DISCLOSURE, "CONFIDENTIALITY"),
        (Stride.DENIAL_OF_SERVICE, "AVAILABILITY"),
        (Stride.ELEVATION_OF_PRIVILEGE, "AUTHORIZATION"),
    ],
)
def test_a_stride_category_addresses_its_kind(category: Stride, expected: str) -> None:
    ir = lower(model_of([rule("r", category)], []))
    assert ir["rules"][0]["addressed_by"] == [kind(expected)]


def test_another_category_or_none_addresses_nothing() -> None:
    rules = [rule("a", Domain.SAFETY), rule("b"), rule("c", Other.INTEGRITY)]
    ir = lower(model_of(rules, []))
    assert [r["addressed_by"] for r in ir["rules"]] == [[], [], []]


# --------------------------------------------------------------- variation 17


def test_addressed_by_replaces_the_default() -> None:
    ir = lower(
        model_of(
            [
                rule("a", Stride.SPOOFING, [ControlKind.INTEGRITY]),
                rule("b", Stride.SPOOFING, []),
            ],
            [],
        )
    )
    assert [r["addressed_by"] for r in ir["rules"]] == [[kind("INTEGRITY")], []]


def test_addressed_by_is_sorted_and_has_no_repeats() -> None:
    both = [ControlKind.INTEGRITY, ControlKind.AUTHENTICATION, ControlKind.INTEGRITY]
    ir = lower(model_of([rule("a", None, both)], []))
    assert ir["rules"][0]["addressed_by"] == [kind("AUTHENTICATION"), kind("INTEGRITY")]


def test_the_relevant_controls_of_a_rule_with_a_category() -> None:
    auth = ctl("lock-auth", ControlKind.AUTHENTICATION, ControlKind.AUTHORIZATION)
    signing = ctl("lock-signing", ControlKind.INTEGRITY)
    plain = ctl("lock-plain")
    rules = [
        rule("spoof", Stride.SPOOFING),
        rule("tamper", Stride.TAMPERING),
        rule("override", Stride.SPOOFING, [ControlKind.INTEGRITY]),
        rule("none", Stride.SPOOFING, []),
        rule("two", None, [ControlKind.AUTHORIZATION, ControlKind.INTEGRITY]),
        rule("uncategorized"),
    ]
    found = analyze(model_of(rules, [signing, plain, auth]))
    assert relevant(found, "spoof") == ["lock-auth"]
    assert relevant(found, "tamper") == ["lock-signing"]
    assert relevant(found, "override") == ["lock-signing"]
    assert relevant(found, "none") == []
    assert relevant(found, "two") == ["lock-auth", "lock-signing"]
    assert relevant(found, "uncategorized") == []
    # `controls` lists all of them in every case.
    for threat in found.threats:
        assert [c.id for c in threat.controls] == [
            "lock-auth",
            "lock-plain",
            "lock-signing",
        ]


def test_only_the_controls_of_the_element_are_relevant() -> None:
    attached = ctl("here", ControlKind.AUTHENTICATION)
    elsewhere = ctl("there", ControlKind.AUTHENTICATION)
    entity, process = ExternalEntity("x", "X"), Process("y", "Y")
    first = Flow("f", "F", entity, process, controls=[attached])
    second = Flow("g", "G", process, entity, controls=[elsewhere])
    model = Model(
        "m",
        "M",
        profile=Profile("p", rules=[rule("spoof", Stride.SPOOFING)]),
        flows=[first, second],
    )
    found = analyze(model)
    by_element = {
        t.element_id: [c.id for c in t.relevant_controls] for t in found.threats
    }
    assert by_element == {"f": ["here"], "g": ["there"]}


def test_a_view_has_kinds_and_evidence() -> None:
    auth = ctl("lock-auth", ControlKind.AUTHENTICATION, evidence=["DOC-31", "AUDIT-2"])
    found = analyze(model_of([rule("spoof", Stride.SPOOFING)], [auth]))
    view = found.threats[0].relevant_controls[0]
    assert view.kinds == (Category("threatweaver.model.ControlKind", "AUTHENTICATION"),)
    assert view.evidence == ("DOC-31", "AUDIT-2")
    assert found.threats[0].controls[0] == view


# --------------------------------------------------------------- variation 18


def test_a_custom_enum_matches_by_class_and_member() -> None:
    signed = ctl("signed", Custom.SIGNED)
    sealed = ctl("sealed", Custom.SEALED)
    lookalike = ctl("lookalike", Other.INTEGRITY)
    real = ctl("real", ControlKind.INTEGRITY)
    rules = [
        rule("custom", None, [Custom.SIGNED]),
        rule("kind", None, [ControlKind.INTEGRITY]),
        rule("other", None, [Other.INTEGRITY]),
    ]
    found = analyze(model_of(rules, [signed, sealed, lookalike, real]))
    assert relevant(found, "custom") == ["signed"]
    assert relevant(found, "kind") == ["real"]
    assert relevant(found, "other") == ["lookalike"]


def test_addressed_by_entries_must_be_enum_members() -> None:
    bad = rule("r", None, ["integrity", 3])  # pyright: ignore[reportArgumentType]
    with pytest.raises(ModelError) as info:
        lower(model_of([bad], []))
    assert info.value.problems == [
        "rule 'r': 'integrity' is not an enum member",
        "rule 'r': 3 is not an enum member",
    ]


def test_a_bare_string_as_addressed_by_is_reported_once() -> None:
    bad = rule("r", None, "integrity")  # pyright: ignore[reportArgumentType]
    with pytest.raises(ModelError) as info:
        lower(model_of([bad], []))
    assert info.value.problems == ["rule 'r': 'integrity' is not an enum member"]


# --------------------------------------------------------------- variation 19


def manual_flow() -> Flow[Any]:
    auth = ctl("lock-auth", ControlKind.AUTHENTICATION)
    signing = ctl("lock-signing", ControlKind.INTEGRITY)
    entity, process = ExternalEntity("x", "X"), Process("y", "Y")
    return Flow("f", "F", entity, process, controls=[auth, signing])


def test_a_manual_threat_gets_the_default_of_its_category() -> None:
    flow = manual_flow()
    threats = [
        ManualThreat("a", "A", element=flow, category=Stride.SPOOFING),
        ManualThreat(
            "b",
            "B",
            element=flow,
            category=Stride.SPOOFING,
            addressed_by=[ControlKind.INTEGRITY],
        ),
        ManualThreat("c", "C", element=flow),
        ManualThreat("d", "D", element=flow, category=Stride.SPOOFING, addressed_by=[]),
        ManualThreat("e", "E", element=flow, category=Domain.SAFETY),
    ]
    model = Model("m", "M", flows=[flow], threats=threats)
    found = analyze(model)
    assert relevant(found, "a") == ["lock-auth"]
    assert relevant(found, "b") == ["lock-signing"]
    assert relevant(found, "c") == []
    assert relevant(found, "d") == []
    assert relevant(found, "e") == []
    assert all(len(t.controls) == 2 for t in found.threats)
    ir = lower(model)
    assert [m["addressed_by"] for m in ir["manual_threats"]] == [
        [kind("AUTHENTICATION")],
        [kind("INTEGRITY")],
        [],
        [],
        [],
    ]


def test_addressed_by_of_a_manual_threat_is_checked_like_a_rules() -> None:
    flow = manual_flow()
    threat = ManualThreat("a", "A", element=flow, addressed_by=["x"])  # pyright: ignore[reportArgumentType]
    with pytest.raises(ModelError) as info:
        lower(Model("m", "M", flows=[flow], threats=[threat]))
    assert info.value.problems == ["manual threat 'a': 'x' is not an enum member"]


# --------------------------------------------------------------- variation 20


def test_a_mitigate_may_reference_a_control_that_is_not_relevant() -> None:
    auth = ctl("lock-auth", ControlKind.AUTHENTICATION)
    signing = ctl("lock-signing", ControlKind.INTEGRITY)
    spoof = rule("spoof", Stride.SPOOFING)
    model = model_of([spoof], [auth, signing])
    flow = model.flows[0]
    assessment = Assessment(model)
    assessment.threat(spoof, flow).rate(
        SimpleRating(level=RiskLevel.HIGH.because("x"))
    ).treat(
        Mitigate(
            "Signing doesn't address spoofing, but the user says it helps.",
            controls=[signing],
            residual=SimpleRating.residual(level=RiskLevel.LOW.because("y")),
        )
    )
    found = analyze(model, assessment)
    assert [t.rule_id for t in found.threats] == ["spoof"]
    threat = found.threats[0]
    assert [c.id for c in threat.relevant_controls] == ["lock-auth"]
    assert threat.treatment is not None
    assert [c.id for c in threat.treatment.controls] == ["lock-signing"]


# ----------------------------------------------------------------- templates


def test_a_template_sees_the_kinds_and_the_relevant_controls() -> None:
    auth = ctl("lock-auth", ControlKind.AUTHENTICATION, ControlKind.AUTHORIZATION)
    signing = ctl("lock-signing", ControlKind.INTEGRITY)
    templated = Rule(
        id="t",
        target=Flow,
        category=Stride.SPOOFING,
        title=(
            "{% for c in relevant_controls %}{{ c.id }};{% endfor %}"
            "|{% for c in controls %}{{ c.id }}:"
            "{% for k in c.kinds %}{{ k }},{% endfor %};{% endfor %}"
        ),
    )
    found = analyze(model_of([templated], [signing, auth]))
    assert found.threats[0].title == (
        "lock-auth;|lock-auth:AUTHENTICATION,AUTHORIZATION,;lock-signing:INTEGRITY,;"
    )


def test_rules_on_the_same_element_see_their_own_relevant_controls() -> None:
    auth = ctl("lock-auth", ControlKind.AUTHENTICATION)
    signing = ctl("lock-signing", ControlKind.INTEGRITY)
    rules = [
        Rule(
            id=name,
            target=Flow,
            category=category,
            title="{% for c in relevant_controls %}{{ c.id }};{% endfor %}",
            description="{{ relevant_controls | length }} of {{ controls | length }}",
        )
        for name, category in [
            ("s", Stride.SPOOFING),
            ("t", Stride.TAMPERING),
            ("d", Stride.DENIAL_OF_SERVICE),
        ]
    ]
    found = analyze(model_of(rules, [signing, auth]))
    assert {t.rule_id: (t.title, t.description) for t in found.threats} == {
        "s": ("lock-auth;", "1 of 2"),
        "t": ("lock-signing;", "1 of 2"),
        "d": ("", "0 of 2"),
    }
