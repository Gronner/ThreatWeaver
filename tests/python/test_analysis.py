"""The Python front end against the native core, through `analyze`."""

from enum import Enum
from typing import Any

import pytest

from m0_web_shop import WebApp, WebAppProps
from m0_web_shop import model as web_shop
from threatweaver import (
    Analysis,
    Boundary,
    DataAsset,
    DataStore,
    Expr,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    Model,
    ModelError,
    Process,
    ProcessProps,
    Profile,
    Prop,
    Rule,
    Stride,
    _core,
    analyze,
    prop,
)

STRIDE_S = "STRIDE.S.external-entity"
STRIDE_T = "STRIDE.T.flow-tampering"
STRIDE_I = "STRIDE.I.unencrypted-confidential-flow"
STRIDE_R = "STRIDE.R.no-audit-logging"


def test_the_m0_example_yields_exactly_the_four_expected_threats() -> None:
    analysis = analyze(web_shop)
    assert [t.id for t in analysis.threats] == [
        f"{STRIDE_S}@customer",
        f"{STRIDE_I}@f-order",
        f"{STRIDE_T}@f-order",
        f"{STRIDE_R}@orders/api",
    ]
    assert not any(t.undecided for t in analysis.threats)


def test_a_threat_has_its_rule_data() -> None:
    threat = analyze(web_shop).threat(f"{STRIDE_I}@f-order")
    assert threat.rule_id == STRIDE_I
    assert threat.element_id == "f-order"
    assert threat.affected_assets == ("card-data", "order-data")
    assert threat.category is not None
    assert str(threat.category) == "Stride.INFORMATION_DISCLOSURE"
    with pytest.raises(KeyError):
        analyze(web_shop).threat("nope")


def test_the_analysis_is_deterministic() -> None:
    first = analyze(web_shop).text()
    assert all(analyze(web_shop).text() == first for _ in range(10))


def test_the_result_is_a_handle_with_views() -> None:
    analysis = analyze(web_shop)
    assert isinstance(analysis, Analysis)
    assert repr(analysis) == "Analysis(threats=4)"
    assert analysis.threats is analysis.threats
    assert "STRIDE.S.external-entity@customer" in analysis.text()


def test_an_unset_property_does_not_hide_a_threat() -> None:
    api = WebApp("api", "API", WebAppProps())  # audit_logging unset
    model = Model(
        "m",
        "M",
        elements=[api],
        profile=Profile("p", rules=[_audit_rule()]),
    )
    threat = analyze(model).threats[0]
    assert threat.id == f"{STRIDE_R}@api"
    assert threat.undecided
    assert "undecided" in str(threat)


def test_a_set_property_decides() -> None:
    api = WebApp("api", "API", WebAppProps(audit_logging=True))
    model = Model("m", "M", elements=[api], profile=Profile("p", rules=[_audit_rule()]))
    assert analyze(model).threats == ()


def test_problems_in_the_core_become_a_model_error() -> None:
    # Lowering accepts this, the core doesn't: the ID isn't valid.
    model = Model("m", "M", elements=[Process("Bad_ID", "Bad")])
    with pytest.raises(ModelError) as info:
        analyze(model)
    (problem,) = info.value.problems
    assert problem.startswith("element 'Bad_ID': IDs consist of lowercase")


def test_lowering_problems_come_first(monkeypatch: pytest.MonkeyPatch) -> None:
    def not_called(ir: str) -> _core.Analysis:
        raise AssertionError("the core must not see a model that failed lowering")

    monkeypatch.setattr(_core, "analyze", not_called)
    model = Model("m", "M", elements=[Process("a", "A"), Process("a", "B")])
    with pytest.raises(ModelError) as info:
        analyze(model)
    assert info.value.problems == ["duplicate element ID 'a'"]


class ScoreProps(ProcessProps):
    score: Prop[int] = prop()
    tier: Prop[Level] = prop()
    note: Prop[str | None] = prop()


class Scored(Process[ScoreProps]):
    pass


def test_every_operator_of_the_rule_language_reaches_the_core() -> None:
    # The op names of the front end and the core must agree. A mismatch only
    # shows when the core parses the IR.
    props = ScoreProps(score=5, tier=Level.MEDIUM, note=None)
    element = Scored("s", "S", props)
    secret = DataAsset("secret", "Secret", confidentiality=Level.HIGH)
    a, b = ExternalEntity("a", "A"), Process("b", "B")
    flow = Flow("f", "F", a, b, data=[secret], props=FlowProps(encrypted=False))
    s = ScoreProps
    true_on_s: list[Expr[bool]] = [
        s.score == 5,
        s.score != 4,
        s.score < 6,
        s.score <= 5,
        s.score > 4,
        s.score >= 5,
        s.score.is_(5),
        s.score.in_([1, 5]),
        s.tier > Level.LOW,
        s.note.is_set(),
        s.note == None,  # noqa: E711
        (s.score == 4) | (s.score == 5),
        ~(s.score == 4) & (s.score == 5),
    ]
    true_on_f: list[Expr[bool]] = [
        Flow.data.all(DataAsset.confidentiality == Level.HIGH),
        Flow.data.any(DataAsset.confidentiality == Level.HIGH),
        ~FlowProps.encrypted & ~Flow.crosses_boundary,
    ]
    rules: list[Rule[Any]] = [
        Rule(id=f"S.{i}", target=Scored, title="", when=when)
        for i, when in enumerate(true_on_s)
    ] + [
        Rule(id=f"F.{i}", target=Flow, title="", when=when)
        for i, when in enumerate(true_on_f)
    ]
    model = Model(
        "m", "M", elements=[element], flows=[flow], profile=Profile("p", rules=rules)
    )
    threats = analyze(model).threats
    assert len(threats) == len(rules)
    assert not any(t.undecided for t in threats)


def test_the_text_marks_undecided_threats() -> None:
    api = WebApp("api", "API", WebAppProps())
    model = Model("m", "M", elements=[api], profile=Profile("p", rules=[_audit_rule()]))
    assert analyze(model).text() == (
        f"{STRIDE_R}@api: identified (undecided: a value is missing)"
    )


def test_the_core_rejects_other_ir_versions_and_garbage() -> None:
    with pytest.raises(_core.ValidationError) as info:
        _core.analyze('{"ir_version": 99}')
    assert info.value.args[0] == [
        "unsupported IR version 99, this core understands version 2"
    ]
    with pytest.raises(_core.ValidationError):
        _core.analyze("not json")


def test_a_rule_on_a_flow_with_data_and_a_boundary_free_model() -> None:
    secret = DataAsset("secret", "Secret", confidentiality=Level.HIGH)
    a, b = ExternalEntity("a", "A"), Process("b", "B")
    flow = Flow("f", "F", a, b, data=[secret], props=FlowProps())
    rule = Rule(
        id="X.leak",
        target=Flow,
        category=Stride.INFORMATION_DISCLOSURE,
        title="Leak",
        when=~FlowProps.encrypted
        & Flow.data.any(DataAsset.confidentiality >= Level.HIGH),
    )
    model = Model("m", "M", flows=[flow], profile=Profile("p", rules=[rule]))
    (threat,) = analyze(model).threats
    assert threat.id == "X.leak@f"
    assert threat.undecided  # `encrypted` is unset
    assert threat.affected_assets == ("secret",)


def test_titles_and_descriptions_are_rendered() -> None:
    analysis = analyze(web_shop)
    spoofing = analysis.threat(f"{STRIDE_S}@customer")
    assert spoofing.title == "Customer can be spoofed"
    assert spoofing.description == "An attacker may pose as Customer."
    disclosure = analysis.threat(f"{STRIDE_I}@f-order")
    assert disclosure.title.startswith("Confidential data sent unencrypted over ")
    assert disclosure.description.endswith(" is sent unencrypted.")
    assert "{{" not in disclosure.title + disclosure.description
    assert analysis.threat(f"{STRIDE_R}@orders/api").description == ""


def test_a_plain_string_is_not_a_template() -> None:
    process = Process("p", "P")
    rule = Rule(id="X.plain", target=Process, title="Plain title", description="a % b")
    model = Model("m", "M", elements=[process], profile=Profile("x", rules=[rule]))
    (threat,) = analyze(model).threats
    assert (threat.title, threat.description) == ("Plain title", "a % b")


def test_an_unknown_placeholder_is_a_problem() -> None:
    process = Process("p", "P")
    rule = Rule(id="X.typo", target=Process, title="{{ target.nmae }}")
    model = Model("m", "M", elements=[process], profile=Profile("x", rules=[rule]))
    with pytest.raises(ModelError) as info:
        analyze(model)
    assert info.value.problems == ["rule 'X.typo': title: undefined value (on 'p')"]


class Shade(Enum):
    LIGHT = "light"
    DARK = "dark"


class RenderedProps(ProcessProps):
    shade: Prop[Shade] = prop(default=Shade.DARK)
    names: Prop[list[str]] = prop()
    ratio: Prop[float] = prop()
    count: Prop[int] = prop()
    peer: Prop[Process[Any]] = prop()
    note: Prop[str | None] = prop()


class RenderedProcess(Process[RenderedProps]):
    pass


def test_properties_render_with_defaults_and_in_their_natural_form() -> None:
    peer = Process("peer", "Peer")
    node = RenderedProcess(
        "n",
        "N",
        RenderedProps(names=["b", "a"], ratio=2.0, count=3, peer=peer),
    )
    fields = ("shade", "names", "ratio", "count", "peer", "note")
    rule = Rule(
        id="X.props",
        target=RenderedProcess,
        title="|".join(f"{{{{ target.props.{name} }}}}" for name in fields),
    )
    model = Model("m", "M", elements=[node, peer], profile=Profile("p", rules=[rule]))
    (threat,) = analyze(model).threats
    assert threat.title == "DARK|['b', 'a']|2.0|3|peer|None"


def test_a_data_store_has_its_data_sorted_and_once() -> None:
    low = DataAsset("b-low", "Low", confidentiality=Level.LOW)
    high = DataAsset("a-high", "High", confidentiality=Level.HIGH)
    store = DataStore("db", "DB", data=[low, high, low])
    rule = Rule(
        id="X.store",
        target=DataStore,
        title="{{ data | map(attribute='id') | join(',') }}",
        description=(
            "{{ target.data | map(attribute='props') "
            "| map(attribute='confidentiality') | join(',') }} in {{ target.boundary }}"
        ),
    )
    model = Model(
        "m",
        "M",
        elements=[store],
        boundaries=[Boundary("zone", "Zone", [store])],
        profile=Profile("p", rules=[rule]),
    )
    (threat,) = analyze(model).threats
    assert (threat.title, threat.description) == ("a-high,b-low", "HIGH,LOW in zone")


def _audit_rule() -> Rule[WebApp]:
    return Rule(
        id=STRIDE_R,
        target=WebApp,
        category=Stride.REPUDIATION,
        title="No audit logging in {{ target.name }}",
        when=~WebAppProps.audit_logging,
    )


# -- known bugs (review of m0-core) ------------------------------------------
# Each test fails today. Remove the marker with the fix.


class SafeFlowProps(FlowProps):
    encrypted: Prop[bool] = prop(default=True)


class SafeFlow(Flow[SafeFlowProps]):
    pass


def test_a_redeclared_default_of_a_subclass_schema_is_used() -> None:
    a, b = ExternalEntity("a", "A"), Process("b", "B")
    flow = SafeFlow("f", "F", a, b, props=SafeFlowProps())
    assert flow.props.encrypted is True
    rule = Rule(id="X.t", target=Flow, title="", when=~FlowProps.encrypted)
    model = Model("m", "M", flows=[flow], profile=Profile("p", rules=[rule]))
    assert analyze(model).threats == ()


class DiamondBase(ProcessProps):
    tag: Prop[bool] = prop()


class DiamondLeft(DiamondBase):
    pass


class DiamondRight(DiamondBase):
    tag: Prop[str] = prop()  # pyright: ignore[reportIncompatibleVariableOverride]


class Diamond(DiamondLeft, DiamondRight):
    pass


class DiamondProcess(Process[Diamond]):
    pass


def test_inherited_fields_follow_the_python_mro() -> None:
    model = Model("m", "M", elements=[DiamondProcess("p", "P", Diamond(tag="yes"))])
    analyze(model)  # lowering accepts the str, the core expects a bool


class SecretRefProps(ProcessProps):
    secret: Prop[DataAsset | None] = prop()


class SecretRef(Process[SecretRefProps]):
    pass


def test_a_reference_to_an_asset_that_shares_its_id_with_an_element() -> None:
    asset = DataAsset("x", "X", confidentiality=Level.HIGH)
    store = DataStore("db", "DB", data=[asset])
    holder = SecretRef("r", "R", SecretRefProps(secret=asset))
    model = Model("m", "M", elements=[Process("x", "X"), holder, store])
    analyze(model)


class ScoredFloatProps(ProcessProps):
    weight: Prop[float] = prop()


class ScoredFloat(Process[ScoredFloatProps]):
    pass


def test_a_non_finite_float_is_reported_with_its_property() -> None:
    element = ScoredFloat("p", "P", ScoredFloatProps(weight=float("inf")))
    with pytest.raises(ModelError) as info:
        analyze(Model("m", "M", elements=[element]))
    (problem,) = info.value.problems
    assert "weight" in problem


def test_in_an_empty_list_is_false_even_for_an_unset_property() -> None:
    rule = Rule(id="X.i", target=Scored, title="", when=ScoreProps.score.in_([]))
    element = Scored("s", "S", ScoreProps())
    model = Model("m", "M", elements=[element], profile=Profile("p", rules=[rule]))
    assert analyze(model).threats == ()


# -- known bugs (review of rule-rendering) -----------------------------------


@pytest.mark.xfail(
    strict=True,
    reason="SemiStrict undefined is false in `if`, so a typo there is silent",
)
def test_an_undefined_name_in_an_if_is_a_problem() -> None:
    process = Process("p", "P")
    rule = Rule(
        id="X.typo",
        target=Process,
        title="{% if target.nmae %}named{% endif %}",
    )
    model = Model("m", "M", elements=[process], profile=Profile("x", rules=[rule]))
    with pytest.raises(ModelError) as info:
        analyze(model)
    assert info.value.problems == ["rule 'X.typo': title: undefined value (on 'p')"]
