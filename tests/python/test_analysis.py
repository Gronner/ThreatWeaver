"""The Python front end against the native core, through `analyze`."""

import pytest

from m0_web_shop import WebApp, WebAppProps
from m0_web_shop import model as web_shop
from threatweaver import (
    Analysis,
    DataAsset,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    Model,
    ModelError,
    Process,
    Profile,
    Rule,
    Stride,
    _core,
    analyze,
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


def test_lowering_problems_come_first() -> None:
    model = Model("m", "M", elements=[Process("a", "A"), Process("a", "B")])
    with pytest.raises(ModelError):
        analyze(model)


def test_the_core_rejects_other_ir_versions_and_garbage() -> None:
    with pytest.raises(_core.ValidationError) as info:
        _core.analyze('{"ir_version": 99}')
    assert info.value.args[0] == [
        "unsupported IR version 99, this core understands version 1"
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


def _audit_rule() -> Rule[WebApp]:
    return Rule(
        id=STRIDE_R,
        target=WebApp,
        category=Stride.REPUDIATION,
        title="No audit logging in {{ target.name }}",
        when=~WebAppProps.audit_logging,
    )
