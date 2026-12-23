"""Request/response pairs (chapters 8.1, 8.4 and 8.8)."""

from collections.abc import Sequence
from typing import Any

import pytest

from helpers import lowering_problems
from threatweaver import (
    Analysis,
    Asset,
    Boundary,
    Component,
    Control,
    Expr,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    Lint,
    LintConfig,
    LintError,
    LintFinding,
    LintLevel,
    Model,
    ModelError,
    Process,
    Profile,
    Prop,
    Rule,
    SimpleRating,
    analyze,
    prop,
    request_response,
)
from threatweaver._expr import PairExpr
from threatweaver._lower import IR_VERSION, lower


def endpoints() -> tuple[ExternalEntity, Process]:
    return ExternalEntity("customer", "Customer"), Process("api", "API")


# ---------------------------------------------------------------- the helper


def test_request_response_creates_two_paired_flows_in_opposite_directions() -> None:
    customer, api = endpoints()
    request, response = request_response("order", "Order", customer, api)
    assert (request.id, request.name) == ("order-request", "Order (request)")
    assert (response.id, response.name) == ("order-response", "Order (response)")
    assert (request.source, request.destination) == (customer, api)
    assert (response.source, response.destination) == (api, customer)
    assert request.pair is response
    assert response.pair is request


def test_the_result_is_a_named_tuple_with_request_and_response() -> None:
    customer, api = endpoints()
    pair = request_response("order", "Order", customer, api)
    assert pair.request is pair[0]
    assert pair.response is pair[1]
    assert pair.request.id == "order-request"


def test_every_keyword_goes_to_the_right_flow() -> None:
    customer, api = endpoints()
    order = Asset("order", "Order")
    receipt = Asset("receipt", "Receipt")
    signing = Control("signing", "Signing")
    audit = Control("audit", "Audit")
    safety = Asset("safety", "Safety")
    privacy = Asset("privacy", "Privacy")
    request_props = FlowProps(protocol="https")
    response_props = FlowProps(protocol="grpc")
    request, response = request_response(
        "order",
        "Order",
        customer,
        api,
        data=[order],
        response_data=[receipt],
        props=request_props,
        response_props=response_props,
        controls=[signing],
        response_controls=[audit],
        assets=[safety],
        response_assets=[privacy],
        description="The ordering interaction",
    )
    assert request.data == [order]
    assert response.data == [receipt]
    assert request.props is request_props
    assert response.props is response_props
    assert request.controls == [signing]
    assert response.controls == [audit]
    assert request.assets == [safety]
    assert response.assets == [privacy]
    assert request.affected_assets == [order, safety]
    assert response.affected_assets == [receipt, privacy]
    assert request.description == "The ordering interaction"
    assert response.description == "The ordering interaction"


def test_the_response_has_nothing_unless_it_is_given() -> None:
    customer, api = endpoints()
    order = Asset("order", "Order")
    request, response = request_response(
        "order",
        "Order",
        customer,
        api,
        data=[order],
        assets=[order],
        props=FlowProps(protocol="x"),
    )
    assert response.data == []
    assert response.assets == []
    assert response.controls == []
    assert response.props is not request.props
    assert not response.props.is_set("protocol")


# ------------------------------------------------------------ the expression


class RetryFlowProps(FlowProps):
    retries: Prop[int] = prop()


class RetryFlow(Flow[RetryFlowProps]):
    pass


FLOW_ID = "threatweaver.model.Flow"
FLOW_PROPS_ID = "threatweaver.props.FlowProps"
ENCRYPTED_IR = {"op": "prop", "schema": FLOW_PROPS_ID, "name": "encrypted"}
PAIR_IR = {"op": "rel", "owner": FLOW_ID, "name": "pair"}


def model_with(
    rule: Rule[Any], *flows: Flow[Any], boundaries: Sequence[Boundary] = ()
) -> Model[SimpleRating]:
    return Model(
        "m",
        "M",
        profile=Profile("p", rules=[rule]),
        flows=list(flows),
        boundaries=boundaries,
    )


def flow_rule(when: Expr[bool], *, target: type[Flow[Any]] = Flow) -> Rule[Flow[Any]]:
    return Rule(id="r", target=target, title="t", when=when)


def rule_ir(model: Model[Any]) -> dict[str, Any]:
    return lower(model)["rules"][0]["when"]


def test_pair_is_an_expression_on_the_class_and_the_counterpart_on_an_instance() -> (
    None
):
    customer, api = endpoints()
    request, response = request_response("order", "Order", customer, api)
    assert request.pair is response
    assert Flow("lonely", "Lonely", customer, api).pair is None
    assert isinstance(Flow.pair, PairExpr)
    assert isinstance(Flow.pair.where(FlowProps.encrypted), Expr)
    assert isinstance(Flow.pair.is_set(), Expr)


def test_where_and_is_set_lower_to_the_pair_nodes() -> None:
    customer, api = endpoints()
    flow = Flow("f", "F", customer, api)
    where = model_with(flow_rule(Flow.pair.where(FlowProps.encrypted)), flow)
    assert rule_ir(where) == {
        "op": "pair",
        "owner": FLOW_ID,
        "predicate": ENCRYPTED_IR,
    }
    is_set = model_with(flow_rule(Flow.pair.is_set()), flow)
    assert rule_ir(is_set) == {"op": "is_set", "args": [PAIR_IR]}


def test_the_ir_is_version_7() -> None:
    assert IR_VERSION == 7
    assert lower(Model("m", "M"))["ir_version"] == 7


def test_the_predicate_may_use_derived_values_and_relations_of_the_counterpart() -> (
    None
):
    customer, api = endpoints()
    flow = Flow("f", "F", customer, api)
    when = Flow.pair.where(
        Flow.crosses_boundary & Flow.data.any(Asset.confidentiality >= Level.HIGH)
    )
    assert rule_ir(model_with(flow_rule(when), flow))["op"] == "pair"


def test_a_pair_is_only_available_on_flows() -> None:
    rule = Rule(
        id="r", target=Process, title="t", when=Flow.pair.where(FlowProps.encrypted)
    )
    found = lowering_problems(
        Model("m", "M", profile=Profile("p", rules=[rule]), elements=[endpoints()[1]])
    )
    assert found == ["rule 'r': 'pair' of Flow is not available on Process"]


def test_the_predicate_uses_the_flow_properties_and_not_those_of_a_subtype() -> None:
    customer, api = endpoints()
    flow = RetryFlow("f", "F", customer, api)
    rule = flow_rule(Flow.pair.where(RetryFlowProps.retries > 1), target=RetryFlow)
    assert lowering_problems(model_with(rule, flow)) == [
        "rule 'r': property 'retries' of RetryFlowProps is not part of FlowProps,"
        " the schema of Flow"
    ]


def test_a_pair_cannot_be_nested_in_where() -> None:
    customer, api = endpoints()
    flow = Flow("f", "F", customer, api)
    nested = Flow.pair.where(Flow.pair.where(FlowProps.encrypted))
    asking = Flow.pair.where(Flow.pair.is_set())
    message = [
        "rule 'r': 'pair' can't be nested, the counterpart of the counterpart is the"
        " flow itself"
    ]
    assert lowering_problems(model_with(flow_rule(nested), flow)) == message
    assert lowering_problems(model_with(flow_rule(asking), flow)) == message


def test_a_pair_inside_any_is_not_available_on_assets() -> None:
    customer, api = endpoints()
    flow = Flow("f", "F", customer, api)
    when = Flow.data.any(Flow.pair.is_set())
    assert lowering_problems(model_with(flow_rule(when), flow)) == [
        "rule 'r': 'pair' of Flow is not available on Asset"
    ]


# ------------------------------------------------------------- the analysis


def unguarded() -> Rule[Flow[Any]]:
    return Rule(
        id="weaker",
        target=Flow,
        title="{{ target.name }} is unencrypted",
        when=~FlowProps.encrypted & Flow.pair.where(FlowProps.encrypted),
    )


def guarded() -> Rule[Flow[Any]]:
    return Rule(
        id="weaker",
        target=Flow,
        title="{{ target.name }} is unencrypted",
        when=Flow.pair.is_set()
        & ~FlowProps.encrypted
        & Flow.pair.where(FlowProps.encrypted),
    )


def interaction_model(rule: Rule[Flow[Any]]) -> Model[SimpleRating]:
    customer, api = endpoints()
    request, response = request_response(
        "order",
        "Order",
        customer,
        api,
        props=FlowProps(encrypted=True),
        response_props=FlowProps(encrypted=False),
    )
    lonely = Flow("lonely", "Lonely", api, customer, props=FlowProps(encrypted=False))
    return model_with(rule, request, response, lonely)


def test_an_unguarded_where_gives_an_undecided_threat_for_an_unpaired_flow() -> None:
    analysis = analyze(interaction_model(unguarded()))
    found = {threat.element_id: threat.undecided for threat in analysis.threats}
    assert found == {"lonely": True, "order-response": False}


def test_the_is_set_guard_leaves_only_the_decided_threat() -> None:
    analysis = analyze(interaction_model(guarded()))
    found = {threat.element_id: threat.undecided for threat in analysis.threats}
    assert found == {"order-response": False}


# ------------------------------------------------------------------ the lint


def same_direction_model(*, config: LintConfig | None = None) -> Model[SimpleRating]:
    customer, api = endpoints()
    order = Asset("d", "D")
    first = Flow("f-a", "A", customer, api, data=[order])
    second = Flow("f-b", "B", customer, api, data=[order], pair=first)
    return Model("m", "M", flows=[first, second], lints=config)


def pair_findings(analysis: Analysis) -> list[LintFinding]:
    return [
        finding
        for finding in analysis.lints
        if finding.lint is Lint.PAIRED_FLOWS_NOT_OPPOSITE
    ]


def test_a_pair_that_runs_in_one_direction_is_a_finding() -> None:
    analysis = analyze(same_direction_model())
    (finding,) = pair_findings(analysis)
    assert finding.level is LintLevel.WARN
    assert finding.elements == ("f-a", "f-b")
    assert finding.message == (
        "flows 'f-a' and 'f-b' are paired, but don't run in opposite directions"
    )


def test_the_helper_never_makes_the_finding() -> None:
    customer, api = endpoints()
    request, response = request_response(
        "order",
        "Order",
        customer,
        api,
        data=[Asset("d", "D")],
        response_data=[Asset("e", "E")],
    )
    analysis = analyze(Model("m", "M", flows=[request, response]))
    assert pair_findings(analysis) == []


def test_the_finding_can_be_denied_or_allowed() -> None:
    deny = LintConfig({Lint.PAIRED_FLOWS_NOT_OPPOSITE: LintLevel.DENY})
    with pytest.raises(LintError) as info:
        analyze(same_direction_model(config=deny))
    assert [finding.lint for finding in info.value.findings] == [
        Lint.PAIRED_FLOWS_NOT_OPPOSITE
    ]
    allow = LintConfig({Lint.PAIRED_FLOWS_NOT_OPPOSITE: LintLevel.ALLOW})
    assert pair_findings(analyze(same_direction_model(config=allow))) == []


def test_pairs_across_components_with_different_data_are_fine() -> None:
    customer, api = endpoints()
    request = Flow("a-request", "A", customer, api, data=[Asset("x", "X")])
    response = Flow("a-response", "A", api, customer, pair=request)
    web = Component("web", "Web", elements=[customer], ports={"customer": customer})
    shop = Component("shop", "Shop", elements=[api], ports={"api": api})
    analysis = analyze(
        Model("m", "M", components=[web, shop], flows=[request, response])
    )
    assert pair_findings(analysis) == []


# ----------------------------------------------------------------- templates


def titled(title: str) -> Rule[Flow[Any]]:
    return Rule(id="r", target=Flow, title=title)


def test_a_title_can_name_the_counterpart_behind_a_guard() -> None:
    model = interaction_model(
        titled("{{ target.name }}{% if pair %} with {{ pair.name }}{% endif %}")
    )
    titles = {threat.element_id: threat.title for threat in analyze(model).threats}
    assert titles == {
        "lonely": "Lonely",
        "order-request": "Order (request) with Order (response)",
        "order-response": "Order (response) with Order (request)",
    }


def test_an_unguarded_counterpart_is_a_problem_for_an_unpaired_flow() -> None:
    model = interaction_model(titled("{{ pair.name }}"))
    with pytest.raises(ModelError) as info:
        analyze(model)
    assert len(info.value.problems) == 1
    assert info.value.problems[0].startswith("rule 'r': title: ")
    assert "undefined" in info.value.problems[0]
    assert info.value.problems[0].endswith("(on 'lonely')")
