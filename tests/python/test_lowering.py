from __future__ import annotations

import functools
import gc
import importlib.machinery
import json
import sys
import types
import weakref
from collections.abc import Callable
from enum import Enum
from typing import Any, cast

import pytest

import three_rules
import webshop
from helpers import (
    ROOT,
    TWIN,
    analysis_problems,
    check_golden,
    duplicate_id,
    lowering_problems,
    problems_of,
)
from threatweaver import (
    Accept,
    Assessment,
    Asset,
    Assumption,
    Boundary,
    Component,
    Control,
    ControlKind,
    DataStore,
    Eliminate,
    Entry,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    ManualThreat,
    Mitigate,
    Model,
    ModelError,
    Process,
    ProcessProps,
    Profile,
    Prop,
    Props,
    RiskLevel,
    Rule,
    SimpleRating,
    Stride,
    Transfer,
    Verification,
    analyze,
    prop,
    request_response,
)
from threatweaver._lower import IR_VERSION, lower, lower_with_enums, type_id
from threatweaver.rating import Scale

GOLDEN = ROOT / "tests" / "data" / "webshop.ir.json"


def by_id(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {item["id"]: item for item in items}


# -- the web shop --------------------------------------------------------


def test_web_shop_matches_the_golden_ir() -> None:
    ir = lower(webshop.model, webshop.assessment)
    check_golden(GOLDEN, json.dumps(ir, indent=2) + "\n")


def test_the_ir_is_versioned_and_json_compatible() -> None:
    ir = lower(webshop.model)
    assert ir["ir_version"] == IR_VERSION
    assert json.loads(json.dumps(ir)) == ir


def test_web_shop_everything_reachable_from_the_flows_is_collected() -> None:
    ir = lower(webshop.model)
    assert [e["id"] for e in ir["elements"]] == [
        "customer",
        "f-confirm",
        "f-order",
        "orders/api",
        "orders/db",
        "orders/f-store",
    ]
    assert [a["id"] for a in ir["assets"]] == ["card-data", "order-data"]
    assert [c["id"] for c in ir["components"]] == ["orders"]


def test_web_shop_component_elements_are_namespaced() -> None:
    elements = by_id(lower(webshop.model)["elements"])
    assert elements["orders/api"]["component"] == "orders"
    assert elements["orders/f-store"]["flow"]["source"] == "orders/api"
    assert elements["orders/f-store"]["flow"]["destination"] == "orders/db"
    assert elements["f-order"]["flow"]["destination"] == "orders/api"


def test_web_shop_boundaries_and_pairs() -> None:
    elements = by_id(lower(webshop.model)["elements"])
    assert elements["customer"]["boundary"] == "internet"
    assert elements["orders/api"]["boundary"] == "cloud"
    assert elements["orders/db"]["boundary"] == "cloud"
    assert elements["f-order"]["boundary"] is None
    assert elements["f-order"]["flow"]["pair"] == "f-confirm"
    assert elements["f-confirm"]["flow"]["pair"] == "f-order"


def test_web_shop_type_chains_and_schemas() -> None:
    elements = by_id(lower(webshop.model)["elements"])
    assert elements["orders/api"]["types"] == [
        "threatweaver.model.Element",
        "threatweaver.model.Process",
        "webshop.WebApp",
    ]
    assert elements["orders/api"]["schema"] == "webshop.WebAppProps"
    assert elements["f-order"]["schema"] == "threatweaver.props.FlowProps"


def test_web_shop_unset_properties_are_left_out() -> None:
    elements = by_id(lower(webshop.model)["elements"])
    assert "authenticated" not in elements["f-order"]["props"]
    assert elements["customer"]["props"] == {}


def test_web_shop_rules() -> None:
    rules = by_id(lower(webshop.model)["rules"])
    assert sorted(rules) == [
        "STRIDE.I.unencrypted-confidential-flow",
        "STRIDE.R.no-audit-logging",
        "STRIDE.S.external-entity",
        "STRIDE.T.flow-tampering",
    ]
    assert rules["STRIDE.R.no-audit-logging"]["target"] == "webshop.WebApp"
    assert rules["STRIDE.S.external-entity"]["when"] is None
    assert rules["STRIDE.T.flow-tampering"]["category"] == {
        "type": "enum",
        "id": "threatweaver.rules.Stride",
        "variant": "TAMPERING",
    }
    assert "threatweaver.rules.Stride" in by_id(lower(webshop.model)["enums"])


# -- IDs --------------------------------------------------------------------


def test_the_same_component_twice_gets_distinct_prefixes() -> None:
    eu, us = webshop.orders("orders-eu"), webshop.orders("orders-us")
    model = Model("m", "M", components=[eu, us])
    ids = {e["id"] for e in lower(model)["elements"]}
    assert {"orders-eu/api", "orders-us/api", "orders-eu/f-store"} <= ids


def test_two_different_elements_with_the_same_id_are_an_error() -> None:
    model = Model("m", "M", elements=[Process("x", "One"), Process("x", "Two")])
    assert lowering_problems(model) == [duplicate_id("element", "x")]


def test_reusing_the_same_object_is_fine() -> None:
    a, b = ExternalEntity("a", "A"), Process("b", "B")
    model = Model("m", "M", flows=[Flow("f", "F", a, b)], elements=[a, b, a])
    assert len(lower(model)["elements"]) == 3


def test_elements_in_different_components_may_share_a_local_id() -> None:
    one = Component("one", "One", elements=[Process("api", "A")])
    two = Component("two", "Two", elements=[Process("api", "A")])
    model = Model("m", "M", components=[one, two])
    assert {e["id"] for e in lower(model)["elements"]} == {"one/api", "two/api"}


def test_a_component_id_clashes_with_an_element_id() -> None:
    model = Model(
        "m", "M", elements=[Process("c", "P")], components=[Component("c", "C")]
    )
    assert lowering_problems(model) == [duplicate_id("element", "c")]


def test_duplicate_assets_boundaries_and_rules_are_errors() -> None:
    a, b = ExternalEntity("a", "A"), Process("b", "B")
    flows = [
        Flow("f1", "F1", a, b, data=[Asset("d", "D1")]),
        Flow("f2", "F2", a, b, data=[Asset("d", "D2")]),
    ]
    rules = [Rule(id="r", target=Process, title=t) for t in ("one", "two")]
    model = Model(
        "m",
        "M",
        flows=flows,
        boundaries=[Boundary("x", "X1", [a]), Boundary("x", "X2", [b])],
        profile=Profile("p", rules=rules),
    )
    found = lowering_problems(model)
    assert duplicate_id("asset", "d") in found
    assert duplicate_id("boundary", "x") in found
    assert duplicate_id("rule", "r") in found


def test_all_problems_are_reported_together() -> None:
    model = Model(
        "m",
        "M",
        elements=[Process("x", "One"), Process("x", "Two")],
        boundaries=[Boundary("b", "B1"), Boundary("b", "B2")],
    )
    found = lowering_problems(model)
    assert len(found) == 2


# -- ports ------------------------------------------------------------------


def test_outer_flows_need_a_port() -> None:
    api = Process("api", "API")
    inner = Component("c", "C", elements=[api])  # no ports
    outside = ExternalEntity("user", "User")
    model = Model("m", "M", flows=[Flow("f", "F", outside, api)], components=[inner])
    assert lowering_problems(model) == [
        "flow 'f': endpoint 'c/api' is not exposed as a port of component 'c'"
    ]


def test_flows_inside_a_component_need_no_port() -> None:
    api, db = Process("api", "API"), DataStore("db", "DB")
    component = Component("c", "C", flows=[Flow("f", "F", api, db)])
    assert len(lower(Model("m", "M", components=[component]))["elements"]) == 3


def test_nested_ports_must_be_exposed_on_every_level() -> None:
    api = Process("api", "API")
    inner = Component("inner", "Inner", elements=[api], ports={"api": api})
    outer = Component("outer", "Outer", components=[inner])  # does not re-expose
    user = ExternalEntity("user", "User")
    model = Model("m", "M", flows=[Flow("f", "F", user, api)], components=[outer])
    assert lowering_problems(model) == [
        "flow 'f': endpoint 'outer/inner/api' is not exposed as a port of"
        " component 'outer'"
    ]


def test_nested_components_get_nested_prefixes() -> None:
    api = Process("api", "API")
    inner = Component("inner", "Inner", elements=[api], ports={"api": api})
    outer = Component(
        "outer", "Outer", components=[inner], ports={"api": inner.port("api")}
    )
    user = ExternalEntity("user", "User")
    model = Model("m", "M", flows=[Flow("f", "F", user, outer.port("api"))])
    ir = lower(model)
    assert {e["id"] for e in ir["elements"]} == {"user", "f", "outer/inner/api"}
    assert by_id(ir["components"])["outer/inner"]["parent"] == "outer"


# -- boundaries -------------------------------------------------------------


def test_nested_boundaries_give_the_innermost() -> None:
    a = ExternalEntity("a", "A")
    inner = Boundary("inner", "Inner", [a])
    outer = Boundary("outer", "Outer", [inner])
    ir = lower(Model("m", "M", boundaries=[outer]))
    assert by_id(ir["boundaries"])["inner"]["parent"] == "outer"
    assert by_id(ir["boundaries"])["outer"]["parent"] is None
    assert by_id(ir["elements"])["a"]["boundary"] == "inner"


def test_an_element_listed_by_an_outer_and_an_inner_boundary_is_in_the_inner_one() -> (
    None
):
    a = ExternalEntity("a", "A")
    inner = Boundary("inner", "Inner", [a])
    outer = Boundary("outer", "Outer", [inner, a])
    assert (
        by_id(lower(Model("m", "M", boundaries=[outer]))["elements"])["a"]["boundary"]
        == "inner"
    )


def test_an_element_in_two_unrelated_boundaries_is_an_error() -> None:
    a = ExternalEntity("a", "A")
    model = Model(
        "m", "M", boundaries=[Boundary("x", "X", [a]), Boundary("y", "Y", [a])]
    )
    assert lowering_problems(model) == [
        "'a' is in several boundaries that don't contain each other: x, y"
    ]


def test_a_boundary_with_a_component_holds_its_elements() -> None:
    component = webshop.orders("orders")
    ir = lower(Model("m", "M", boundaries=[Boundary("cloud", "Cloud", [component])]))
    elements = by_id(ir["elements"])
    assert elements["orders/api"]["boundary"] == "cloud"
    assert elements["orders/db"]["boundary"] == "cloud"


def test_a_boundary_id_has_the_syntax_of_an_element_id() -> None:
    inner = Boundary("eu/dmz", "DMZ", [Process("a", "A")])
    outer = Boundary("Cloud", "Cloud", [inner])
    assert analysis_problems(Model("m", "M", boundaries=[outer])) == [
        "boundary 'Cloud': IDs consist of lowercase letters, digits and '-',"
        " and start with a letter or a digit",
        "boundary 'eu/dmz': IDs consist of lowercase letters, digits and '-',"
        " and start with a letter or a digit",
    ]


def test_flows_cannot_be_boundary_children() -> None:
    a, b = ExternalEntity("a", "A"), Process("b", "B")
    flow = Flow("f", "F", a, b)
    found = lowering_problems(Model("m", "M", boundaries=[Boundary("x", "X", [flow])]))
    assert any("flow 'f' can't be a child" in p for p in found)


def test_a_boundary_with_two_parents_is_an_error() -> None:
    child = Boundary("child", "Child")
    model = Model(
        "m",
        "M",
        boundaries=[Boundary("one", "One", [child]), Boundary("two", "Two", [child])],
    )
    assert lowering_problems(model) == [
        "boundary 'child' is a child of several boundaries"
    ]


# -- property values and schemas --------------------------------------------


class Color(Enum):
    RED = "red"
    BLUE = "blue"


class TaggedProps(ProcessProps):
    color: Prop[Color] = prop(default=Color.RED)
    names: Prop[list[str]] = prop()
    note: Prop[str | None] = prop()
    ratio: Prop[float] = prop()
    peer: Prop[Process[Any]] = prop()
    count: Prop[int] = prop(required=True)


class TaggedProcess(Process[TaggedProps]):
    pass


def test_schema_ir_describes_types_defaults_and_required() -> None:
    node = TaggedProcess("t", "T")
    ir = lower(Model("m", "M", elements=[node]))
    schema = by_id(ir["schemas"])["test_lowering.TaggedProps"]
    assert schema["mro"] == [
        "test_lowering.TaggedProps",
        "threatweaver.props.ProcessProps",
        "threatweaver.props.Props",
    ]
    fields = {f["name"]: f for f in schema["fields"]}
    assert fields["color"]["type"] == {"type": "enum", "id": "test_lowering.Color"}
    assert fields["color"]["default"] == {
        "type": "enum",
        "id": "test_lowering.Color",
        "variant": "RED",
    }
    assert fields["names"]["type"] == {"type": "list", "item": {"type": "str"}}
    assert fields["note"]["type"] == {"type": "optional", "item": {"type": "str"}}
    assert fields["ratio"]["type"] == {"type": "float"}
    assert fields["peer"]["type"] == {
        "type": "ref",
        "target": "threatweaver.model.Process",
    }
    assert fields["count"]["required"] is True
    assert "default" not in fields["count"]
    enum = by_id(ir["enums"])["test_lowering.Color"]
    assert [v["name"] for v in enum["variants"]] == ["RED", "BLUE"]


def test_property_values_are_encoded_by_declared_type() -> None:
    peer = Process("peer", "Peer")
    node = TaggedProcess(
        "t",
        "T",
        TaggedProps(
            color=Color.BLUE, names=["a", "b"], note=None, ratio=2, peer=peer, count=7
        ),
    )
    ir = lower(Model("m", "M", elements=[node, peer]))
    values = by_id(ir["elements"])["t"]["props"]
    assert values["color"] == {
        "type": "enum",
        "id": "test_lowering.Color",
        "variant": "BLUE",
    }
    assert values["names"] == {
        "type": "list",
        "items": [{"type": "str", "value": "a"}, {"type": "str", "value": "b"}],
    }
    assert values["note"] == {"type": "none"}
    assert values["ratio"] == {"type": "float", "value": 2.0}
    assert values["peer"] == {"type": "ref", "kind": "element", "value": "peer"}
    assert values["count"] == {"type": "int", "value": 7}


def test_values_of_the_wrong_type_are_reported() -> None:
    flow = Flow(
        "f",
        "F",
        ExternalEntity("a", "A"),
        Process("b", "B"),
        props=FlowProps(encrypted="yes", protocol=3),  # pyright: ignore[reportArgumentType]
    )
    found = lowering_problems(Model("m", "M", flows=[flow]))
    assert sorted(found) == [
        "'f' property 'encrypted': expected bool, got 'yes'",
        "'f' property 'protocol': expected str, got 3",
    ]


def test_a_bool_is_not_an_int() -> None:
    node = TaggedProcess("t", "T", TaggedProps(count=True))
    found = lowering_problems(Model("m", "M", elements=[node]))
    assert any("expected int, got True" in p for p in found)


def test_a_reference_to_an_element_outside_the_model_is_reported() -> None:
    node = TaggedProcess("t", "T", TaggedProps(peer=Process("lost", "Lost")))
    found = lowering_problems(Model("m", "M", elements=[node]))
    assert any("is not part of the model" in p for p in found)


def test_properties_of_the_wrong_schema_are_reported() -> None:
    node = Process("p", "P")
    node._props = FlowProps(encrypted=True)  # pyright: ignore[reportPrivateUsage, reportAttributeAccessIssue]
    found = lowering_problems(Model("m", "M", elements=[node]))
    assert found == ["'p': properties are a FlowProps, but Process takes ProcessProps"]


class WronglyAnnotatedProps(ProcessProps):
    flag: bool = prop(default=False)  # pyright: ignore[reportAssignmentType]


class WronglyAnnotated(Process[WronglyAnnotatedProps]):
    pass


@pytest.mark.parametrize(
    "values",
    [
        pytest.param([WronglyAnnotatedProps()], id="no object sets the property"),
        pytest.param(
            [WronglyAnnotatedProps(flag=True) for _ in range(3)],
            id="three objects set the property",
        ),
    ],
)
def test_fields_must_be_annotated_with_prop(
    values: list[WronglyAnnotatedProps],
) -> None:
    elements = [WronglyAnnotated(f"w{i}", "W", props) for i, props in enumerate(values)]
    where = f"{type_id(WronglyAnnotatedProps)}.flag"
    assert lowering_problems(Model("m", "M", elements=elements)) == [
        f"{where} must be annotated Prop[T], not <class 'bool'>"
    ]


class Small:
    class Settings(ProcessProps):
        size: Prop[int] = prop()


class Large:
    class Base(ProcessProps):
        size: Prop[str] = prop()
        _unit: Prop[str] = prop()

    class Settings(Base):
        pass


class SmallProcess(Process[Small.Settings]):
    pass


class LargeProcess(Process[Large.Settings]):
    pass


def test_schemas_with_the_same_names_keep_their_own_properties() -> None:
    large = cast("Any", Large.Settings)(size="XL", _unit="EU")
    elements = [
        SmallProcess("small", "S", Small.Settings(size=3)),
        LargeProcess("large", "L", large),
        LargeProcess("other", "O", Large.Settings(size="M")),
        SmallProcess("tiny", "T", Small.Settings(size=1)),
    ]
    lowered = by_id(lower(Model("m", "M", elements=elements))["elements"])
    assert {id: element["props"] for id, element in lowered.items()} == {
        "small": {"size": {"type": "int", "value": 3}},
        "large": {
            "size": {"type": "str", "value": "XL"},
            "_unit": {"type": "str", "value": "EU"},
        },
        "other": {"size": {"type": "str", "value": "M"}},
        "tiny": {"size": {"type": "int", "value": 1}},
    }


class ComparedByName(type):
    """A metaclass whose classes are equal if they have the same name."""

    def __eq__(cls, other: object) -> bool:
        return isinstance(other, type) and cls.__name__ == other.__name__

    def __hash__(cls) -> int:
        return hash(cls.__name__)


class Day:
    class Worker(Process, metaclass=ComparedByName):
        pass


class Night:
    class Worker(Process, metaclass=ComparedByName):
        pass


def test_element_types_that_compare_equal_are_still_two_types() -> None:
    rule = Rule(id="r", target=Night.Worker, title="t")
    elements = [Day.Worker("day", "D"), Night.Worker("night", "N")]
    model = Model("m", "M", profile=Profile("p", rules=[rule]), elements=elements)
    types = {id: e["types"][-1] for id, e in by_id(lower(model)["elements"]).items()}
    assert types == {"day": type_id(Day.Worker), "night": type_id(Night.Worker)}
    assert [threat.id for threat in analyze(model).threats] == ["r@night"]


def test_a_lowered_model_is_released_without_the_garbage_collector() -> None:
    model = Model("m", "M", elements=[Process("p", "P")])
    reference = weakref.ref(model)
    gc.collect()
    gc.disable()
    try:
        lower(model)
        del model
        assert reference() is None
    finally:
        gc.enable()


class GrowingProps(ProcessProps):
    old: Prop[bool] = prop()


class Growing(Process[GrowingProps]):
    pass


def test_a_property_that_a_class_gets_later_is_in_the_next_lowering(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    props = GrowingProps(old=True)
    model = Model("m", "M", elements=[Growing("g", "G", props)])
    cast("Any", props).new = 3
    assert lowering_problems(model) == ["'g': GrowingProps has no property 'new'"]

    later: Prop[int] = prop()
    later.__set_name__(GrowingProps, "new")
    monkeypatch.setattr(GrowingProps, "new", later, raising=False)
    monkeypatch.setitem(GrowingProps.__annotations__, "new", Prop[int])
    ir = lower(model)
    assert by_id(ir["elements"])["g"]["props"] == {
        "new": {"type": "int", "value": 3},
        "old": {"type": "bool", "value": True},
    }
    fields = by_id(ir["schemas"])[type_id(GrowingProps)]["fields"]
    assert [field["name"] for field in fields] == ["old", "new"]


# -- rules ------------------------------------------------------------------


def lowered_when(rule: Rule[Any]) -> dict[str, Any]:
    ir = lower(Model("m", "M", profile=Profile("p", rules=[rule])))
    return ir["rules"][0]["when"]


def test_expressions_lower_to_a_tree() -> None:
    rule = Rule(
        id="r",
        target=Flow,
        title="t",
        when=(FlowProps.protocol == "https") | ~FlowProps.encrypted,
    )
    assert lowered_when(rule) == {
        "op": "or",
        "args": [
            {
                "op": "eq",
                "args": [
                    {
                        "op": "prop",
                        "schema": "threatweaver.props.FlowProps",
                        "name": "protocol",
                    },
                    {"op": "lit", "value": {"type": "str", "value": "https"}},
                ],
            },
            {
                "op": "not",
                "args": [
                    {
                        "op": "prop",
                        "schema": "threatweaver.props.FlowProps",
                        "name": "encrypted",
                    }
                ],
            },
        ],
    }


def test_membership_and_enum_literals() -> None:
    rule = Rule(
        id="r",
        target=Flow,
        title="t",
        when=FlowProps.protocol.in_(["http", "ftp"])
        & Flow.data.any(Asset.confidentiality >= Level.HIGH),
    )
    when = lowered_when(rule)
    membership, collection = when["args"]
    assert membership["args"][1]["value"] == {
        "type": "list",
        "items": [{"type": "str", "value": "http"}, {"type": "str", "value": "ftp"}],
    }
    assert collection["op"] == "any"
    assert collection["relation"] == {
        "op": "rel",
        "owner": "threatweaver.model.Flow",
        "name": "data",
    }
    assert collection["predicate"]["args"][1]["value"] == {
        "type": "enum",
        "id": "threatweaver.props.Level",
        "variant": "HIGH",
    }


def test_a_rule_may_use_inherited_properties() -> None:
    class Child(FlowProps):
        pass

    class ChildFlow(Flow[Child]):
        pass

    rule = Rule(id="r", target=ChildFlow, title="t", when=~FlowProps.encrypted)
    assert lowered_when(rule)["op"] == "not"


def test_a_rule_cannot_use_properties_of_another_element_type() -> None:
    rule = Rule(
        id="r",
        target=ExternalEntity,
        title="t",
        when=~webshop.WebAppProps.audit_logging,
    )
    found = lowering_problems(Model("m", "M", profile=Profile("p", rules=[rule])))
    assert found == [
        "rule 'r': property 'audit_logging' of WebAppProps is not part of"
        " ExternalEntityProps, the schema of ExternalEntity"
    ]


def test_a_rule_on_a_parent_type_cannot_use_properties_of_a_subtype() -> None:
    rule = Rule(
        id="r", target=Process, title="t", when=~webshop.WebAppProps.audit_logging
    )
    found = lowering_problems(Model("m", "M", profile=Profile("p", rules=[rule])))
    assert len(found) == 1
    assert "not part of ProcessProps" in found[0]


def test_relations_are_only_available_on_their_own_element_type() -> None:
    rule = Rule(
        id="r",
        target=Process,
        title="t",
        when=Flow.data.any(Asset.confidentiality >= Level.HIGH),
    )
    found = lowering_problems(Model("m", "M", profile=Profile("p", rules=[rule])))
    assert found == ["rule 'r': 'data' of Flow is not available on Process"]


def test_predicates_are_checked_against_the_related_type() -> None:
    rule = Rule(
        id="r",
        target=Flow,
        title="t",
        when=Flow.data.any(~FlowProps.encrypted),  # a flow property on an asset
    )
    found = lowering_problems(Model("m", "M", profile=Profile("p", rules=[rule])))
    assert len(found) == 1
    assert "property 'encrypted' of FlowProps is not part of Asset" in found[0]


def test_a_rule_target_must_be_an_element_type() -> None:
    rule = Rule(id="r", target=int, title="t")  # pyright: ignore[reportArgumentType, reportUnknownVariableType]
    found = lowering_problems(Model("m", "M", profile=Profile("p", rules=[rule])))  # pyright: ignore[reportUnknownArgumentType]
    assert "not an element type" in found[0]


def test_derived_values_are_only_available_on_their_own_element_type() -> None:
    rule = Rule(id="r", target=Process, title="t", when=Flow.crosses_boundary)
    found = lowering_problems(Model("m", "M", profile=Profile("p", rules=[rule])))
    assert found == ["rule 'r': 'crosses_boundary' of Flow is not available on Process"]


# The core matches on these op names, so each operator must lower to its own.
@pytest.mark.parametrize(
    ("when", "op"),
    [
        (FlowProps.protocol != "http", "ne"),
        (TaggedProps.count < 1, "lt"),
        (TaggedProps.count <= 1, "le"),
        (TaggedProps.count > 1, "gt"),
        (TaggedProps.count >= 1, "ge"),
        (TaggedProps.count == 1, "eq"),
        (TaggedProps.count.is_(1), "eq"),
        (TaggedProps.count.in_([1, 2]), "in"),
        (TaggedProps.count.is_set(), "is_set"),
        (~TaggedProps.count.is_set(), "not"),
        (TaggedProps.count.is_set() & TaggedProps.ratio.is_set(), "and"),
        (TaggedProps.count.is_set() | TaggedProps.ratio.is_set(), "or"),
    ],
)
def test_every_operator_lowers_to_its_op(when: Any, op: str) -> None:
    target = Flow if op == "ne" else TaggedProcess
    rule = Rule(id="r", target=target, title="t", when=when)
    assert lowered_when(rule)["op"] == op


def test_all_lowers_like_any() -> None:
    rule = Rule(
        id="r",
        target=Flow,
        title="t",
        when=Flow.data.all(Asset.confidentiality.is_set()),
    )
    when = lowered_when(rule)
    assert when["op"] == "all"
    assert when["predicate"] == {
        "op": "is_set",
        "args": [
            {
                "op": "prop",
                "schema": "threatweaver.model.Asset",
                "name": "confidentiality",
            }
        ],
    }


def test_a_literal_operand_on_the_left_is_reflected() -> None:
    rule = Rule(id="r", target=TaggedProcess, title="t", when=3 <= TaggedProps.count)  # noqa: SIM300
    when = lowered_when(rule)
    assert when["op"] == "ge"
    assert when["args"][0]["op"] == "prop"
    assert when["args"][1] == {"op": "lit", "value": {"type": "int", "value": 3}}


def test_unsupported_literals_are_reported() -> None:
    rule = Rule(id="r", target=Flow, title="t", when=FlowProps.protocol == object())  # pyright: ignore[reportArgumentType]
    found = lowering_problems(Model("m", "M", profile=Profile("p", rules=[rule])))
    assert len(found) == 1
    assert found[0].startswith("rule 'r': unsupported literal <object")


def test_a_model_without_a_profile_has_no_rules() -> None:
    ir = lower(Model("m", "M", elements=[Process("p", "P")]))
    assert ir["profile"] is None
    assert ir["rules"] == []


# -- reachability and determinism -------------------------------------------


def test_the_same_process_can_be_reused_in_two_models() -> None:
    process = Process("api", "API")
    first = Model("first", "First", elements=[process])
    flow = Flow("request", "Request", ExternalEntity("client", "Client"), process)
    second = Model("second", "Second", flows=[flow])

    original = lower(first)
    assert list(by_id(original["elements"])) == ["api"]
    assert set(by_id(lower(second)["elements"])) == {"client", "request", "api"}
    assert lower(first) == original


def test_the_counterpart_of_a_flow_is_collected() -> None:
    model = Model("m", "M", flows=[webshop.f_order])
    ids = {e["id"] for e in lower(model)["elements"]}
    assert "f-confirm" in ids


def test_the_ir_does_not_depend_on_the_order_of_the_model_inputs() -> None:
    def build(reverse: bool) -> Model:
        def order[T](items: list[T]) -> list[T]:
            return items[::-1] if reverse else items

        a, b, c = ExternalEntity("a", "A"), Process("b", "B"), DataStore("c", "C")
        d1, d2 = Asset("d1", "D1"), Asset("d2", "D2")
        flows = [
            Flow("f1", "F1", a, b, data=order([d1, d2])),
            Flow("f2", "F2", b, c, data=[d2]),
        ]
        boundaries = [Boundary("x", "X", [a]), Boundary("y", "Y", order([b, c]))]
        return Model("m", "M", flows=order(flows), boundaries=order(boundaries))

    assert lower(build(reverse=False)) == lower(build(reverse=True))


# -- values -----------------------------------------------------------------


def test_enum_variants_are_numbered_by_position_if_their_values_are_not_ints() -> None:
    ir = lower(Model("m", "M", elements=[TaggedProcess("t", "T")]))
    variants = by_id(ir["enums"])["test_lowering.Color"]["variants"]
    assert variants == [{"name": "RED", "value": 0}, {"name": "BLUE", "value": 1}]
    level = by_id(lower(webshop.model)["enums"])["threatweaver.props.Level"]
    assert [v["value"] for v in level["variants"]] == [1, 2, 3]


def test_a_missing_required_property_is_not_a_lowering_error() -> None:
    # Reported by the lint missing-required-property in the core (ch. 8.2).
    ir = lower(Model("m", "M", elements=[TaggedProcess("t", "T", TaggedProps())]))
    assert by_id(ir["elements"])["t"]["props"] == {}


def test_properties_set_after_construction_are_lowered() -> None:
    flow = Flow("f", "F", ExternalEntity("a", "A"), Process("b", "B"))
    flow.props.encrypted = True
    values = by_id(lower(Model("m", "M", flows=[flow]))["elements"])["f"]["props"]
    assert values == {"encrypted": {"type": "bool", "value": True}}


def test_misspelled_properties_are_problems_that_name_the_element() -> None:
    given = FlowProps(encryptd=True)  # pyright: ignore[reportCallIssue]
    assigned = FlowProps(protocol="https")
    assigned.authentcated = True  # pyright: ignore[reportAttributeAccessIssue]
    a, b = Process("a", "A"), Process("b", "B")
    b.props.colour = "red"  # pyright: ignore[reportAttributeAccessIssue]
    flows = [Flow("f", "F", a, b, props=given), Flow("g", "G", a, b, props=assigned)]
    component = Component("c", "C", flows=flows)
    assert sorted(lowering_problems(Model("m", "M", components=[component]))) == [
        "'c/b': ProcessProps has no property 'colour'",
        "'c/f': FlowProps has no property 'encryptd' (did you mean 'encrypted'?)",
        "'c/g': FlowProps has no property 'authentcated'"
        " (did you mean 'authenticated'?)",
    ]


def test_every_misspelled_property_is_reported_with_the_wrong_values() -> None:
    props = TaggedProps(nmaes=["x"], colr="x", names=3)  # pyright: ignore[reportCallIssue]
    node = TaggedProcess("t", "T", props)
    assert lowering_problems(Model("m", "M", elements=[node, node])) == [
        "'t': TaggedProps has no property 'colr' (did you mean 'color'?)",
        "'t': TaggedProps has no property 'nmaes' (did you mean 'names'?)",
        "'t' property 'names': expected list[str], got 3",
    ]


def test_misspelled_properties_shared_by_two_elements_are_reported_for_both() -> None:
    shared = FlowProps(encryptd=True)  # pyright: ignore[reportCallIssue]
    a, b = Process("a", "A"), Process("b", "B")
    flows = [Flow(name, "F", a, b, props=shared) for name in ("f", "g")]
    hint = "FlowProps has no property 'encryptd' (did you mean 'encrypted'?)"
    assert sorted(lowering_problems(Model("m", "M", flows=flows))) == [
        f"'f': {hint}",
        f"'g': {hint}",
    ]


def test_misspelled_properties_of_the_wrong_schema_are_reported_too() -> None:
    props: Any = FlowProps(encryptd=True)  # pyright: ignore[reportCallIssue]
    assert lowering_problems(Model("m", "M", elements=[Process("p", "P", props)])) == [
        "'p': properties are a FlowProps, but Process takes ProcessProps",
        "'p': FlowProps has no property 'encryptd' (did you mean 'encrypted'?)",
    ]


def test_a_private_name_given_to_the_constructor_is_a_misspelled_property() -> None:
    props = FlowProps(_encrypted=True)  # pyright: ignore[reportCallIssue]
    flow = Flow("f", "F", Process("a", "A"), Process("b", "B"), props=props)
    assert lowering_problems(Model("m", "M", flows=[flow])) == [
        "'f': FlowProps has no property '_encrypted' (did you mean 'encrypted'?)"
    ]


class NotedProps(ProcessProps):
    """Properties with attributes that aren't properties."""

    note: Prop[str] = prop(default="none")
    tags: Prop[list[str]] = prop(default=[])

    def __init__(self, **values: Any) -> None:
        super().__init__(**values)
        self._reads = 0

    @functools.cached_property
    def length(self) -> int:
        return len(self.note)


class NotedProcess(Process[NotedProps]):
    pass


def test_what_a_schema_keeps_for_itself_is_no_misspelled_property() -> None:
    props = NotedProps(note="abc")
    props._reads += props.length  # pyright: ignore[reportPrivateUsage]
    props.tags.append("x")  # stores the copy of the default
    ir = lower(Model("m", "M", elements=[NotedProcess("n", "N", props)]))
    assert set(by_id(ir["elements"])["n"]["props"]) == {"note", "tags"}


def test_a_cached_property_given_to_the_constructor_is_no_property() -> None:
    props = NotedProps(note="abc", length=5)
    assert props.length == 3  # still computed
    assert lowering_problems(
        Model("m", "M", elements=[NotedProcess("n", "N", props)])
    ) == ["'n': NotedProps has no property 'length'"]


def test_an_optional_with_a_value_encodes_the_value() -> None:
    node = TaggedProcess("t", "T", TaggedProps(note="hi"))
    values = by_id(lower(Model("m", "M", elements=[node]))["elements"])["t"]["props"]
    assert values["note"] == {"type": "str", "value": "hi"}


def test_wrong_list_items_and_enums_of_another_type_are_reported() -> None:
    node = TaggedProcess(
        "t",
        "T",
        TaggedProps(names=["a", 1], color=Level.HIGH),  # pyright: ignore[reportArgumentType]
    )
    found = lowering_problems(Model("m", "M", elements=[node]))
    assert "'t' property 'color': expected Color, got <Level.HIGH: 3>" in found
    assert "'t' property 'names': expected list[str], got ['a', 1]" in found


def test_asset_problems_name_the_asset() -> None:
    asset = Asset("d", "D", confidentiality="high")  # pyright: ignore[reportArgumentType]
    flow = Flow("f", "F", ExternalEntity("a", "A"), Process("b", "B"), data=[asset])
    found = lowering_problems(Model("m", "M", flows=[flow]))
    assert found == ["asset 'd' property 'confidentiality': expected Level, got 'high'"]


def test_the_error_message_lists_every_problem() -> None:
    error = ModelError(["one", "two"])
    assert str(error) == "2 problems found:\n  - one\n  - two"
    assert str(ModelError(["one"])).startswith("1 problem found:")


# -- type IDs, shared rules and cycles -----------------------------------------


def test_a_built_in_element_cannot_carry_an_extended_schema() -> None:
    # Ch. 8.2: no rule could target the additional properties. pyright can't
    # reject it (the schema type variable is inferred), so lowering must.
    node = Process("p", "P", webshop.WebAppProps(audit_logging=False))
    found = lowering_problems(Model("m", "M", elements=[node]))
    assert any("WebAppProps" in p for p in found)


def test_reusing_the_same_rule_object_is_fine() -> None:
    # Ch. 8.3 and 8.10: only two *different* objects with one ID are an error.
    # (`derive` refuses to add a rule that the profile has, so build the list.)
    profile = Profile("x", rules=[*three_rules.RULES, three_rules.spoofing])
    assert len(lower(Model("m", "M", profile=profile))["rules"]) == 3


def _local_schema() -> type[Process[Any]]:
    class LocalProps(ProcessProps):
        x: Prop[int] = prop()

    class LocalProcess(Process[LocalProps]):
        pass

    return LocalProcess


def test_two_schema_classes_with_the_same_type_id_are_an_error() -> None:
    one, two = _local_schema(), _local_schema()
    model = Model("m", "M", elements=[one("a", "A"), two("b", "B")])
    found = lowering_problems(model)
    assert any("_local_schema.<locals>.LocalProps" in p for p in found)


class Mixed(Enum):
    A = 1
    B = "b"
    C = 0


class MixedProps(ProcessProps):
    value: Prop[Mixed] = prop()


class MixedProcess(Process[MixedProps]):
    pass


def test_enum_variant_numbers_are_unique() -> None:
    ir = lower(Model("m", "M", elements=[MixedProcess("p", "P")]))
    variants = by_id(ir["enums"])["test_lowering.Mixed"]["variants"]
    numbers = [v["value"] for v in variants]
    assert len(set(numbers)) == len(numbers)


def test_a_boundary_cycle_is_reported_once_even_without_elements() -> None:
    a = Boundary("a", "A")
    b = Boundary("b", "B", [a])
    a.children.append(b)
    assert lowering_problems(Model("m", "M", boundaries=[a])) == [
        "boundaries are nested in a cycle"
    ]


def test_a_flow_passed_as_a_component_element_is_not_lost() -> None:
    a, b = Process("a", "A"), Process("b", "B")
    component = Component("c", "C", elements=[Flow("f", "F", a, b)])
    try:
        ids = {
            e["id"] for e in lower(Model("m", "M", components=[component]))["elements"]
        }
    except ModelError:
        return  # rejecting it is fine too
    assert ids == {"c/a", "c/b", "c/f"}


def test_a_property_declared_on_an_element_type_is_rejected() -> None:
    with pytest.raises((TypeError, RuntimeError, ModelError)):

        class Odd(Process):
            secret: Prop[bool] = prop()

        lower(Model("m", "M", elements=[Odd("o", "O")]))


# -- wrong endpoints, IDs and categories ---------------------------------------


def test_data_stores_list_the_assets_they_store() -> None:
    asset = Asset("secrets", "Secrets", confidentiality=Level.HIGH)
    store = DataStore("db", "DB", data=[asset])
    ir = lower(Model("m", "M", elements=[store]))
    assert by_id(ir["elements"])["db"]["store"] == {"data": ["secrets"]}
    assert [a["id"] for a in ir["assets"]] == ["secrets"]
    assert "store" not in by_id(lower(webshop.model)["elements"])["customer"]


def test_a_flow_cannot_be_the_endpoint_of_a_flow() -> None:
    a, b = ExternalEntity("a", "A"), Process("b", "B")
    inner = Flow("inner", "Inner", a, b)
    outer = Flow("outer", "Outer", inner, b)
    found = lowering_problems(Model("m", "M", flows=[outer]))
    assert found == ["flow 'outer': endpoint 'inner' is a flow, not a DFD element"]


def test_an_id_that_is_not_a_string_is_a_problem_not_a_crash() -> None:
    node = Process(3, "Three")  # pyright: ignore[reportArgumentType]
    component = Component(4, "Four", elements=[Process("p", "P")])  # pyright: ignore[reportArgumentType]
    found = lowering_problems(Model("m", "M", elements=[node], components=[component]))
    assert "Process(3) has an ID that is not a string: 3" in found
    assert "Component(4) has an ID that is not a string: 4" in found


def test_a_wrong_component_id_is_reported_once_not_for_each_path_built_from_it() -> (
    None
):
    parts = [Process(name, name.upper()) for name in ("a", "b", "c")]
    component = Component(5, "Five", elements=parts)  # pyright: ignore[reportArgumentType]
    assert lowering_problems(Model("m", "M", components=[component])) == [
        "Component(5) has an ID that is not a string: 5"
    ]


def test_a_subclass_of_the_bound_schema_is_not_accepted() -> None:
    class Narrower(webshop.WebAppProps):
        pass

    node = webshop.WebApp("w", "W", Narrower(audit_logging=True))
    found = lowering_problems(Model("m", "M", elements=[node]))
    assert found == ["'w': properties are a Narrower, but WebApp takes WebAppProps"]


def test_the_same_rule_object_twice_is_one_rule_but_two_objects_clash() -> None:
    rule = Rule(id="r", target=Process, title="t")
    ir = lower(Model("m", "M", profile=Profile("p", rules=[rule, rule])))
    assert [r["id"] for r in ir["rules"]] == ["r"]
    twin = Rule(id="r", target=Process, title="other")
    found = lowering_problems(Model("m", "M", profile=Profile("p", rules=[rule, twin])))
    assert found == [duplicate_id("rule", "r")]
    # Repeating the first object adds nothing, the other one clashes each time.
    rules = [rule, twin, rule, twin]
    found = lowering_problems(Model("m", "M", profile=Profile("p", rules=rules)))
    assert found == [duplicate_id("rule", "r")] * 2


def test_an_entry_for_a_copy_of_a_rule_of_the_profile() -> None:
    rule, copy = (Rule(id="r", target=Process, title="t") for _ in range(2))
    api = Process("api", "API")
    model = Model("m", "M", profile=Profile("p", rules=[rule]), elements=[api])
    assessment = Assessment(model)
    assessment.threat(copy, api).not_applicable("No.")
    assert lowering_problems(model, assessment) == [
        "assessment entry 'r@api': rule 'r' is not in the profile 'p'" + TWIN
    ]


def test_a_boundary_cycle_with_elements_is_reported_once() -> None:
    a_entity = ExternalEntity("e", "E")
    a = Boundary("a", "A", [a_entity])
    b = Boundary("b", "B", [a])
    a.children.append(b)
    found = lowering_problems(Model("m", "M", boundaries=[a, b]))
    assert found == ["boundaries are nested in a cycle"]


def test_a_rule_category_is_an_enum_value_of_its_own_type() -> None:
    class Taxonomy(Enum):
        ONE = "one"

    rule = Rule(id="r", target=Process, title="t", category=Taxonomy.ONE)
    ir = lower(Model("m", "M", profile=Profile("p", rules=[rule])))
    assert ir["rules"][0]["category"]["id"].endswith("Taxonomy")
    assert ir["rules"][0]["category"]["id"] in [e["id"] for e in ir["enums"]]


def test_a_main_module_gets_the_same_type_id_as_when_imported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Fake:
        __module__ = "__main__"
        __qualname__ = "WebAppProps"

    main = types.ModuleType("__main__")
    main.__file__ = "/somewhere/web_shop.py"
    main.__spec__ = None
    monkeypatch.setitem(sys.modules, "__main__", main)
    assert type_id(Fake) == "web_shop.WebAppProps"

    main.__spec__ = importlib.machinery.ModuleSpec("pkg.web_shop", None)
    assert type_id(Fake) == "pkg.web_shop.WebAppProps"


class Backwards(Enum):
    HIGH = 3
    LOW = 1


class BackwardsProps(ProcessProps):
    level: Prop[Backwards] = prop()


class BackwardsProcess(Process[BackwardsProps]):
    pass


def test_an_enum_with_int_values_is_ordered_by_value_not_position() -> None:
    ir = lower(Model("m", "M", elements=[BackwardsProcess("p", "P")]))
    variants = by_id(ir["enums"])["test_lowering.Backwards"]["variants"]
    assert variants == [{"name": "HIGH", "value": 3}, {"name": "LOW", "value": 1}]


# -- non-finite values, schema chains and references ---------------------------


class FloatProps(ProcessProps):
    ratio: Prop[float] = prop()


class FloatProcess(Process[FloatProps]):
    pass


def test_a_non_finite_float_names_the_property() -> None:
    node = FloatProcess("t", "T", FloatProps(ratio=float("inf")))
    found = lowering_problems(Model("m", "M", elements=[node]))
    assert found == ["'t' property 'ratio': inf is not a finite number"]


def test_a_non_finite_literal_in_a_rule_names_the_rule() -> None:
    rule = Rule(
        id="r",
        target=FloatProcess,
        title="t",
        when=FloatProps.ratio < float("nan"),
    )
    found = lowering_problems(Model("m", "M", profile=Profile("p", rules=[rule])))
    assert found == ["rule 'r': nan is not a finite number"]


class OtherProps(Props):
    pass


class OddFlow(Flow[OtherProps]):  # pyright: ignore[reportInvalidTypeArguments]
    pass


def test_an_element_schema_must_derive_from_the_schema_of_its_parent_type() -> None:
    odd = OddFlow("f", "F", Process("a", "A"), Process("b", "B"))
    found = lowering_problems(Model("m", "M", flows=[odd]))
    assert found == [
        "OddFlow: its schema OtherProps doesn't derive from FlowProps,"
        " the schema of Flow"
    ]


class Misfit:
    class Worker(ExternalEntity[OtherProps], metaclass=ComparedByName):  # pyright: ignore[reportInvalidTypeArguments]
        pass


@pytest.mark.parametrize("wrong_first", [True, False])
def test_the_schema_of_each_of_two_types_that_compare_equal_is_checked(
    wrong_first: bool,
) -> None:
    elements = [Misfit.Worker("m", "M"), Day.Worker("d", "D")]
    if not wrong_first:
        elements.reverse()
    assert lowering_problems(Model("m", "M", elements=elements)) == [
        "Worker: its schema OtherProps doesn't derive from ExternalEntityProps,"
        " the schema of ExternalEntity"
    ]


def test_a_rule_on_such_a_type_is_reported_without_elements() -> None:
    rule = Rule(id="r", target=OddFlow, title="t")
    found = lowering_problems(Model("m", "M", profile=Profile("p", rules=[rule])))
    assert len(found) == 1
    assert found[0].startswith("OddFlow: its schema OtherProps")


def test_schemas_list_their_mro_in_the_order_of_python() -> None:
    ir = lower(Model("m", "M", elements=[TaggedProcess("t", "T")]))
    assert by_id(ir["schemas"])["test_lowering.TaggedProps"]["mro"][0] == (
        "test_lowering.TaggedProps"
    )


class HoldsAssetProps(ProcessProps):
    held: Prop[Asset | None] = prop()


class HoldsAsset(Process[HoldsAssetProps]):
    pass


def test_a_reference_says_whether_it_points_to_an_element_or_an_asset() -> None:
    asset = Asset("shared", "Shared")
    same_id = Process("shared", "Same ID as the asset")
    holder = HoldsAsset("t", "T", HoldsAssetProps(held=asset))
    store = DataStore("db", "DB", data=[asset])
    ir = lower(Model("m", "M", elements=[holder, same_id, store]))
    held = by_id(ir["elements"])["t"]["props"]["held"]
    assert held == {"type": "ref", "kind": "asset", "value": "shared"}


# -- controls, the rating scheme, references -----------------------------------


def test_controls_are_lowered_by_id_and_attached_by_id() -> None:
    ir = lower(webshop.model)
    assert ir["controls"] == [
        {
            "id": "order-signing",
            "name": "Signed orders",
            "description": (
                "The client signs each order, and the API checks the signature."
            ),
            "kinds": [],
            "evidence": [],
            "component": None,
        }
    ]
    elements = by_id(ir["elements"])
    assert elements["f-order"]["controls"] == ["order-signing"]
    assert elements["f-confirm"]["controls"] == []


def test_one_control_on_several_elements_is_one_control() -> None:
    shared = Control("tls", "TLS")
    first = Process("a", "A", controls=[shared, shared])
    second = Process("b", "B", controls=[shared])
    ir = lower(Model("m", "M", elements=[first, second]))
    assert [c["id"] for c in ir["controls"]] == ["tls"]
    assert by_id(ir["elements"])["a"]["controls"] == ["tls"]
    assert by_id(ir["elements"])["b"]["controls"] == ["tls"]


def test_controls_are_sorted_by_id() -> None:
    process = Process("a", "A", controls=[Control("zeta", "Z"), Control("alpha", "A")])
    ir = lower(Model("m", "M", elements=[process]))
    assert [c["id"] for c in ir["controls"]] == ["alpha", "zeta"]
    assert ir["elements"][0]["controls"] == ["alpha", "zeta"]


def test_two_controls_with_the_same_id_are_a_problem() -> None:
    first = Process("a", "A", controls=[Control("tls", "One")])
    second = Process("b", "B", controls=[Control("tls", "Two")])
    assert lowering_problems(Model("m", "M", elements=[first, second])) == [
        duplicate_id("control", "tls")
    ]


def test_something_that_is_not_a_control_is_a_problem() -> None:
    process = Process("a", "A", controls=["tls"])  # pyright: ignore[reportArgumentType]
    assert lowering_problems(Model("m", "M", elements=[process])) == [
        "'a': 'tls' is not a control"
    ]


def test_without_an_assessment_the_ir_has_the_new_keys_empty() -> None:
    ir = lower(Model("m", "M"))
    assert ir["controls"] == []
    assert ir["rating_scheme"]["id"] == "threatweaver.rating.simple"
    assert ir["assessment"] == []


def test_the_rating_scheme_of_the_profile_is_lowered() -> None:
    ir = lower(Model("m", "M", profile=three_rules.profile))
    assert ir["rating_scheme"] == {
        "id": "threatweaver.rating.simple",
        "kind": "composed",
        "levels": "threatweaver.rating.RiskLevel",
        "factors": [{"name": "level", "scale": "threatweaver.rating.RiskLevel"}],
        "level": {"op": "factor", "name": "level"},
        "value": None,
    }
    levels = by_id(ir["enums"])["threatweaver.rating.RiskLevel"]
    assert [(v["name"], v["value"]) for v in levels["variants"]] == [
        ("NONE", 0),
        ("LOW", 1),
        ("MEDIUM", 2),
        ("HIGH", 3),
        ("CRITICAL", 4),
    ]


def test_every_enum_of_the_ir_is_found_again_by_its_id() -> None:
    control = Control("c", "C", kinds=[Backwards.LOW])
    process = Process("p", "P", controls=[control])
    model = Model("m", "M", profile=three_rules.profile, elements=[process])
    ir, enums = lower_with_enums(model)
    assert enums == {
        "test_lowering.Backwards": Backwards,
        "threatweaver.model.ControlKind": ControlKind,
        "threatweaver.props.Level": Level,
        "threatweaver.rating.RiskLevel": RiskLevel,
        "threatweaver.rules.Stride": Stride,
    }
    assert sorted(enums) == [enum["id"] for enum in ir["enums"]]


class Fractions(Scale):
    HALF = 0.5
    ONE = 1


class Names(Scale):
    LOW = "low"


class FractionProps(ProcessProps):
    level: Prop[Fractions] = prop()


class FractionProcess(Process[FractionProps]):
    pass


def test_a_scale_needs_integer_weights() -> None:
    process = FractionProcess("a", "A", FractionProps(level=Fractions.HALF))
    assert lowering_problems(Model("m", "M", elements=[process])) == [
        "scale 'test_lowering.Fractions': the member values must be integers,"
        " they are the weights"
    ]


def test_a_scale_with_names_as_values_is_a_problem_too() -> None:
    class NamesProps(ProcessProps):
        level: Prop[Names] = prop()

    rule = Rule(id="r", target=Process, title="t", when=NamesProps.level == Names.LOW)
    found = lowering_problems(Model("m", "M", profile=Profile("p", rules=[rule])))
    assert any("the member values must be integers" in problem for problem in found)


def test_a_plain_string_for_references_is_a_problem() -> None:
    rule = Rule(id="r", target=Process, title="t", references="CWE-319")
    assert lowering_problems(Model("m", "M", profile=Profile("p", rules=[rule]))) == [
        "rule 'r': references must be a list of strings, got 'CWE-319'"
    ]


def test_rule_references_are_lowered_as_given() -> None:
    rule = Rule(id="r", target=Process, title="t", references=("CWE-1", "CWE-2"))
    ir = lower(Model("m", "M", profile=Profile("p", rules=[rule])))
    assert ir["rules"][0]["references"] == ["CWE-1", "CWE-2"]


# -- a string where a list of objects is expected ----------------------------------

# `Sequence[X]` accepts a `str`. pyright rejects it, and at runtime a string is
# one wrong item, not one per character.


def _model_with(**lists: Any) -> Model:
    return Model("m", "M", **lists)


STRING_CASES: dict[str, tuple[Callable[[Any], Model], str]] = {
    "element-controls": (
        lambda text: _model_with(elements=[Process("p", "P", controls=text)]),
        "'p': 'xy' is not a control",
    ),
    "boundary-children": (
        lambda text: _model_with(
            elements=[Process("a", "A")], boundaries=[Boundary("z", "Z", text)]
        ),
        "'xy' is not a model element",
    ),
    "assumption-relates-to": (
        lambda text: _model_with(
            elements=[Process("a", "A")],
            assumptions=[Assumption("v", "V", relates_to=text)],
        ),
        "assumption 'v': 'xy' is not a model element",
    ),
    "model-flows": (
        lambda text: _model_with(flows=text),
        "'xy' is not a model element",
    ),
    "model-elements": (
        lambda text: _model_with(elements=text),
        "'xy' is not a model element",
    ),
    "model-components": (
        lambda text: _model_with(components=text),
        "'xy' is not a model element",
    ),
    "model-boundaries": (
        lambda text: _model_with(boundaries=text),
        "'xy' is not a model element",
    ),
    "model-assumptions": (
        lambda text: _model_with(assumptions=text),
        "'xy' is not an assumption",
    ),
}


@pytest.mark.parametrize("case", list(STRING_CASES))
def test_a_string_instead_of_a_list_is_one_wrong_item(case: str) -> None:
    build, expected = STRING_CASES[case]
    assert lowering_problems(build("xy")) == [expected]


def test_a_string_instead_of_a_list_of_controls_in_a_mitigation() -> None:
    process = Process("a", "A")
    model = Model("m", "M", elements=[process], profile=three_rules.profile)
    assessment = Assessment(model)
    assessment.threat("r@a").rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Mitigate("m", residual=SimpleRating.residual(), controls=cast("Any", "xy"))
    )
    assert lowering_problems(model, assessment) == [
        "assessment entry 'r@a': 'xy' is not a control"
    ]


# -- wrong items in data, components and profiles -------------------------------


@pytest.mark.parametrize(
    "wrong", [3, "xy", Process("x", "X")], ids=["int", "str", "element"]
)
def test_wrong_data_items_are_problems(wrong: Any) -> None:
    asset = Asset("orders", "Orders")
    a, b = Process("a", "A"), Process("b", "B")
    flow = Flow("f", "F", a, b, data=[asset, wrong])
    store = DataStore("db", "DB", data=[wrong])
    model = Model("m", "M", flows=[flow], elements=[store])
    assert lowering_problems(model) == [
        f"'db': {wrong!r} is not an asset",
        f"'f': {wrong!r} is not an asset",
    ]


def test_a_string_as_data_is_one_wrong_item() -> None:
    store = DataStore("db", "DB", data=cast("Any", "xy"))
    flow = Flow("f", "F", Process("a", "A"), store, data=cast("Any", "uv"))
    assert lowering_problems(Model("m", "M", flows=[flow])) == [
        "'f': 'uv' is not an asset",
        "'db': 'xy' is not an asset",
    ]


@pytest.mark.parametrize("name", ["data", "assets"])
def test_assigning_something_else_than_a_list_is_one_problem(name: str) -> None:
    store = DataStore("db", "DB")
    flow = Flow("f", "F", Process("a", "A"), store)
    setattr(flow, name, "uv")
    setattr(store, name, Asset("orders", "Orders"))
    assert lowering_problems(Model("m", "M", flows=[flow])) == [
        "'f': 'uv' is not an asset",
        "'db': expected a list of assets, got Asset('orders')",
    ]


def test_an_assigned_list_is_copied() -> None:
    assets = [Asset("orders", "Orders")]
    store = DataStore("db", "DB")
    store.data = assets
    assets.append(Asset("other", "Other"))
    assert [asset.id for asset in store.data] == ["orders"]
    store.data = (asset for asset in assets)  # pyright: ignore[reportAttributeAccessIssue]
    assert [asset.id for asset in store.data] == ["orders", "other"]


def test_a_string_as_the_rules_of_a_profile_is_one_wrong_item() -> None:
    profile = Profile("p", rules=cast("Any", "xy"))
    model = Model("m", "M", elements=[Process("a", "A")], profile=profile)
    assert lowering_problems(model) == ["profile 'p': 'xy' is not a rule"]


def test_wrong_items_of_a_component_are_reported_together() -> None:
    a, b = Process("a", "A"), Process("b", "B")
    with pytest.raises(ModelError) as info:
        Component(
            "c",
            "C",
            elements=cast("Any", [a, 3]),
            flows=cast("Any", "xy"),
            components=cast("Any", [b]),
        )
    assert info.value.problems == [
        "component 'c': 3 is not an element",
        "component 'c': 'xy' is not a flow",
        "component 'c': Process('b') is not a component",
    ]


def test_a_wrong_rule_in_a_profile_is_a_problem() -> None:
    profile = Profile("p", rules=cast("Any", [three_rules.spoofing, 3, "xy"]))
    model = Model("m", "M", elements=[Process("a", "A")], profile=profile)
    assert lowering_problems(model) == [
        "profile 'p': 3 is not a rule",
        "profile 'p': 'xy' is not a rule",
    ]


def shop_with(**lists: Any) -> Model:
    """A model of one process, with `lists` as further arguments of `Model`."""
    return Model("m", "M", elements=[Process("p", "P")], **lists)


STRAY = Process("stray", "Stray")


@pytest.mark.parametrize(
    ("model", "problem"),
    [
        (
            Model("m", "M", elements=cast("Any", ["x", "x"])),
            "'x' is not a model element",
        ),
        (shop_with(assumptions=["x", "x"]), "'x' is not an assumption"),
        (
            shop_with(boundaries=[Boundary("b", "B", cast("Any", ["x", "x"]))]),
            "'x' is not a model element",
        ),
        (
            Model(
                "m", "M", elements=[Process("q", "Q", controls=cast("Any", ["x", "x"]))]
            ),
            "'q': 'x' is not a control",
        ),
        (
            shop_with(
                assumptions=[Assumption("a", "A", relates_to=cast("Any", ["x", "x"]))]
            ),
            "assumption 'a': 'x' is not a model element",
        ),
        (
            shop_with(assumptions=[Assumption("a", "A", relates_to=[STRAY, STRAY])]),
            "assumption 'a': element 'stray' is not part of the model",
        ),
        (
            shop_with(profile=Profile("r", rules=cast("Any", ["x", "x"]))),
            "profile 'r': 'x' is not a rule",
        ),
    ],
    ids=[
        "elements",
        "assumptions",
        "boundary",
        "controls",
        "relates_to",
        "relates_to-stray",
        "rules",
    ],
)
def test_a_wrong_item_listed_twice_is_reported_once(model: Model, problem: str) -> None:
    assert lowering_problems(model) == [problem]


@pytest.mark.parametrize(
    ("control", "problem"),
    [
        ("x", "'x' is not a control"),
        (
            Control("tls", "TLS"),
            "control 'tls' is not attached to any element of the model",
        ),
    ],
)
def test_a_wrong_control_of_a_mitigation_listed_twice_is_reported_once(
    control: Any, problem: str
) -> None:
    model = shop_with()
    assessment = Assessment(model)
    assessment.threat("r@p").rate(SimpleRating(level=RiskLevel.HIGH)).treat(
        Mitigate(
            "Encrypted.",
            controls=[control, control],
            residual=SimpleRating.residual(level=RiskLevel.LOW),
        )
    )
    assert lowering_problems(model, assessment) == [
        f"assessment entry 'r@p': {problem}"
    ]


def test_a_wrong_item_of_a_component_listed_twice_is_reported_once() -> None:
    owned = Process("a", "A")
    Component("first", "First", elements=[owned])
    found = problems_of(
        lambda: Component("c", "C", elements=cast("Any", ["x", "x", owned, owned]))
    )
    assert found == [
        "component 'c': 'x' is not an element",
        "'a' already belongs to component 'first' and can't also belong to 'c'",
    ]


class ListProps(ProcessProps):
    calls: Prop[list[Process]] = prop()
    loads: Prop[list[float]] = prop()


class Listing(Process[ListProps]):
    pass


DEFAULT_ASSET = Asset("default", "Default")


class DefaultAssetProps(ProcessProps):
    uses: Prop[list[Asset]] = prop(default=[DEFAULT_ASSET])


class DefaultAssetProcess(Process[DefaultAssetProps]):
    pass


@pytest.mark.parametrize("read", [False, True])
def test_reading_a_default_that_holds_model_objects_changes_nothing(read: bool) -> None:
    process = DefaultAssetProcess("p", "P")
    if read:
        assert process.props.uses == [DEFAULT_ASSET]
    model = Model("m", "M", elements=[process], assets=[DEFAULT_ASSET])
    analyze(model)


def two_ends(endpoint: Any, **lists: Any) -> Model:
    return Model("m", "M", flows=[Flow("both", "Both", endpoint, endpoint)], **lists)


FLOW = Flow("f", "F", Process("a", "A"), Process("b", "B"))
INNER = Process("inner", "Inner")
CHILD = Boundary("child", "Child", [])
NAN = float("nan")


@pytest.mark.parametrize(
    ("model", "problem"),
    [
        (
            shop_with(flows=[FLOW], boundaries=[Boundary("z", "Z", [FLOW, FLOW])]),
            "boundary 'z': flow 'f' can't be a child"
            " (flows cross boundaries, they aren't inside)",
        ),
        (
            shop_with(boundaries=[Boundary(name, "B", [CHILD]) for name in "xyz"]),
            "boundary 'child' is a child of several boundaries",
        ),
        (two_ends(FLOW), "flow 'both': endpoint 'f' is a flow, not a DFD element"),
        (
            two_ends(INNER, components=[Component("c", "C", elements=[INNER])]),
            "flow 'both': endpoint 'c/inner' is not exposed as a port of component 'c'",
        ),
        (
            Model(
                "m", "M", elements=[Listing("n", "N", ListProps(calls=[STRAY, STRAY]))]
            ),
            "'n' property 'calls': Process('stray') is not part of the model",
        ),
        (
            Model("m", "M", elements=[Listing("n", "N", ListProps(loads=[NAN, NAN]))]),
            "'n' property 'loads': nan is not a finite number",
        ),
    ],
    ids=[
        "flow-in-boundary",
        "parents",
        "flow-endpoint",
        "port",
        "references",
        "floats",
    ],
)
def test_an_object_or_value_that_is_wrong_in_two_places_is_reported_once(
    model: Model, problem: str
) -> None:
    assert lowering_problems(model) == [problem]


@pytest.mark.parametrize(
    ("value", "problem"),
    [
        (NAN, "nan is not a finite number"),
        (b"x", "unsupported literal b'x'"),
    ],
)
def test_a_wrong_value_twice_in_the_list_of_a_condition_is_reported_once(
    value: Any, problem: str
) -> None:
    rule = Rule(
        id="r", target=Listing, title="t", when=ListProps.loads == [value, value]
    )
    model = shop_with(profile=Profile("q", rules=[rule]))
    assert lowering_problems(model) == [f"rule 'r': {problem}"]


# -- wrong texts, conditions and endpoints -----------------------------------------

# Without a type checker, any value can get here. Each mistake is a problem that
# names the object, whatever else is wrong.
WRONG: Any = 5


def with_control(control: Control) -> Model:
    return Model("m", "M", elements=[Process("p", "P", controls=[control, control])])


def with_threat(**values: Any) -> Model:
    process = Process("p", "P")
    given: dict[str, Any] = {"id": "x", "title": "T", "element": process, **values}
    threat = ManualThreat(**given)
    return Model("m", "M", elements=[process], threats=[threat, threat])


def with_rule(**values: Any) -> Model:
    given: dict[str, Any] = {"id": "x", "target": Flow, "title": "T", **values}
    rule = Rule[Any](**given)
    return shop_with(profile=Profile("q", rules=[rule, rule]))


def named_flow(id: str, name: str, description: str) -> Flow:
    return Flow(id, name, STRAY, STRAY, description=description)


# How to make the object with a name and a description, how to name it in a
# problem, and how to put it into a model.
NAMED: dict[str, tuple[Callable[..., Any], str, Callable[[Any], Model]]] = {
    "model": (Model, "model 'x'", lambda model: model),
    "element": (Process, "'x'", lambda x: Model("m", "M", elements=[x, x])),
    "store": (DataStore, "'x'", lambda x: Model("m", "M", elements=[x, x])),
    "flow": (named_flow, "'x'", lambda x: Model("m", "M", flows=[x, x])),
    "asset": (Asset, "asset 'x'", lambda x: Model("m", "M", assets=[x, x])),
    "control": (Control, "control 'x'", with_control),
    "component": (
        Component,
        "component 'x'",
        lambda x: Model("m", "M", components=[x, x]),
    ),
    "boundary": (
        Boundary,
        "boundary 'x'",
        lambda x: Model("m", "M", boundaries=[x, x]),
    ),
    "assumption": (
        Assumption,
        "assumption 'x'",
        lambda x: Model("m", "M", assumptions=[x, x]),
    ),
}


@pytest.mark.parametrize("kind", list(NAMED))
def test_a_name_and_a_description_are_strings(kind: str) -> None:
    make, subject, put = NAMED[kind]
    assert lowering_problems(put(make("x", WRONG, description=WRONG))) == [
        f"{subject}: the name must be a string, got 5",
        f"{subject}: the description must be a string, got 5",
    ]


@pytest.mark.parametrize(
    ("model", "problem"),
    [
        (Model(WRONG, "M"), "model: the ID must be a string, got 5"),
        (
            shop_with(profile=Profile(WRONG)),
            "profile: the ID must be a string, got 5",
        ),
        (with_rule(id=WRONG), "Rule(5) has an ID that is not a string: 5"),
        (with_rule(id=[1]), "Rule([1]) has an ID that is not a string: [1]"),
        (with_rule(title=WRONG), "rule 'x': the title must be a string, got 5"),
        (
            with_rule(description=WRONG),
            "rule 'x': the description must be a string, got 5",
        ),
        (
            with_threat(title=WRONG),
            "manual threat 'x': the title must be a string, got 5",
        ),
        (
            with_threat(description=None),
            "manual threat 'x': the description must be a string, got None",
        ),
    ],
    ids=[
        "model-id",
        "profile-id",
        "rule-id",
        "rule-id-unhashable",
        "rule-title",
        "rule-description",
        "manual-title",
        "manual-description",
    ],
)
def test_the_other_texts_of_the_model_are_strings(model: Model, problem: str) -> None:
    assert lowering_problems(model) == [problem]


def test_the_texts_of_request_and_response_are_strings() -> None:
    a, b = Process("a", "A"), Process("b", "B")
    assert lowering_problems(
        Model("m", "M", flows=request_response("x", WRONG, a, b))
    ) == [
        "'x-response': the name must be a string, got 5",
        "'x-request': the name must be a string, got 5",
    ]
    flows = request_response(WRONG, "X", a, b)
    assert lowering_problems(Model("m", "M", flows=flows)) == [
        "Flow(5) has an ID that is not a string: 5"
    ]


RATED = SimpleRating(level=RiskLevel.HIGH)
RESIDUAL = SimpleRating.residual(level=RiskLevel.LOW)


type Record = Callable[[Entry[SimpleRating]], object]

ENTRY_TEXTS: dict[str, tuple[Record, str]] = {
    "triage": (lambda entry: entry.not_applicable(WRONG), "the justification"),
    "duplicate": (
        lambda entry: entry.duplicate_of("r@q", WRONG),
        "the justification",
    ),
    "accept": (lambda entry: entry.treat(Accept(WRONG)), "the rationale"),
    "mitigate": (
        lambda entry: entry.treat(Mitigate(WRONG, residual=RESIDUAL)),
        "the rationale",
    ),
    "transfer": (lambda entry: entry.treat(Transfer(WRONG)), "the rationale"),
    "eliminate": (
        lambda entry: entry.treat(Eliminate("x", change_reference=WRONG)),
        "the change reference",
    ),
}


@pytest.mark.parametrize("case", list(ENTRY_TEXTS))
def test_the_texts_of_an_entry_are_strings(case: str) -> None:
    record, text = ENTRY_TEXTS[case]
    model = shop_with()
    assessment = Assessment(model)
    record(assessment.threat("r@p"))
    assert lowering_problems(model, assessment) == [
        f"assessment entry 'r@p': {text} must be a string, got 5"
    ]


def test_who_verified_a_treatment_is_a_string() -> None:
    model = shop_with()
    assessment = Assessment(model)
    assessment.threat("r@p").rate(RATED).treat(Transfer("x")).verify(
        Verification(evidence=["T-1"], by=WRONG)
    )
    assert lowering_problems(model, assessment) == [
        "assessment entry 'r@p', verification: 'by' must be a string, got 5"
    ]


@pytest.mark.parametrize(
    ("when", "problem"),
    [
        (lambda: True, "expected a rule expression, got True"),
        (lambda: "encrypted", "expected a rule expression, got 'encrypted'"),
        (lambda: Flow.data.any(WRONG), "expected a rule expression, got 5"),
        (lambda: Flow.data.all(WRONG), "expected a rule expression, got 5"),
        (lambda: Flow.pair.where(WRONG), "expected a rule expression, got 5"),
        (
            lambda: ~Flow.data.any(WRONG) | Flow.pair.where(WRONG),
            "expected a rule expression, got 5",
        ),
        (lambda: FlowProps.protocol.in_(WRONG), "in_ takes a list of values, got 5"),
        # A string is a sequence of its characters, so pyright accepts it.
        (
            lambda: FlowProps.protocol.in_("https"),
            "in_ takes a list of values, got 'https'",
        ),
    ],
    ids=["bool", "str", "any", "all", "where", "twice", "in", "in-str"],
)
def test_a_condition_that_is_no_expression_names_the_rule(
    when: Callable[[], Any], problem: str
) -> None:
    # Built in the test: building it must not raise either.
    assert lowering_problems(with_rule(when=when())) == [f"rule 'x': {problem}"]


OTHER = Component("other", "Other", elements=[Process("inner", "Inner")])


@pytest.mark.parametrize(
    ("endpoint", "problem"),
    [
        (5, "endpoint 5 is not a DFD element"),
        ("a", "endpoint 'a' is not a DFD element"),
        (None, "endpoint None is not a DFD element"),
        (Asset("z", "Z"), "endpoint Asset('z') is not a DFD element"),
        (Boundary("z", "Z"), "endpoint Boundary('z') is not a DFD element"),
        (
            OTHER,
            "endpoint 'other' is a component, not a DFD element"
            " (connect the flow to one of its ports)",
        ),
    ],
    ids=["int", "str", "none", "asset", "boundary", "component"],
)
def test_a_wrong_endpoint_names_the_flow(endpoint: Any, problem: str) -> None:
    # At both ends, so the mistake is made twice.
    flow = Flow("x", "X", endpoint, endpoint)
    assert lowering_problems(Model("m", "M", flows=[flow])) == [f"flow 'x': {problem}"]
    # The constructor of the component meets the endpoints as well.
    flow = Flow("x", "X", endpoint, Process("a", "A"))
    component = Component("c", "C", flows=[flow])
    assert [element.id for element in component.elements] == ["a"]
    assert lowering_problems(Model("m", "M", components=[component])) == [
        f"flow 'c/x': {problem}"
    ]


def test_a_component_as_an_endpoint_is_no_part_of_the_model() -> None:
    # Its own mistakes would only distract from the wrong endpoint.
    broken = Component("k", "K", elements=[Process("p", WRONG)])
    flow = Flow("x", "X", cast("Any", broken), Process("a", "A"))
    assert len(lowering_problems(Model("m", "M", flows=[flow]))) == 1


@pytest.mark.parametrize("wrong", [5, Process("p", "P")], ids=["int", "process"])
def test_a_flow_can_only_be_paired_with_a_flow(wrong: Any) -> None:
    a, b = Process("a", "A"), Process("b", "B")
    problem = [f"flow 'x': the pair {wrong!r} is not a flow"]
    assert problems_of(lambda: Flow("x", "X", a, b, pair=wrong)) == problem
    assert problems_of(lambda: Flow("x", "X", a, b).pair_with(wrong)) == problem


def test_wrong_ports_are_reported_with_the_other_problems_of_a_component() -> None:
    process = Process("p", "P")
    ports: Any = {"x": 5, 3: process, "y": Asset("z", "Z")}
    assert problems_of(
        lambda: Component("c", "C", elements=[process, WRONG], ports=ports)
    ) == [
        "component 'c': 5 is not an element",
        "component 'c': the port 'x' exposes 5, which is not an element",
        "component 'c': the name of a port must be a string, got 3",
        "component 'c': the port 'y' exposes Asset('z'), which is not an element",
    ]


def test_deriving_a_profile_accepts_a_wrong_rule_id_for_lowering_to_report() -> None:
    wrong = Rule(id=cast("Any", [1]), target=Process, title="t")
    profile = Profile("p", rules=[wrong]).derive("q", add=[three_rules.spoofing])
    assert lowering_problems(shop_with(profile=profile)) == [
        "Rule([1]) has an ID that is not a string: [1]"
    ]
