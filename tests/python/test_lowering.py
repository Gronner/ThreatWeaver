from __future__ import annotations

import json
import os
from enum import Enum
from pathlib import Path
from typing import Any

import pytest

import m0_web_shop
from threatweaver import (
    Boundary,
    Component,
    DataAsset,
    DataStore,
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
    prop,
)
from threatweaver._lower import IR_VERSION, lower

GOLDEN = Path(__file__).parent.parent / "data" / "m0_web_shop.ir.json"


def by_id(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {item["id"]: item for item in items}


def problems(model: Model) -> list[str]:
    with pytest.raises(ModelError) as info:
        lower(model)
    return info.value.problems


# -- the M0 example --------------------------------------------------------


def test_m0_example_matches_the_golden_ir() -> None:
    ir = lower(m0_web_shop.model)
    text = json.dumps(ir, indent=2) + "\n"
    if os.environ.get("UPDATE_GOLDEN"):
        GOLDEN.write_text(text)
    assert text == GOLDEN.read_text()


def test_the_ir_is_versioned_and_json_compatible() -> None:
    ir = lower(m0_web_shop.model)
    assert ir["ir_version"] == IR_VERSION
    assert json.loads(json.dumps(ir)) == ir


def test_lowering_is_deterministic() -> None:
    assert lower(m0_web_shop.model) == lower(m0_web_shop.model)


def test_m0_everything_reachable_from_the_flows_is_collected() -> None:
    ir = lower(m0_web_shop.model)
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


def test_m0_component_elements_are_namespaced() -> None:
    elements = by_id(lower(m0_web_shop.model)["elements"])
    assert elements["orders/api"]["component"] == "orders"
    assert elements["orders/f-store"]["flow"]["source"] == "orders/api"
    assert elements["orders/f-store"]["flow"]["destination"] == "orders/db"
    assert elements["f-order"]["flow"]["destination"] == "orders/api"


def test_m0_boundaries_and_pairs() -> None:
    elements = by_id(lower(m0_web_shop.model)["elements"])
    assert elements["customer"]["boundary"] == "internet"
    assert elements["orders/api"]["boundary"] == "cloud"
    assert elements["orders/db"]["boundary"] == "cloud"
    assert elements["f-order"]["boundary"] is None
    assert elements["f-order"]["flow"]["pair"] == "f-confirm"
    assert elements["f-confirm"]["flow"]["pair"] == "f-order"


def test_m0_type_chains_and_schemas() -> None:
    elements = by_id(lower(m0_web_shop.model)["elements"])
    assert elements["orders/api"]["types"] == [
        "threatweaver.model.Element",
        "threatweaver.model.Process",
        "m0_web_shop.WebApp",
    ]
    assert elements["orders/api"]["schema"] == "m0_web_shop.WebAppProps"
    assert elements["f-order"]["schema"] == "threatweaver.props.FlowProps"


def test_m0_unset_properties_are_left_out() -> None:
    elements = by_id(lower(m0_web_shop.model)["elements"])
    assert "authenticated" not in elements["f-order"]["props"]
    assert elements["customer"]["props"] == {}


def test_m0_rules() -> None:
    rules = by_id(lower(m0_web_shop.model)["rules"])
    assert sorted(rules) == [
        "STRIDE.I.unencrypted-confidential-flow",
        "STRIDE.R.no-audit-logging",
        "STRIDE.S.external-entity",
        "STRIDE.T.flow-tampering",
    ]
    assert rules["STRIDE.R.no-audit-logging"]["target"] == "m0_web_shop.WebApp"
    assert rules["STRIDE.S.external-entity"]["when"] is None
    assert rules["STRIDE.T.flow-tampering"]["category"] == "Stride.TAMPERING"


# -- IDs --------------------------------------------------------------------


def test_the_same_component_twice_gets_distinct_prefixes() -> None:
    eu, us = m0_web_shop.orders("orders-eu"), m0_web_shop.orders("orders-us")
    model = Model("m", "M", components=[eu, us])
    ids = {e["id"] for e in lower(model)["elements"]}
    assert {"orders-eu/api", "orders-us/api", "orders-eu/f-store"} <= ids


def test_two_different_elements_with_the_same_id_are_an_error() -> None:
    model = Model("m", "M", elements=[Process("x", "One"), Process("x", "Two")])
    assert problems(model) == ["duplicate element ID 'x'"]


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
    assert problems(model) == ["duplicate element ID 'c'"]


def test_duplicate_assets_boundaries_and_rules_are_errors() -> None:
    a, b = ExternalEntity("a", "A"), Process("b", "B")
    flows = [
        Flow("f1", "F1", a, b, data=[DataAsset("d", "D1")]),
        Flow("f2", "F2", a, b, data=[DataAsset("d", "D2")]),
    ]
    rule = Rule(id="r", target=Process, title="t")
    model = Model(
        "m",
        "M",
        flows=flows,
        boundaries=[Boundary("x", "X1", [a]), Boundary("x", "X2", [b])],
        profile=Profile("p", rules=[rule, rule]),
    )
    found = problems(model)
    assert "duplicate asset ID 'd'" in found
    assert "duplicate boundary ID 'x'" in found
    assert "duplicate rule ID 'r'" in found


def test_all_problems_are_reported_together() -> None:
    model = Model(
        "m",
        "M",
        elements=[Process("x", "One"), Process("x", "Two")],
        boundaries=[Boundary("b", "B1"), Boundary("b", "B2")],
    )
    found = problems(model)
    assert len(found) == 2


# -- ports ------------------------------------------------------------------


def test_outer_flows_need_a_port() -> None:
    api = Process("api", "API")
    inner = Component("c", "C", elements=[api])  # no ports
    outside = ExternalEntity("user", "User")
    model = Model("m", "M", flows=[Flow("f", "F", outside, api)], components=[inner])
    assert problems(model) == [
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
    assert problems(model) == [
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
    assert problems(model) == [
        "'a' is in several boundaries that don't contain each other: x, y"
    ]


def test_a_boundary_with_a_component_holds_its_elements() -> None:
    component = m0_web_shop.orders("orders")
    ir = lower(Model("m", "M", boundaries=[Boundary("cloud", "Cloud", [component])]))
    elements = by_id(ir["elements"])
    assert elements["orders/api"]["boundary"] == "cloud"
    assert elements["orders/db"]["boundary"] == "cloud"


def test_flows_cannot_be_boundary_children() -> None:
    a, b = ExternalEntity("a", "A"), Process("b", "B")
    flow = Flow("f", "F", a, b)
    found = problems(Model("m", "M", boundaries=[Boundary("x", "X", [flow])]))
    assert any("flow 'f' can't be a child" in p for p in found)


def test_a_boundary_with_two_parents_is_an_error() -> None:
    child = Boundary("child", "Child")
    model = Model(
        "m",
        "M",
        boundaries=[Boundary("one", "One", [child]), Boundary("two", "Two", [child])],
    )
    assert problems(model) == ["boundary 'child' is a child of several boundaries"]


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
    assert schema["bases"] == ["threatweaver.props.ProcessProps"]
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
    assert values["peer"] == {"type": "ref", "value": "peer"}
    assert values["count"] == {"type": "int", "value": 7}


def test_values_of_the_wrong_type_are_reported() -> None:
    flow = Flow(
        "f",
        "F",
        ExternalEntity("a", "A"),
        Process("b", "B"),
        props=FlowProps(encrypted="yes", protocol=3),  # pyright: ignore[reportArgumentType]
    )
    found = problems(Model("m", "M", flows=[flow]))
    assert any("property 'encrypted': expected bool, got 'yes'" in p for p in found)
    assert any("property 'protocol': expected str, got 3" in p for p in found)


def test_a_bool_is_not_an_int() -> None:
    node = TaggedProcess("t", "T", TaggedProps(count=True))
    found = problems(Model("m", "M", elements=[node]))
    assert any("expected int, got True" in p for p in found)


def test_a_reference_to_an_element_outside_the_model_is_reported() -> None:
    node = TaggedProcess("t", "T", TaggedProps(peer=Process("lost", "Lost")))
    found = problems(Model("m", "M", elements=[node]))
    assert any("is not part of the model" in p for p in found)


def test_properties_of_the_wrong_schema_are_reported() -> None:
    node = Process("p", "P")
    node._props = FlowProps(encrypted=True)  # pyright: ignore[reportPrivateUsage, reportAttributeAccessIssue]
    found = problems(Model("m", "M", elements=[node]))
    assert found == ["'p': properties are a FlowProps, but Process takes ProcessProps"]


class WronglyAnnotatedProps(ProcessProps):
    flag: bool = prop(default=False)  # pyright: ignore[reportAssignmentType]


class WronglyAnnotated(Process[WronglyAnnotatedProps]):
    pass


def test_fields_must_be_annotated_with_prop() -> None:
    found = problems(Model("m", "M", elements=[WronglyAnnotated("w", "W")]))
    assert any("flag must be annotated Prop[T]" in p for p in found)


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
        & Flow.data.any(DataAsset.confidentiality >= Level.HIGH),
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
        when=~m0_web_shop.WebAppProps.audit_logging,
    )
    found = problems(Model("m", "M", profile=Profile("p", rules=[rule])))
    assert found == [
        "rule 'r': property 'audit_logging' of WebAppProps is not part of"
        " ExternalEntityProps, the schema of ExternalEntity"
    ]


def test_a_rule_on_a_parent_type_cannot_use_properties_of_a_subtype() -> None:
    rule = Rule(
        id="r", target=Process, title="t", when=~m0_web_shop.WebAppProps.audit_logging
    )
    found = problems(Model("m", "M", profile=Profile("p", rules=[rule])))
    assert len(found) == 1
    assert "not part of ProcessProps" in found[0]


def test_relations_are_only_available_on_their_own_element_type() -> None:
    rule = Rule(
        id="r",
        target=Process,
        title="t",
        when=Flow.data.any(DataAsset.confidentiality >= Level.HIGH),
    )
    found = problems(Model("m", "M", profile=Profile("p", rules=[rule])))
    assert found == ["rule 'r': 'data' of Flow is not available on Process"]


def test_predicates_are_checked_against_the_related_type() -> None:
    rule = Rule(
        id="r",
        target=Flow,
        title="t",
        when=Flow.data.any(~FlowProps.encrypted),  # a flow property on a data asset
    )
    found = problems(Model("m", "M", profile=Profile("p", rules=[rule])))
    assert len(found) == 1
    assert "property 'encrypted' of FlowProps is not part of DataAsset" in found[0]


def test_a_rule_target_must_be_an_element_type() -> None:
    rule = Rule(id="r", target=int, title="t")  # pyright: ignore[reportArgumentType, reportUnknownVariableType]
    found = problems(Model("m", "M", profile=Profile("p", rules=[rule])))  # pyright: ignore[reportUnknownArgumentType]
    assert "not an element type" in found[0]
