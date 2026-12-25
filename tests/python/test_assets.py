"""Assets (chapters 8.1 and 8.4)."""

from enum import Enum
from typing import Any

import pytest

from helpers import duplicate_id, lowering_problems
from threatweaver import (
    Analysis,
    Asset,
    Assumption,
    Component,
    DataStore,
    Expr,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    Model,
    Process,
    Profile,
    Prop,
    Props,
    Rule,
    analyze,
    prop,
)
from threatweaver._lower import lower, type_id

ASSET_ID = "threatweaver.model.Asset"


class Severity(Enum):
    NEGLIGIBLE = 1
    MODERATE = 2
    MAJOR = 3
    SEVERE = 4


class SafetyAsset(Asset):
    severity: Prop[Severity] = prop()


def endpoints() -> tuple[ExternalEntity, Process]:
    return ExternalEntity("customer", "Customer"), Process("api", "API")


def level(variant: str) -> dict[str, str]:
    return {"type": "enum", "id": "threatweaver.props.Level", "variant": variant}


# -- the class -----------------------------------------------------------------


def test_an_asset_has_the_three_optional_levels() -> None:
    asset = Asset(
        "a",
        "A",
        confidentiality=Level.HIGH,
        integrity=Level.LOW,
        availability=Level.MEDIUM,
    )
    ir = lower(Model("m", "M", assets=[asset]))
    (entry,) = ir["assets"]
    assert entry["id"] == "a"
    assert entry["types"] == [ASSET_ID]
    assert entry["schema"] == ASSET_ID
    assert entry["props"] == {
        "availability": {**level("MEDIUM")},
        "confidentiality": {**level("HIGH")},
        "integrity": {**level("LOW")},
    }


def test_an_unset_level_is_not_in_the_ir() -> None:
    ir = lower(Model("m", "M", assets=[Asset("a", "A", integrity=Level.LOW)]))
    assert list(ir["assets"][0]["props"]) == ["integrity"]


def test_a_subclass_takes_typed_properties_after_the_id_and_the_name() -> None:
    injury = SafetyAsset(
        "injury", "Injury", severity=Severity.SEVERE, confidentiality=Level.LOW
    )
    assert injury.severity is Severity.SEVERE
    assert injury.confidentiality is Level.LOW
    (entry,) = lower(Model("m", "M", assets=[injury]))["assets"]
    assert entry["types"] == [ASSET_ID, type_id(SafetyAsset)]
    assert entry["schema"] == type_id(SafetyAsset)
    assert set(entry["props"]) == {"confidentiality", "severity"}


def test_the_typing_base_class_is_not_part_of_the_ir() -> None:
    injury = SafetyAsset("injury", "Injury", severity=Severity.SEVERE)
    ir = lower(Model("m", "M", assets=[injury]))
    by_id = {schema["id"]: schema for schema in ir["schemas"]}
    assert by_id[type_id(SafetyAsset)]["mro"] == [type_id(SafetyAsset), ASSET_ID]
    assert by_id[ASSET_ID]["mro"] == [ASSET_ID]
    assert "threatweaver.model.AssetBase" not in by_id


def test_a_property_the_class_does_not_have_is_a_problem() -> None:
    given = Asset("a", "A", integritty=Level.LOW)  # pyright: ignore[reportCallIssue]
    assigned = SafetyAsset("b", "B", severity=Severity.SEVERE)
    assigned.colour = Level.LOW  # pyright: ignore[reportAttributeAccessIssue]
    owned = Asset("c", "C", component="x")  # pyright: ignore[reportCallIssue]
    component = Component("web", "Web", assets=[owned])
    process = Process("p", "P", assets=[given, given])
    model = Model(
        "m", "M", elements=[process], assets=[assigned], components=[component]
    )
    assert sorted(lowering_problems(model)) == [
        "asset 'a': Asset has no property 'integritty' (did you mean 'integrity'?)",
        "asset 'b': SafetyAsset has no property 'colour'",
        # `component` is an attribute of an asset, but no property.
        "asset 'web/c': Asset has no property 'component'",
    ]
    assert owned.component is component


def test_a_property_can_not_hide_the_component_of_an_asset() -> None:
    # Its value would replace the owner, and the ID would lose the component path.
    message = r"'component' of .*Library hides an attribute of Asset, use another name"
    with pytest.raises(TypeError, match=message):

        class Library(Asset):  # pyright: ignore[reportUnusedClass]
            component: Prop[str | None] = prop(default=None)  # pyright: ignore[reportIncompatibleMethodOverride]


def test_a_property_of_a_mixin_can_not_hide_the_component_of_an_asset() -> None:
    class Packaged(Props):
        component: Prop[str] = prop()

    with pytest.raises(TypeError, match=r"'component' of .*Library hides"):

        class Library(Packaged, Asset):  # pyright: ignore[reportUnusedClass, reportIncompatibleVariableOverride]
            pass


def test_the_old_data_asset_is_gone() -> None:
    import threatweaver

    assert not hasattr(threatweaver, "DataAsset")


# -- the model -----------------------------------------------------------------


def test_model_assets_are_part_of_the_model_and_an_assumption_can_name_them() -> None:
    reputation = Asset("reputation", "Reputation of the brand")
    trust = Assumption("brand-trust", "Customers trust us", relates_to=[reputation])
    model = Model("m", "M", assets=[reputation], assumptions=[trust])
    assert [entry["id"] for entry in lower(model)["assets"]] == ["reputation"]
    analysis = analyze(model)
    (view,) = analysis.assumptions
    assert view.assets == ("reputation",)


def test_an_asset_that_only_an_assumption_names_is_not_part_of_the_model() -> None:
    reputation = Asset("reputation", "Reputation of the brand")
    trust = Assumption("brand-trust", "Customers trust us", relates_to=[reputation])
    assert lowering_problems(Model("m", "M", assumptions=[trust])) == [
        "assumption 'brand-trust': asset 'reputation' is not part of the model"
    ]


# -- sharing and duplicates ----------------------------------------------------


def test_one_asset_object_used_in_many_places_is_one_asset() -> None:
    customer, api = endpoints()
    shared = Asset("shared", "Shared")
    store = DataStore("db", "DB", data=[shared], assets=[shared])
    order = Flow("f-order", "Order", customer, api, data=[shared], assets=[shared])
    model = Model("m", "M", flows=[order], elements=[store], assets=[shared])
    assert [entry["id"] for entry in lower(model)["assets"]] == ["shared"]


def test_two_different_assets_with_one_id_are_a_problem() -> None:
    first = Asset("reputation", "One")
    second = Asset("reputation", "Two")
    customer, api = endpoints()
    order = Flow("f-order", "Order", customer, api, assets=[second])
    model = Model("m", "M", flows=[order], assets=[first])
    assert lowering_problems(model) == [duplicate_id("asset", "reputation")]


# -- wrong items ---------------------------------------------------------------


def test_a_wrong_item_in_assets_is_a_problem_of_its_element() -> None:
    customer, api = endpoints()
    order = Flow("f-order", "Order", customer, api, assets=[3])  # pyright: ignore[reportArgumentType]
    assert lowering_problems(Model("m", "M", flows=[order])) == [
        "'f-order': 3 is not an asset"
    ]


def test_a_bare_string_in_assets_is_reported_once() -> None:
    customer, api = endpoints()
    order = Flow("f-order", "Order", customer, api, assets="injury")  # pyright: ignore[reportArgumentType]
    assert lowering_problems(Model("m", "M", flows=[order])) == [
        "'f-order': 'injury' is not an asset"
    ]


def test_wrong_items_in_the_assets_of_every_element_type_and_the_model() -> None:
    customer, api = endpoints()
    wrong: Any = 3
    customer_with = ExternalEntity("c2", "C2", assets=[wrong])
    process_with = Process("p2", "P2", assets=[wrong])
    store_with = DataStore("db", "DB", assets=[wrong])
    model = Model(
        "m",
        "M",
        elements=[customer_with, process_with, store_with, api, customer],
        assets=[wrong],
    )
    assert sorted(lowering_problems(model)) == [
        "'c2': 3 is not an asset",
        "'db': 3 is not an asset",
        "'p2': 3 is not an asset",
        "3 is not an asset",
    ]


def test_a_wrong_item_in_data_says_asset_and_not_data_asset() -> None:
    customer, api = endpoints()
    order = Flow("f-order", "Order", customer, api, data=[3])  # pyright: ignore[reportArgumentType]
    assert lowering_problems(Model("m", "M", flows=[order])) == [
        "'f-order': 3 is not an asset"
    ]


# -------------------------------------------------------- the IR of an element


def test_an_element_lists_the_ids_of_its_named_assets_sorted() -> None:
    customer, api = endpoints()
    zebra, apple = Asset("zebra", "Z"), Asset("apple", "A")
    carried = Asset("carried", "C")
    order = Flow(
        "f-order", "Order", customer, api, data=[carried], assets=[zebra, apple]
    )
    ir = lower(Model("m", "M", flows=[order]))
    entries = {entry["id"]: entry for entry in ir["elements"]}
    assert entries["f-order"]["assets"] == ["apple", "zebra"]
    assert entries["f-order"]["flow"]["data"] == ["carried"]
    assert entries["api"]["assets"] == []


# -- the relations of every element --------------------------------------------


def test_instances_list_named_and_affected_assets() -> None:
    customer, api = endpoints()
    carried, injury, plain = Asset("c", "C"), Asset("i", "I"), Asset("p", "P")
    flow = Flow("f", "F", customer, api, data=[carried], assets=[injury, carried])
    assert flow.assets == [injury, carried]
    assert flow.affected_assets == [carried, injury]
    store = DataStore("db", "DB", data=[plain, carried], assets=[injury, plain])
    assert store.assets == [injury, plain]
    assert store.affected_assets == [plain, carried, injury]
    process = Process("proc", "Proc", assets=[injury])
    assert process.assets == [injury]
    assert process.affected_assets == [injury]
    assert Process("empty", "Empty").affected_assets == []


def test_affected_assets_are_derived_and_read_only() -> None:
    flow = Flow("f", "F", *endpoints())
    with pytest.raises(AttributeError, match="derived from 'data' and 'assets'"):
        flow.affected_assets = []


def high() -> Expr[bool]:
    return Asset.confidentiality >= Level.HIGH


def rule_for(target: type[Any], when: Expr[bool], rule_id: str = "r") -> Rule[Any]:
    return Rule(id=rule_id, target=target, title="t", when=when)


def analysis_of(
    rules: list[Rule[Any]], *, elements: list[Any], flows: list[Any] | None = None
) -> Analysis:
    model = Model(
        "m",
        "M",
        profile=Profile("p", rules=rules),
        elements=elements,
        flows=flows or [],
    )
    return analyze(model)


def test_named_assets_work_in_rules_of_every_element_type() -> None:
    secret = Asset("secret", "Secret", confidentiality=Level.HIGH)
    open_ = Asset("open", "Open", confidentiality=Level.LOW)
    customer = ExternalEntity("customer", "Customer", assets=[secret])
    api = Process("api", "API", assets=[secret])
    store = DataStore("db", "DB", assets=[secret])
    flow = Flow("f", "F", api, store, assets=[secret])
    quiet = Process("quiet", "Quiet", assets=[open_])
    rules = [
        rule_for(ExternalEntity, Flow.assets.any(high())),
        rule_for(Process, Process.assets.any(high()), "r-process"),
        rule_for(DataStore, DataStore.assets.any(high()), "r-store"),
        rule_for(Flow, Flow.assets.any(high()), "r-flow"),
    ]
    found = analysis_of(rules, elements=[customer, api, store, quiet], flows=[flow])
    assert {(threat.rule_id, threat.element_id) for threat in found.threats} == {
        ("r", "customer"),
        ("r-process", "api"),
        ("r-store", "db"),
        ("r-flow", "f"),
    }


def test_flow_assets_holds_the_named_assets_and_affected_assets_also_the_carried() -> (
    None
):
    customer, api = endpoints()
    secret = Asset("secret", "Secret", confidentiality=Level.HIGH)
    flow = Flow("f", "F", customer, api, data=[secret])
    named = Flow("g", "G", api, customer, assets=[secret])
    rules = [
        rule_for(Flow, Flow.assets.any(high()), "named"),
        rule_for(Flow, Flow.affected_assets.any(high()), "affected"),
        rule_for(Flow, Flow.data.any(high()), "carried"),
    ]
    found = analysis_of(rules, elements=[], flows=[flow, named])
    assert {(threat.rule_id, threat.element_id) for threat in found.threats} == {
        ("named", "g"),
        ("affected", "f"),
        ("affected", "g"),
        ("carried", "f"),
    }


def test_the_threat_lists_carried_stored_and_named_assets() -> None:
    customer, api = endpoints()
    carried = Asset("carried", "C", confidentiality=Level.HIGH)
    injury = Asset("injury", "I", confidentiality=Level.HIGH)
    flow = Flow("f", "F", customer, api, data=[carried], assets=[injury, carried])
    store = DataStore("db", "DB", data=[carried], assets=[injury])
    found = analysis_of(
        [
            rule_for(Flow, Flow.affected_assets.any(high())),
            rule_for(DataStore, DataStore.affected_assets.any(high()), "s"),
        ],
        elements=[store],
        flows=[flow],
    )
    assert {threat.element_id: threat.affected_assets for threat in found.threats} == {
        "f": ("carried", "injury"),
        "db": ("carried", "injury"),
    }


def test_a_template_lists_the_affected_assets_sorted_by_id() -> None:
    customer, api = endpoints()
    carried, injury = Asset("carried", "C"), Asset("injury", "I")
    flow = Flow("f", "F", customer, api, data=[injury], assets=[carried])
    process = Process("proc", "Proc", assets=[injury])
    rule = Rule(
        id="r",
        target=Flow,
        title="{% for asset in affected_assets %}{{ asset.id }};{% endfor %}"
        "|{% for asset in data %}{{ asset.id }};{% endfor %}",
    )
    other = Rule(
        id="o",
        target=Process,
        title="{% for asset in affected_assets %}{{ asset.id }};{% endfor %}",
    )
    found = analysis_of([rule, other], elements=[process], flows=[flow])
    assert {threat.element_id: threat.title for threat in found.threats} == {
        "f": "carried;injury;|injury;",
        "proc": "injury;",
        "api": "",
    }


# -- `of_type` -----------------------------------------------------------------


def safety_rule() -> Rule[Any]:
    return rule_for(
        Flow,
        Flow.affected_assets.of_type(SafetyAsset).any(
            SafetyAsset.severity >= Severity.MAJOR
        ),
        "safety",
    )


def unlock_analysis(injury: Asset) -> Analysis:
    controller, lock = Process("controller", "C"), Process("lock", "L")
    unlock = Flow("f-unlock", "Unlock", controller, lock, assets=[injury])
    return analysis_of([safety_rule()], elements=[], flows=[unlock])


def test_of_type_matches_a_severe_safety_asset() -> None:
    found = unlock_analysis(SafetyAsset("injury", "I", severity=Severity.SEVERE))
    (threat,) = found.threats
    assert (threat.element_id, threat.undecided) == ("f-unlock", False)


def test_of_type_skips_a_plain_asset() -> None:
    assert unlock_analysis(Asset("injury", "I")).threats == ()


def test_a_moderate_safety_asset_does_not_match() -> None:
    assert (
        unlock_analysis(SafetyAsset("injury", "I", severity=Severity.MODERATE)).threats
        == ()
    )


def test_an_unset_severity_makes_the_threat_undecided() -> None:
    (threat,) = unlock_analysis(SafetyAsset("injury", "I")).threats
    assert threat.undecided


def test_of_type_lowers_to_a_node_around_the_relation() -> None:
    model = Model(
        "m",
        "M",
        profile=Profile("p", rules=[safety_rule()]),
        flows=[Flow("f", "F", *endpoints())],
    )
    when = lower(model)["rules"][0]["when"]
    assert when["op"] == "any"
    assert when["relation"] == {
        "op": "of_type",
        "relation": {
            "op": "rel",
            "owner": "threatweaver.model.Element",
            "name": "affected_assets",
        },
        "schema": type_id(SafetyAsset),
    }
    assert when["predicate"]["op"] == "ge"


def test_a_property_of_an_unrelated_class_is_a_rule_problem() -> None:
    rule = rule_for(
        Flow, Flow.affected_assets.of_type(SafetyAsset).any(FlowProps.encrypted)
    )
    model = Model(
        "m",
        "M",
        profile=Profile("p", rules=[rule]),
        flows=[Flow("f", "F", *endpoints())],
    )
    assert lowering_problems(model) == [
        "rule 'r': property 'encrypted' of FlowProps is not part of SafetyAsset,"
        " the schema of SafetyAsset"
    ]


def test_a_property_of_a_base_class_is_fine_after_of_type() -> None:
    rule = rule_for(
        Flow,
        Flow.affected_assets.of_type(SafetyAsset).any(
            Asset.confidentiality >= Level.HIGH
        ),
    )
    model = Model(
        "m",
        "M",
        profile=Profile("p", rules=[rule]),
        flows=[Flow("f", "F", *endpoints())],
    )
    lower(model)


def test_a_property_of_a_subclass_is_a_problem_without_of_type() -> None:
    rule = rule_for(
        Flow, Flow.affected_assets.any(SafetyAsset.severity >= Severity.MAJOR)
    )
    model = Model(
        "m",
        "M",
        profile=Profile("p", rules=[rule]),
        flows=[Flow("f", "F", *endpoints())],
    )
    assert lowering_problems(model) == [
        "rule 'r': property 'severity' of SafetyAsset is not part of Asset,"
        " the schema of Asset"
    ]


def test_of_type_needs_an_asset_class() -> None:
    relation: Any = Flow.affected_assets
    rule = rule_for(Flow, relation.of_type(Process).any(high()))
    model = Model(
        "m",
        "M",
        profile=Profile("p", rules=[rule]),
        flows=[Flow("f", "F", *endpoints())],
    )
    assert lowering_problems(model) == ["rule 'r': 'Process' is not an asset class"]


def test_a_relation_of_elements_is_not_available_on_assets() -> None:
    rule = rule_for(Flow, Flow.data.any(Process.assets.any(high())))
    model = Model(
        "m",
        "M",
        profile=Profile("p", rules=[rule]),
        flows=[Flow("f", "F", *endpoints())],
    )
    assert lowering_problems(model) == [
        "rule 'r': 'assets' of Element is not available on Asset"
    ]
