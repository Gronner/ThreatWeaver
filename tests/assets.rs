//! `Element.assets`, `Element.affected_assets` and `of_type` against the golden
//! IR of the M0 web shop (v1 work package 2). The golden file has the assets
//! `card-data` (high confidentiality) and `order-data` (medium). `f-order`
//! carries both, `f-confirm` and `orders/f-store` carry `order-data`, and the
//! data store `orders/db` holds `order-data`.

use _core::analysis::{Analysis, analyze};
use serde_json::{Value, json};

const ELEMENT: &str = "threatweaver.model.Element";
const FLOW: &str = "threatweaver.model.Flow";
const ASSET: &str = "threatweaver.model.Asset";
const ASSET_BASE: &str = "threatweaver.model.AssetBase";
const LEVEL: &str = "threatweaver.props.Level";
const PROPS: &str = "threatweaver.props.Props";
const SAFETY: &str = "test.SafetyAsset";

fn golden() -> Value {
    let text = include_str!("data/m0_web_shop.ir.json");
    serde_json::from_str(text).expect("the golden file is JSON")
}

fn run(ir: &Value) -> Result<Analysis, Vec<String>> {
    analyze(&ir.to_string())
}

fn problems(ir: &Value) -> Vec<String> {
    run(ir).expect_err("the IR should be invalid")
}

fn relation(name: &str) -> Value {
    json!({"op": "rel", "owner": ELEMENT, "name": name})
}

fn of_type(inner: Value, schema: &str) -> Value {
    json!({"op": "of_type", "relation": inner, "schema": schema})
}

fn any(relation: Value, predicate: Value) -> Value {
    json!({"op": "any", "relation": relation, "predicate": predicate})
}

fn all(relation: Value, predicate: Value) -> Value {
    json!({"op": "all", "relation": relation, "predicate": predicate})
}

fn high() -> Value {
    json!({"op": "ge", "args": [
        {"op": "prop", "schema": ASSET, "name": "confidentiality"},
        {"op": "lit", "value": {"type": "enum", "id": LEVEL, "variant": "HIGH"}}]})
}

fn severe() -> Value {
    json!({"op": "ge", "args": [
        {"op": "prop", "schema": SAFETY, "name": "severity"},
        {"op": "lit", "value": {"type": "int", "value": 3}}]})
}

/// The golden IR with one rule `r` on every element.
fn with_rule(when: Value) -> Value {
    with_titled_rule(when, "")
}

fn with_titled_rule(when: Value, title: &str) -> Value {
    let mut ir = golden();
    ir["rules"] = json!([{
        "id": "r", "category": null, "target": ELEMENT, "schema": PROPS,
        "when": when, "title": title, "description": "", "references": []
    }]);
    ir
}

/// Name the assets `assets` on the element `id`.
fn name_assets(ir: &mut Value, id: &str, assets: &[&str]) {
    let element = ir["elements"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|element| element["id"] == id)
        .unwrap_or_else(|| panic!("no element {id}"));
    element["assets"] = json!(assets);
}

/// A safety asset `injury` with the given severity (or none), and its schema.
fn add_safety_asset(ir: &mut Value, severity: Option<i64>) {
    ir["schemas"].as_array_mut().unwrap().push(json!({
        "id": SAFETY,
        "mro": [SAFETY, ASSET, ASSET_BASE],
        "fields": [{"name": "severity", "type": {"type": "int"}, "required": false}]
    }));
    let props = match severity {
        Some(value) => json!({"severity": {"type": "int", "value": value}}),
        None => json!({}),
    };
    ir["assets"].as_array_mut().unwrap().push(json!({
        "id": "injury", "name": "Injury", "description": "",
        "types": [ASSET, SAFETY], "schema": SAFETY, "props": props
    }));
}

fn threats(ir: &Value) -> Vec<(String, bool)> {
    run(ir)
        .unwrap_or_else(|found| panic!("unexpected problems: {found:?}"))
        .threats
        .iter()
        .map(|threat| (threat.element_id.clone(), threat.undecided))
        .collect()
}

fn decided(id: &str) -> (String, bool) {
    (id.to_owned(), false)
}

fn undecided(id: &str) -> (String, bool) {
    (id.to_owned(), true)
}

// -- the relations ------------------------------------------------------------

#[test]
fn element_assets_holds_the_named_assets_only() {
    let mut ir = with_rule(any(relation("assets"), high()));
    name_assets(&mut ir, "orders/api", &["card-data"]);
    name_assets(&mut ir, "customer", &["order-data"]);
    // f-order carries card-data, which `assets` doesn't see. customer names a
    // medium asset.
    assert_eq!(threats(&ir), [decided("orders/api")]);
}

#[test]
fn element_affected_assets_holds_carried_stored_and_named_assets() {
    let mut ir = with_rule(any(relation("affected_assets"), high()));
    name_assets(&mut ir, "orders/api", &["card-data"]);
    assert_eq!(threats(&ir), [decided("f-order"), decided("orders/api")]);
    // The data store holds a medium asset, until it names a high one too.
    name_assets(&mut ir, "orders/db", &["card-data"]);
    assert_eq!(
        threats(&ir),
        [
            decided("f-order"),
            decided("orders/api"),
            decided("orders/db")
        ]
    );
}

#[test]
fn an_element_without_assets_has_no_match_for_any_and_a_match_for_all() {
    let ir = with_rule(any(relation("assets"), high()));
    assert_eq!(threats(&ir), []);
    let ir = with_rule(all(relation("assets"), high()));
    assert_eq!(
        threats(&ir).len(),
        golden()["elements"].as_array().unwrap().len()
    );
}

#[test]
fn the_threat_lists_carried_stored_and_named_assets_once_and_sorted() {
    let mut ir = with_rule(json!({"op": "lit", "value": {"type": "bool", "value": true}}));
    add_safety_asset(&mut ir, Some(4));
    name_assets(&mut ir, "f-order", &["order-data", "injury"]);
    name_assets(&mut ir, "orders/db", &["injury"]);
    name_assets(&mut ir, "customer", &["card-data"]);
    let analysis = run(&ir).unwrap();
    let assets = |id: &str| {
        analysis
            .threats
            .iter()
            .find(|threat| threat.element_id == id)
            .unwrap()
            .affected_assets
            .clone()
    };
    assert_eq!(assets("f-order"), ["card-data", "injury", "order-data"]);
    assert_eq!(assets("orders/db"), ["injury", "order-data"]);
    assert_eq!(assets("customer"), ["card-data"]);
    assert!(assets("orders/api").is_empty());
}

#[test]
fn a_template_lists_the_affected_assets_sorted_by_id() {
    let mut ir = with_titled_rule(
        json!({"op": "lit", "value": {"type": "bool", "value": true}}),
        "{% for asset in affected_assets %}{{ asset.id }};{% endfor %}\
         |{% for asset in target.affected_assets %}{{ asset.id }};{% endfor %}",
    );
    add_safety_asset(&mut ir, Some(4));
    name_assets(&mut ir, "f-order", &["injury"]);
    name_assets(&mut ir, "customer", &["card-data"]);
    let analysis = run(&ir).unwrap();
    let title = |id: &str| {
        analysis
            .threats
            .iter()
            .find(|threat| threat.element_id == id)
            .unwrap()
            .title
            .clone()
    };
    assert_eq!(
        title("f-order"),
        "card-data;injury;order-data;|card-data;injury;order-data;"
    );
    assert_eq!(title("customer"), "card-data;|card-data;");
    assert_eq!(title("orders/api"), "|");
}

#[test]
fn the_order_of_the_named_assets_in_the_ir_does_not_matter() {
    let mut forward = with_rule(any(relation("affected_assets"), high()));
    name_assets(&mut forward, "f-order", &["card-data", "order-data"]);
    let mut backward = forward.clone();
    name_assets(&mut backward, "f-order", &["order-data", "card-data"]);
    let first = run(&forward).unwrap();
    let second = run(&backward).unwrap();
    let summary = |analysis: &Analysis| {
        analysis
            .threats
            .iter()
            .map(|threat| (threat.id.clone(), threat.affected_assets.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(summary(&first), summary(&second));
}

// -- of_type ----------------------------------------------------------------

#[test]
fn of_type_keeps_the_assets_of_the_class_and_skips_the_others() {
    let mut ir = with_rule(any(of_type(relation("affected_assets"), SAFETY), severe()));
    add_safety_asset(&mut ir, Some(4));
    name_assets(&mut ir, "f-order", &["injury"]);
    name_assets(&mut ir, "customer", &["card-data"]);
    // customer names a plain asset, which of_type skips.
    assert_eq!(threats(&ir), [decided("f-order")]);
}

#[test]
fn a_safety_asset_below_the_bound_does_not_match() {
    let mut ir = with_rule(any(of_type(relation("assets"), SAFETY), severe()));
    add_safety_asset(&mut ir, Some(2));
    name_assets(&mut ir, "f-order", &["injury"]);
    assert_eq!(threats(&ir), []);
}

#[test]
fn an_unset_property_of_a_matching_asset_is_unknown() {
    let mut ir = with_rule(any(of_type(relation("assets"), SAFETY), severe()));
    add_safety_asset(&mut ir, None);
    name_assets(&mut ir, "f-order", &["injury"]);
    assert_eq!(threats(&ir), [undecided("f-order")]);
}

#[test]
fn all_over_of_type_is_true_without_matching_assets() {
    let mut ir = with_rule(all(of_type(relation("assets"), SAFETY), severe()));
    add_safety_asset(&mut ir, Some(1));
    name_assets(&mut ir, "f-order", &["injury"]);
    let found = threats(&ir);
    assert!(!found.contains(&decided("f-order")), "{found:?}");
    assert!(found.contains(&decided("customer")), "{found:?}");
}

#[test]
fn of_type_nests() {
    let inner = of_type(relation("assets"), ASSET);
    let mut ir = with_rule(any(of_type(inner, SAFETY), severe()));
    add_safety_asset(&mut ir, Some(4));
    name_assets(&mut ir, "f-order", &["injury"]);
    assert_eq!(threats(&ir), [decided("f-order")]);
}

#[test]
fn the_predicate_after_of_type_uses_the_properties_of_the_class() {
    let flow_property = json!({
        "op": "prop", "schema": "threatweaver.props.FlowProps", "name": "encrypted"});
    let mut ir = with_rule(any(of_type(relation("assets"), SAFETY), flow_property));
    add_safety_asset(&mut ir, Some(4));
    assert_eq!(
        problems(&ir),
        [format!(
            "rule 'r': the property 'encrypted' of 'threatweaver.props.FlowProps' is not \
             available on '{SAFETY}'"
        )]
    );
}

#[test]
fn a_property_of_a_subclass_needs_of_type() {
    let mut ir = with_rule(any(relation("assets"), severe()));
    add_safety_asset(&mut ir, Some(4));
    assert_eq!(
        problems(&ir),
        [format!(
            "rule 'r': the property 'severity' of '{SAFETY}' is not available on '{ASSET}'"
        )]
    );
}

#[test]
fn of_type_needs_an_asset_schema() {
    let ir = with_rule(any(
        of_type(relation("assets"), "threatweaver.props.FlowProps"),
        high(),
    ));
    let found = problems(&ir);
    assert_eq!(
        found[0],
        "rule 'r': of_type: 'threatweaver.props.FlowProps' is not an asset schema"
    );
    let ir = with_rule(any(of_type(relation("assets"), "nowhere.Asset"), high()));
    assert_eq!(
        problems(&ir)[0],
        "rule 'r': of_type: unknown schema 'nowhere.Asset'"
    );
}

#[test]
fn of_type_needs_a_relation() {
    let ir = with_rule(any(
        of_type(
            json!({"op": "lit", "value": {"type": "bool", "value": true}}),
            ASSET,
        ),
        high(),
    ));
    assert_eq!(problems(&ir)[0], "rule 'r': 'of_type' needs a relation");
}

#[test]
fn of_type_is_not_a_condition_on_its_own() {
    let ir = with_rule(of_type(relation("assets"), ASSET));
    let found = problems(&ir);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with("rule 'r': "), "{found:?}");
    assert!(found[0].contains("any or all"), "{found:?}");
}

// -- validation -------------------------------------------------------------

#[test]
fn an_element_naming_an_unknown_asset_is_a_problem() {
    let mut ir = golden();
    name_assets(&mut ir, "customer", &["ghost"]);
    assert_eq!(
        problems(&ir),
        ["element 'customer': names unknown asset 'ghost'"]
    );
}

#[test]
fn the_relations_belong_to_element() {
    let flow_only = json!({"op": "rel", "owner": FLOW, "name": "assets"});
    let mut ir = with_rule(any(flow_only, high()));
    ir["rules"][0]["target"] = json!(FLOW);
    ir["rules"][0]["schema"] = json!("threatweaver.props.FlowProps");
    assert_eq!(
        problems(&ir),
        [format!("rule 'r': unknown relation 'assets' of {FLOW}")]
    );
}

#[test]
fn of_type_keeps_the_owner_of_its_relation_checked_against_the_target() {
    let carried = json!({"op": "rel", "owner": FLOW, "name": "data"});
    let mut ir = with_rule(any(of_type(of_type(carried, ASSET), ASSET), high()));
    ir["rules"][0]["target"] = json!("threatweaver.model.ExternalEntity");
    ir["rules"][0]["schema"] = json!("threatweaver.props.ExternalEntityProps");
    assert_eq!(
        problems(&ir),
        [format!(
            "rule 'r': a value of {FLOW} is used, but 'customer' is not a {FLOW}"
        )]
    );
}
