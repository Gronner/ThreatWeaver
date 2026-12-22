//! The core against the golden IR of the web shop
//! (`tests/data/webshop.ir.json`, written by the Python front end).

use _core::analysis::{Analysis, analyze};
use serde_json::{Value, json};

fn golden() -> Value {
    let text = include_str!("data/webshop.ir.json");
    serde_json::from_str(text).expect("the golden file is JSON")
}

fn run(ir: &Value) -> Result<Analysis, Vec<String>> {
    analyze(&ir.to_string())
}

fn ids(analysis: &Analysis) -> Vec<&str> {
    analysis
        .threats
        .iter()
        .map(|threat| threat.id.as_str())
        .collect()
}

fn element<'a>(ir: &'a mut Value, id: &str) -> &'a mut Value {
    ir["elements"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|element| element["id"] == id)
        .unwrap_or_else(|| panic!("no element {id}"))
}

fn problems(ir: &Value) -> Vec<String> {
    run(ir).expect_err("the IR should be invalid")
}

const TAMPERING: &str = "STRIDE.T.flow-tampering";
const DISCLOSURE: &str = "STRIDE.I.unencrypted-confidential-flow";
const SPOOFING: &str = "STRIDE.S.external-entity";
const REPUDIATION: &str = "STRIDE.R.no-audit-logging";

#[test]
fn the_example_yields_exactly_the_four_expected_threats() {
    let analysis = run(&golden()).unwrap();
    assert_eq!(
        ids(&analysis),
        [
            format!("{SPOOFING}@customer"),
            format!("{DISCLOSURE}@f-order"),
            format!("{TAMPERING}@f-order"),
            format!("{REPUDIATION}@orders/api"),
        ]
    );
    assert!(analysis.threats.iter().all(|threat| !threat.undecided));
}

#[test]
fn threats_carry_their_rule_data_and_affected_assets() {
    let analysis = run(&golden()).unwrap();
    let threat = &analysis.threats[1];
    assert_eq!(threat.rule_id, DISCLOSURE);
    assert_eq!(threat.element_id, "f-order");
    assert_eq!(threat.affected_assets, ["card-data", "order-data"]);
    let category = threat.category.as_ref().unwrap();
    assert_eq!(category.enum_id, "threatweaver.rules.Stride");
    assert_eq!(category.variant, "INFORMATION_DISCLOSURE");
    assert!(analysis.threats[0].affected_assets.is_empty());
}

#[test]
fn the_order_does_not_depend_on_the_order_of_the_input() {
    let expected = ids(&run(&golden()).unwrap())
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let mut ir = golden();
    ir["elements"].as_array_mut().unwrap().reverse();
    ir["rules"].as_array_mut().unwrap().reverse();
    assert_eq!(ids(&run(&ir).unwrap()), expected);
}

#[test]
fn the_same_input_gives_the_same_json_every_time() {
    let first = run(&golden()).unwrap().threats_json();
    for _ in 0..20 {
        assert_eq!(run(&golden()).unwrap().threats_json(), first);
    }
}

#[test]
fn a_flow_inside_a_boundary_is_not_tampered_with() {
    // orders/f-store is unencrypted but stays in `cloud`. It only carries
    // MEDIUM data.
    let analysis = run(&golden()).unwrap();
    assert!(
        !ids(&analysis)
            .iter()
            .any(|id| id.ends_with("@orders/f-store"))
    );
}

#[test]
fn an_unset_value_does_not_hide_a_threat() {
    // f-confirm crosses a boundary. Without `encrypted` the condition of the
    // tampering rule is unknown, so the threat stays.
    let mut ir = golden();
    element(&mut ir, "f-confirm")["props"]
        .as_object_mut()
        .unwrap()
        .remove("encrypted");
    let analysis = run(&ir).unwrap();
    let tampering = analysis
        .threats
        .iter()
        .find(|threat| threat.id == format!("{TAMPERING}@f-confirm"))
        .expect("the threat is produced");
    assert!(tampering.undecided);
    // order-data is only MEDIUM, so `any(...)` is false and so is the rule.
    assert!(!ids(&analysis).contains(&format!("{DISCLOSURE}@f-confirm").as_str()));
}

#[test]
fn unset_audit_logging_still_produces_the_threat() {
    let mut ir = golden();
    element(&mut ir, "orders/api")["props"]
        .as_object_mut()
        .unwrap()
        .remove("audit_logging");
    let analysis = run(&ir).unwrap();
    let threat = analysis
        .threats
        .iter()
        .find(|threat| threat.rule_id == REPUDIATION)
        .unwrap();
    assert!(threat.undecided);
}

#[test]
fn a_set_value_decides() {
    let mut ir = golden();
    element(&mut ir, "orders/api")["props"]["audit_logging"] =
        json!({"type": "bool", "value": true});
    element(&mut ir, "f-order")["props"]["encrypted"] = json!({"type": "bool", "value": true});
    let analysis = run(&ir).unwrap();
    assert_eq!(ids(&analysis), [format!("{SPOOFING}@customer")]);
}

#[test]
fn a_default_is_used_when_nothing_is_set() {
    let mut ir = golden();
    let schemas = ir["schemas"].as_array_mut().unwrap();
    let web_app = schemas
        .iter_mut()
        .find(|schema| schema["id"] == "webshop.WebAppProps")
        .unwrap();
    web_app["fields"][0]["default"] = json!({"type": "bool", "value": true});
    element(&mut ir, "orders/api")["props"]
        .as_object_mut()
        .unwrap()
        .clear();
    let analysis = run(&ir).unwrap();
    assert!(
        !analysis
            .threats
            .iter()
            .any(|threat| threat.rule_id == REPUDIATION)
    );
}

#[test]
fn is_set_is_decided_even_when_the_value_is_missing() {
    let mut ir = golden();
    let is_set = json!({"op": "is_set", "args": [
        {"op": "prop", "schema": "webshop.WebAppProps", "name": "audit_logging"}
    ]});
    let rule = ir["rules"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|rule| rule["id"] == REPUDIATION)
        .unwrap();
    rule["when"] = json!({"op": "and", "args": [rule["when"].clone(), is_set]});
    element(&mut ir, "orders/api")["props"]
        .as_object_mut()
        .unwrap()
        .remove("audit_logging");
    let analysis = run(&ir).unwrap();
    assert!(
        !analysis
            .threats
            .iter()
            .any(|threat| threat.rule_id == REPUDIATION)
    );
}

#[test]
fn nested_boundaries_count_as_crossings() {
    let tampering = format!("{TAMPERING}@f-order");
    // Both ends in `cloud`: no crossing.
    let mut ir = golden();
    element(&mut ir, "customer")["boundary"] = json!("cloud");
    assert!(!ids(&run(&ir).unwrap()).contains(&tampering.as_str()));
    // The customer in a boundary inside `cloud`: the flow enters it.
    ir["boundaries"].as_array_mut().unwrap().push(json!(
        {"id": "dmz", "name": "DMZ", "description": "", "parent": "cloud"}
    ));
    element(&mut ir, "customer")["boundary"] = json!("dmz");
    assert!(ids(&run(&ir).unwrap()).contains(&tampering.as_str()));
}

// -- validation -------------------------------------------------------------

#[test]
fn the_version_is_checked_first() {
    let mut ir = golden();
    ir["ir_version"] = json!(1);
    assert_eq!(
        problems(&ir),
        ["unsupported IR version 1, this core understands version 7"]
    );
    let err = analyze("{}").unwrap_err();
    assert_eq!(err, ["the IR has no 'ir_version'"]);
    let err = analyze("[").unwrap_err();
    assert!(err[0].starts_with("the IR is not valid JSON"));
}

#[test]
fn an_unknown_key_is_rejected() {
    let mut ir = golden();
    ir["surprise"] = json!(1);
    let err = problems(&ir);
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("unknown field `surprise`"), "{err:?}");
}

#[test]
fn problems_are_collected_not_stopped_at_the_first() {
    let mut ir = golden();
    element(&mut ir, "f-order")["flow"]["source"] = json!("nobody");
    element(&mut ir, "f-order")["flow"]["data"] = json!(["card-data", "ghost"]);
    element(&mut ir, "customer")["boundary"] = json!("nowhere");
    element(&mut ir, "orders/db")["store"]["data"] = json!(["ghost"]);
    let found = problems(&ir);
    assert_eq!(
        found,
        [
            "element 'customer': unknown boundary 'nowhere'",
            "element 'f-order': unknown source 'nobody'",
            "element 'f-order': carries unknown asset 'ghost'",
            "element 'orders/db': stores unknown asset 'ghost'",
        ]
    );
}

#[test]
fn duplicate_ids_are_reported_per_kind() {
    let mut ir = golden();
    let customer = element(&mut ir, "customer").clone();
    ir["elements"].as_array_mut().unwrap().push(customer);
    let rule = ir["rules"][0].clone();
    ir["rules"].as_array_mut().unwrap().push(rule);
    let asset = ir["assets"][0].clone();
    ir["assets"].as_array_mut().unwrap().push(asset);
    assert_eq!(
        problems(&ir),
        [
            "duplicate element ID 'customer'",
            "duplicate asset ID 'card-data'",
            "duplicate rule ID 'STRIDE.I.unencrypted-confidential-flow'",
        ]
    );
}

/// Scenario U3 for the checks of the core. `test_acceptance.py` has it for the
/// Python API, where lowering finds these problems first.
#[test]
fn three_duplicate_ids_and_a_dangling_reference_are_reported_in_one_run() {
    let mut ir = golden();
    let customer = element(&mut ir, "customer").clone();
    ir["elements"].as_array_mut().unwrap().push(customer);
    for list in ["assets", "rules"] {
        let first = ir[list][0].clone();
        ir[list].as_array_mut().unwrap().push(first);
    }
    element(&mut ir, "f-order")["flow"]["source"] = json!("nobody");
    assert_eq!(
        problems(&ir),
        [
            "duplicate element ID 'customer'",
            "duplicate asset ID 'card-data'",
            "duplicate rule ID 'STRIDE.I.unencrypted-confidential-flow'",
            "element 'f-order': unknown source 'nobody'",
        ]
    );
}

#[test]
fn id_syntax_is_checked() {
    let mut ir = golden();
    element(&mut ir, "customer")["id"] = json!("Customer");
    ir["rules"][0]["id"] = json!("-bad");
    let found = problems(&ir);
    assert!(
        found.contains(
            &"element 'Customer': IDs consist of lowercase letters, digits and '-', joined by '/'"
                .to_owned()
        ),
        "{found:?}"
    );
    assert!(
        found.contains(&"rule '-bad': IDs consist of letters, digits, '.', '_' and '-'".to_owned()),
        "{found:?}"
    );
}

#[test]
fn an_element_id_must_match_its_component() {
    let mut ir = golden();
    element(&mut ir, "orders/api")["id"] = json!("shop/api");
    let found = problems(&ir);
    assert!(
        found.contains(
            &"element 'shop/api': the ID doesn't match its component 'orders'".to_owned()
        ),
        "{found:?}"
    );
}

#[test]
fn property_values_are_checked_against_the_schema() {
    let mut ir = golden();
    let props = element(&mut ir, "f-order")["props"]
        .as_object_mut()
        .unwrap();
    props.insert("encrypted".into(), json!({"type": "str", "value": "yes"}));
    props.insert("colour".into(), json!({"type": "str", "value": "red"}));
    assert_eq!(
        problems(&ir),
        [
            "element 'f-order': schema 'threatweaver.props.FlowProps' has no property 'colour'",
            "element 'f-order': property 'encrypted': expected bool, got str",
        ]
    );
}

#[test]
fn enum_values_are_checked() {
    let mut ir = golden();
    ir["assets"][0]["props"]["confidentiality"] =
        json!({"type": "enum", "id": "threatweaver.props.Level", "variant": "EXTREME"});
    assert_eq!(
        problems(&ir),
        [
            "asset 'card-data': property 'confidentiality': enum threatweaver.props.Level has no variant 'EXTREME'"
        ]
    );
}

#[test]
fn a_flow_must_be_paired_back_and_not_with_itself() {
    let mut ir = golden();
    element(&mut ir, "f-confirm")["flow"]["pair"] = json!("f-confirm");
    let found = problems(&ir);
    assert_eq!(
        found,
        [
            "element 'f-confirm': is paired with itself",
            "element 'f-order': is paired with 'f-confirm', which isn't paired back",
        ]
    );
}

#[test]
fn a_flow_cannot_end_at_a_flow() {
    let mut ir = golden();
    element(&mut ir, "f-order")["flow"]["destination"] = json!("f-confirm");
    assert_eq!(
        problems(&ir),
        ["element 'f-order': the destination 'f-confirm' is a flow, not a DFD element"]
    );
}

#[test]
fn boundary_cycles_are_reported_once() {
    let mut ir = golden();
    ir["boundaries"][0]["parent"] = json!("internet");
    ir["boundaries"][1]["parent"] = json!("cloud");
    assert_eq!(problems(&ir), ["boundaries are nested in a cycle"]);
}

#[test]
fn rules_are_validated() {
    let mut ir = golden();
    let rule = &mut ir["rules"][0];
    rule["schema"] = json!("threatweaver.props.Nothing");
    rule["category"] = json!({"type": "enum", "id": "threatweaver.rules.Stride", "variant": "FUN"});
    rule["when"] = json!({"op": "and", "args": [
        {"op": "prop", "schema": "threatweaver.props.FlowProps", "name": "nope"},
        {"op": "any",
         "relation": {"op": "rel", "owner": "threatweaver.model.Flow", "name": "ghosts"},
         "predicate": {"op": "lit", "value": {"type": "bool", "value": true}}},
        {"op": "derived", "owner": "threatweaver.model.Flow", "name": "colour"}
    ]});
    assert_eq!(
        problems(&ir),
        [
            "rule 'STRIDE.I.unencrypted-confidential-flow': unknown schema 'threatweaver.props.Nothing'",
            "rule 'STRIDE.I.unencrypted-confidential-flow': the category threatweaver.rules.Stride.FUN doesn't exist",
            "rule 'STRIDE.I.unencrypted-confidential-flow': 'and' takes 2 arguments, got 3",
            "rule 'STRIDE.I.unencrypted-confidential-flow': schema 'threatweaver.props.FlowProps' has no property 'nope'",
            "rule 'STRIDE.I.unencrypted-confidential-flow': unknown relation 'ghosts' of threatweaver.model.Flow",
            "rule 'STRIDE.I.unencrypted-confidential-flow': unknown derived value 'colour' of threatweaver.model.Flow",
        ]
    );
}

#[test]
fn a_type_error_in_a_condition_is_reported_with_rule_and_element() {
    let mut ir = golden();
    ir["rules"][3]["when"] = json!({"op": "eq", "args": [
        {"op": "lit", "value": {"type": "str", "value": "a"}},
        {"op": "lit", "value": {"type": "bool", "value": true}}
    ]});
    let found = problems(&ir);
    // Found once by validation, not once per element at evaluation, and even
    // if no element matches the rule.
    assert_eq!(
        found,
        ["rule 'STRIDE.T.flow-tampering': can't compare str with bool"]
    );
}

#[test]
fn the_model_needs_an_id() {
    let mut ir = golden();
    ir["model"]["id"] = json!("");
    assert_eq!(problems(&ir), ["the model has no ID"]);
}

#[test]
fn components_are_validated() {
    let mut ir = golden();
    let components = ir["components"].as_array_mut().unwrap();
    components[0]["ports"]["db"] = json!("customer");
    components[0]["ports"]["ghost"] = json!("nobody");
    components.push(json!({"id": "orders/Sub", "name": "", "description": "",
                           "parent": "orders", "ports": {}}));
    components.push(json!({"id": "x/y", "name": "", "description": "",
                           "parent": null, "ports": {}}));
    components.push(json!({"id": "a/b", "name": "", "description": "",
                           "parent": "a", "ports": {}}));
    assert_eq!(
        problems(&ir),
        [
            "component 'orders': port 'db' exposes 'customer', which isn't part of the component",
            "component 'orders': port 'ghost' exposes unknown element 'nobody'",
            "component 'orders/Sub': IDs consist of lowercase letters, digits and '-', joined by '/'",
            "component 'x/y': the parent is none, but the ID says 'x'",
            "component 'a/b': unknown parent 'a'",
        ]
    );
}

#[test]
fn a_port_may_expose_an_element_of_a_nested_component() {
    let mut ir = golden();
    ir["components"].as_array_mut().unwrap().insert(
        0,
        json!({"id": "shop", "name": "", "description": "", "parent": null,
               "ports": {"api": "orders/api"}}),
    );
    // Move `orders` into `shop`: rename the component and its elements.
    ir["components"][1]["id"] = json!("shop/orders");
    ir["components"][1]["parent"] = json!("shop");
    ir["components"][1]["ports"]["api"] = json!("shop/orders/api");
    ir["components"][0]["ports"]["api"] = json!("shop/orders/api");
    let text = ir.to_string().replace("\"orders/", "\"shop/orders/");
    let mut ir: Value = serde_json::from_str(&text).unwrap();
    for element in ir["elements"].as_array_mut().unwrap() {
        if element["component"] == "orders" {
            element["component"] = json!("shop/orders");
        }
    }
    assert!(run(&ir).is_ok(), "{:?}", run(&ir).err());
}

#[test]
fn schemas_and_enums_are_validated() {
    let mut ir = golden();
    let level = ir["enums"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|definition| definition["id"] == "threatweaver.props.Level")
        .unwrap();
    level["variants"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "LOW", "value": 9}));
    let schemas = ir["schemas"].as_array_mut().unwrap();
    schemas.push(
        json!({"id": "t.Orphan", "mro": ["t.Orphan", "t.Missing"], "fields": [
            {"name": "level", "type": {"type": "list", "item": {"type": "enum", "id": "t.Nope"}},
             "required": false},
            {"name": "on", "type": {"type": "bool"}, "required": false,
             "default": {"type": "int", "value": 1}}
        ]}),
    );
    schemas.push(json!({"id": "t.Loop", "mro": ["t.Loop", "t.Loop"], "fields": []}));
    assert_eq!(
        problems(&ir),
        [
            "enum 'threatweaver.props.Level': duplicate variant 'LOW'",
            "schema 't.Orphan': unknown base 't.Missing'",
            "schema 't.Orphan', property 'level': unknown enum 't.Nope'",
            "schema 't.Orphan', property 'on': default expected bool, got int",
            "schema 't.Loop': 't.Loop' is twice in the MRO",
        ]
    );
}

#[test]
fn duplicate_schemas_enums_components_and_boundaries_are_reported() {
    let mut ir = golden();
    for kind in ["schemas", "enums", "components", "boundaries"] {
        let first = ir[kind][0].clone();
        ir[kind].as_array_mut().unwrap().push(first);
    }
    assert_eq!(
        problems(&ir),
        [
            "duplicate schema ID 'threatweaver.model.Asset'",
            "duplicate enum ID 'threatweaver.model.ControlKind'",
            "duplicate component ID 'orders'",
            "duplicate boundary ID 'cloud'",
        ]
    );
}

#[test]
fn flow_and_store_data_must_match_the_element_type() {
    let mut ir = golden();
    element(&mut ir, "f-confirm")["flow"] = Value::Null;
    element(&mut ir, "customer")["store"] = json!({"data": []});
    element(&mut ir, "orders/db")["flow"] =
        json!({"source": "customer", "destination": "orders/api", "data": [], "pair": null});
    assert_eq!(
        problems(&ir),
        [
            "element 'customer': has store data, but isn't a data store",
            "element 'f-confirm': a flow without endpoints",
            "element 'f-order': unknown paired flow 'f-confirm'",
            "element 'orders/db': has flow data, but isn't a flow",
            "element 'orders/f-store': the destination 'orders/db' is a flow, not a DFD element",
        ]
    );
}

#[test]
fn a_pair_must_be_a_flow() {
    let mut ir = golden();
    element(&mut ir, "f-confirm")["flow"]["pair"] = json!("customer");
    element(&mut ir, "f-order")["flow"]["pair"] = Value::Null;
    assert_eq!(
        problems(&ir),
        ["element 'f-confirm': unknown paired flow 'customer'"]
    );
}

#[test]
fn an_element_in_an_unknown_component_and_assets_without_types() {
    let mut ir = golden();
    let api = element(&mut ir, "orders/api");
    api["component"] = json!("billing");
    api["id"] = json!("billing/api");
    ir["components"][0]["ports"] = json!({});
    element(&mut ir, "f-order")["flow"]["destination"] = json!("billing/api");
    element(&mut ir, "f-confirm")["flow"]["source"] = json!("billing/api");
    element(&mut ir, "orders/f-store")["flow"]["source"] = json!("billing/api");
    ir["assets"][0]["types"] = json!([]);
    ir["assets"][1]["schema"] = json!("t.Missing");
    assert_eq!(
        problems(&ir),
        [
            "asset 'card-data': no types",
            "asset 'order-data': unknown schema 't.Missing'",
            "element 'billing/api': unknown component 'billing'",
        ]
    );
}

#[test]
fn reference_values_must_point_to_the_declared_type() {
    let mut ir = golden();
    let schemas = ir["schemas"].as_array_mut().unwrap();
    let web_app = schemas
        .iter_mut()
        .find(|schema| schema["id"] == "webshop.WebAppProps")
        .unwrap();
    web_app["fields"].as_array_mut().unwrap().push(json!(
        {"name": "db", "type": {"type": "ref", "target": "threatweaver.model.DataStore"},
         "required": false}
    ));
    let props = &mut element(&mut ir, "orders/api")["props"];
    props["db"] = json!({"type": "ref", "kind": "element", "value": "orders/db"});
    assert!(run(&ir).is_ok());
    element(&mut ir, "orders/api")["props"]["db"] =
        json!({"type": "ref", "kind": "element", "value": "customer"});
    assert_eq!(
        problems(&ir),
        ["element 'orders/api': property 'db': 'customer' is not a threatweaver.model.DataStore"]
    );
    element(&mut ir, "orders/api")["props"]["db"] =
        json!({"type": "ref", "kind": "element", "value": "ghost"});
    assert_eq!(
        problems(&ir),
        ["element 'orders/api': property 'db': refers to element 'ghost', which doesn't exist"]
    );
}

#[test]
fn boundaries_need_a_known_parent() {
    let mut ir = golden();
    ir["boundaries"][0]["parent"] = json!("sky");
    assert_eq!(problems(&ir), ["boundary 'cloud': unknown parent 'sky'"]);
}

#[test]
fn misplaced_relations_derived_values_and_is_set_are_rejected() {
    let mut ir = golden();
    let relation = json!({"op": "rel", "owner": "threatweaver.model.Flow", "name": "data"});
    let derived = json!({"op": "derived", "owner": "threatweaver.model.Flow",
                         "name": "crosses_boundary"});
    let true_literal = json!({"op": "lit", "value": {"type": "bool", "value": true}});
    ir["rules"][0]["category"] = json!({"type": "str", "value": "I"});
    ir["rules"][0]["when"] = json!({"op": "and", "args": [
        {"op": "or", "args": [
            relation.clone(),
            {"op": "any", "relation": relation.clone(),
             "predicate": {"op": "all", "relation": relation.clone(), "predicate": true_literal.clone()}}
        ]},
        {"op": "and", "args": [
            {"op": "any", "relation": relation.clone(), "predicate": derived},
            {"op": "and", "args": [
                {"op": "is_set", "args": [true_literal.clone()]},
                {"op": "any", "relation": true_literal.clone(), "predicate": true_literal.clone()}
            ]}
        ]}
    ]});
    let rule = "rule 'STRIDE.I.unencrypted-confidential-flow'";
    assert_eq!(
        problems(&ir),
        [
            format!("{rule}: the category must be an enum value, got str"),
            format!(
                "{rule}: the relation 'data' of threatweaver.model.Flow can only be used with \
                 any or all"
            ),
            format!("{rule}: relations can't be nested"),
            format!(
                "{rule}: the derived value 'crosses_boundary' of threatweaver.model.Flow is \
                 only available on the target"
            ),
            format!("{rule}: is_set needs a property or the pair of a flow"),
            format!("{rule}: 'any' needs a relation"),
        ]
    );
}

#[test]
fn not_and_is_set_take_one_argument() {
    let mut ir = golden();
    let prop = json!({"op": "prop", "schema": "webshop.WebAppProps",
                      "name": "audit_logging"});
    ir["rules"][1]["when"] = json!({"op": "and", "args": [
        {"op": "not", "args": [prop.clone(), prop.clone()]},
        {"op": "is_set", "args": []}
    ]});
    assert_eq!(
        problems(&ir),
        [
            "rule 'STRIDE.R.no-audit-logging': 'not' takes 1 arguments, got 2",
            "rule 'STRIDE.R.no-audit-logging': 'is_set' takes 1 arguments, got 0",
        ]
    );
}

#[test]
fn renaming_an_element_changes_its_threat_ids() {
    // A variation of tests/data/webshop.md.
    let text = golden().to_string().replace("orders/api", "orders/web");
    let ir: Value = serde_json::from_str(&text).unwrap();
    let analysis = run(&ir).unwrap();
    assert!(ids(&analysis).contains(&format!("{REPUDIATION}@orders/web").as_str()));
    assert!(!ids(&analysis).iter().any(|id| id.contains("orders/api")));
}

// -- fixes from the review of the core ----------------------------------------

#[test]
fn an_element_and_an_asset_may_share_an_id_and_a_reference_says_which() {
    let mut ir = golden();
    // An asset `customer`, next to the element `customer`.
    let mut asset = ir["assets"][0].clone();
    asset["id"] = json!("customer");
    ir["assets"].as_array_mut().unwrap().push(asset);
    let web_app = ir["schemas"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|schema| schema["id"] == "webshop.WebAppProps")
        .unwrap();
    web_app["fields"].as_array_mut().unwrap().push(json!(
        {"name": "data", "type": {"type": "ref", "target": "threatweaver.model.Asset"},
         "required": false}
    ));
    element(&mut ir, "orders/api")["props"]["data"] =
        json!({"type": "ref", "kind": "asset", "value": "customer"});
    assert!(run(&ir).is_ok(), "{:?}", run(&ir).err());
    element(&mut ir, "orders/api")["props"]["data"] =
        json!({"type": "ref", "kind": "element", "value": "customer"});
    assert_eq!(
        problems(&ir),
        ["element 'orders/api': property 'data': 'customer' is not a threatweaver.model.Asset"]
    );
}

#[test]
fn the_mro_of_a_schema_starts_with_the_schema() {
    let mut ir = golden();
    ir["schemas"].as_array_mut().unwrap().push(json!(
        {"id": "t.Odd", "mro": ["threatweaver.props.Props"], "fields": []}
    ));
    assert_eq!(
        problems(&ir),
        ["schema 't.Odd': the MRO must start with the schema itself"]
    );
}

#[test]
fn a_rule_may_only_use_properties_of_its_own_schema() {
    let mut ir = golden();
    // The flow rule on a WebApp property, and a flow property on an asset.
    ir["rules"][3]["when"] = json!({"op": "prop", "schema": "webshop.WebAppProps",
                                    "name": "audit_logging"});
    ir["rules"][0]["when"] = json!({"op": "any",
        "relation": {"op": "rel", "owner": "threatweaver.model.Flow", "name": "data"},
        "predicate": {"op": "prop", "schema": "threatweaver.props.FlowProps",
                      "name": "encrypted"}});
    assert_eq!(
        problems(&ir),
        [
            "rule 'STRIDE.I.unencrypted-confidential-flow': the property 'encrypted' of \
             'threatweaver.props.FlowProps' is not available on 'threatweaver.model.Asset'",
            "rule 'STRIDE.T.flow-tampering': the property 'audit_logging' of \
             'webshop.WebAppProps' is not available on 'threatweaver.props.FlowProps'",
        ]
    );
}

#[test]
fn problems_in_messages_use_plain_words() {
    let mut ir = golden();
    element(&mut ir, "customer")["id"] = json!("orders/customer");
    ir["elements"][0]["component"] = json!(null);
    let found = problems(&ir);
    assert!(
        found.contains(
            &"element 'orders/customer': the ID doesn't match its component none".to_owned()
        ),
        "{found:?}"
    );
}
