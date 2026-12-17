//! The core against the golden IR of the M0 web shop
//! (`tests/data/m0_web_shop.ir.json`, written by the Python front end).

use _core::analysis::{Analysis, analyze};
use serde_json::{Value, json};

fn golden() -> Value {
    let text = include_str!("data/m0_web_shop.ir.json");
    serde_json::from_str(text).expect("the golden file is JSON")
}

fn run(ir: &Value) -> Result<Analysis, Vec<String>> {
    analyze(&ir.to_string())
}

fn ids(analysis: &Analysis) -> Vec<&str> {
    analysis.threats.iter().map(|t| t.id.as_str()).collect()
}

fn element<'a>(ir: &'a mut Value, id: &str) -> &'a mut Value {
    ir["elements"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|e| e["id"] == id)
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
    assert!(analysis.threats.iter().all(|t| !t.undecided));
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
        .find(|t| t.id == format!("{TAMPERING}@f-confirm"))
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
        .find(|t| t.rule_id == REPUDIATION)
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
        .find(|s| s["id"] == "m0_web_shop.WebAppProps")
        .unwrap();
    web_app["fields"][0]["default"] = json!({"type": "bool", "value": true});
    element(&mut ir, "orders/api")["props"]
        .as_object_mut()
        .unwrap()
        .clear();
    let analysis = run(&ir).unwrap();
    assert!(!analysis.threats.iter().any(|t| t.rule_id == REPUDIATION));
}

#[test]
fn is_set_is_decided_even_when_the_value_is_missing() {
    let mut ir = golden();
    let is_set = json!({"op": "is_set", "args": [
        {"op": "prop", "schema": "m0_web_shop.WebAppProps", "name": "audit_logging"}
    ]});
    let rule = ir["rules"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|r| r["id"] == REPUDIATION)
        .unwrap();
    rule["when"] = json!({"op": "and", "args": [rule["when"].clone(), is_set]});
    element(&mut ir, "orders/api")["props"]
        .as_object_mut()
        .unwrap()
        .remove("audit_logging");
    let analysis = run(&ir).unwrap();
    assert!(!analysis.threats.iter().any(|t| t.rule_id == REPUDIATION));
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
    ir["ir_version"] = json!(2);
    assert_eq!(
        problems(&ir),
        ["unsupported IR version 2, this core understands version 1"]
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
            &"element 'shop/api': the ID doesn't match its component Some(\"orders\")".to_owned()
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
            "rule 'STRIDE.I.unencrypted-confidential-flow': 'binary operator' takes 2 arguments, got 3",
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
    // The condition isn't a bool, so evaluation stops with the first failure.
    assert!(
        found[0].starts_with("rule 'STRIDE.T.flow-tampering' on 'f-confirm': can't compare str"),
        "{found:?}"
    );
}
