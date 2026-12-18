//! Assumptions against the golden IR of the M0 web shop: validation, the
//! treatments that rely on them and the results.

use _core::analysis::{Analysis, analyze};
use serde_json::{Value, json};

const TAMPERING: &str = "STRIDE.T.flow-tampering@f-order";

fn golden() -> Value {
    serde_json::from_str(include_str!("data/m0_web_shop.ir.json")).expect("the golden file is JSON")
}

fn run(ir: &Value) -> Analysis {
    analyze(&ir.to_string()).unwrap_or_else(|problems| panic!("problems: {problems:#?}"))
}

fn problems(ir: &Value) -> Vec<String> {
    analyze(&ir.to_string()).expect_err("the IR should be invalid")
}

fn assumption(id: &str, status: &str) -> Value {
    json!({"id": id, "name": id.to_uppercase(), "description": "", "status": status,
           "elements": [], "boundaries": [], "assets": [], "controls": [],
           "evidence": []})
}

fn add_assumption(ir: &mut Value, assumption: Value) {
    ir["assumptions"].as_array_mut().unwrap().push(assumption);
}

fn entry<'a>(ir: &'a mut Value, threat: &str) -> &'a mut Value {
    ir["assessment"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["threat"] == threat)
        .unwrap_or_else(|| panic!("no entry {threat}"))
}

fn rely_on(ir: &mut Value, threat: &str, ids: &[&str]) {
    entry(ir, threat)["treatment"]["assumptions"] = json!(ids);
}

// -- validation ----------------------------------------------------------------

#[test]
fn the_golden_ir_has_no_assumptions_and_is_valid() {
    let ir = golden();
    assert_eq!(ir["assumptions"], json!([]));
    run(&ir);
}

#[test]
fn the_assumptions_key_is_required() {
    let mut ir = golden();
    ir.as_object_mut().unwrap().remove("assumptions");
    let found = problems(&ir);
    assert_eq!(found.len(), 1);
    assert!(
        found[0].contains("missing field `assumptions`"),
        "{found:?}"
    );
}

#[test]
fn the_assumptions_of_a_treatment_are_required() {
    let mut ir = golden();
    entry(&mut ir, TAMPERING)["treatment"]
        .as_object_mut()
        .unwrap()
        .remove("assumptions");
    let found = problems(&ir);
    assert_eq!(found.len(), 1);
    assert!(
        found[0].contains("missing field `assumptions`"),
        "{found:?}"
    );
}

#[test]
fn every_status_is_valid() {
    let mut ir = golden();
    for (id, status) in [("a", "unvalidated"), ("b", "validated"), ("c", "invalid")] {
        add_assumption(&mut ir, assumption(id, status));
    }
    run(&ir);
}

#[test]
fn an_assumption_may_relate_to_every_kind_of_model_element() {
    let mut ir = golden();
    let mut vpn = assumption("vpn", "validated");
    vpn["elements"] = json!(["customer", "f-order", "orders", "orders/api"]);
    vpn["boundaries"] = json!(["internet"]);
    vpn["assets"] = json!(["card-data"]);
    vpn["controls"] = json!(["order-signing"]);
    vpn["evidence"] = json!(["NET-12"]);
    add_assumption(&mut ir, vpn);
    run(&ir);
}

#[test]
fn problems_of_assumptions_are_collected() {
    let mut ir = golden();
    let mut wrong = assumption("Vpn", "maybe");
    wrong["elements"] = json!(["backend"]);
    wrong["boundaries"] = json!(["dmz"]);
    wrong["assets"] = json!(["secrets"]);
    wrong["controls"] = json!(["tls"]);
    wrong["evidence"] = json!(["NET-1", " "]);
    add_assumption(&mut ir, wrong);
    add_assumption(&mut ir, assumption("pki", "validated"));
    add_assumption(&mut ir, assumption("pki", "invalid"));
    assert_eq!(
        problems(&ir),
        [
            "duplicate assumption ID 'pki'",
            "assumption 'Vpn': IDs consist of lowercase letters, digits and '-'",
            "assumption 'Vpn': unknown status 'maybe', expected unvalidated, validated or invalid",
            "assumption 'Vpn': unknown element 'backend'",
            "assumption 'Vpn': unknown boundary 'dmz'",
            "assumption 'Vpn': unknown asset 'secrets'",
            "assumption 'Vpn': unknown control 'tls'",
            "assumption 'Vpn': an evidence entry is empty",
        ]
    );
}

#[test]
fn related_ids_are_looked_up_in_their_own_namespace() {
    let mut ir = golden();
    let mut crossed = assumption("crossed", "validated");
    // Each ID exists, but in another namespace.
    crossed["elements"] = json!(["internet"]);
    crossed["boundaries"] = json!(["customer"]);
    crossed["assets"] = json!(["order-signing"]);
    crossed["controls"] = json!(["card-data"]);
    add_assumption(&mut ir, crossed);
    assert_eq!(
        problems(&ir),
        [
            "assumption 'crossed': unknown element 'internet'",
            "assumption 'crossed': unknown boundary 'customer'",
            "assumption 'crossed': unknown asset 'order-signing'",
            "assumption 'crossed': unknown control 'card-data'",
        ]
    );
}

#[test]
fn a_treatment_may_only_rely_on_known_assumptions_once() {
    let mut ir = golden();
    add_assumption(&mut ir, assumption("pki", "validated"));
    rely_on(&mut ir, TAMPERING, &["ghost", "pki", "pki", "pki"]);
    assert_eq!(
        problems(&ir),
        [
            format!("assessment entry '{TAMPERING}': unknown assumption 'ghost'"),
            format!("assessment entry '{TAMPERING}': assumption 'pki' is listed twice"),
        ]
    );
}

#[test]
fn every_treatment_kind_is_checked() {
    let treatments = [
        json!({"kind": "accept", "rationale": "r", "references": [],
               "assumptions": ["ghost"]}),
        json!({"kind": "mitigate", "rationale": "r", "controls": [], "references": [],
               "residual": {"factors": {}}, "assumptions": ["ghost"]}),
        json!({"kind": "transfer", "rationale": "r", "residual": null, "references": [],
               "assumptions": ["ghost"]}),
        json!({"kind": "eliminate", "rationale": "r", "change_reference": "ADR-1",
               "residual": null, "references": [], "assumptions": ["ghost"]}),
    ];
    for treatment in treatments {
        let mut ir = golden();
        let target = entry(&mut ir, TAMPERING);
        target["treatment"] = treatment.clone();
        target["verification"] = Value::Null;
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{TAMPERING}': unknown assumption 'ghost'"
            )],
            "{treatment}"
        );
    }
}
