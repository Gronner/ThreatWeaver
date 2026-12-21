//! Control kinds, evidence and `addressed_by` in hand-written IR (v1 work
//! package 2, model-features.md, variations 15 to 20). The golden IR has the
//! control `order-signing` on the flow `f-order`, and the rule
//! `STRIDE.T.flow-tampering` on flows.

use _core::analysis::{Analysis, analyze};
use serde_json::{Value, json};

const KIND: &str = "threatweaver.model.ControlKind";
const OTHER: &str = "test.Other";

fn golden() -> Value {
    let text = include_str!("data/m0_web_shop.ir.json");
    let mut ir: Value = serde_json::from_str(text).expect("the golden file is JSON");
    for (id, variants) in [
        (KIND, ["AUTHENTICATION", "INTEGRITY", "CONFIDENTIALITY"]),
        (OTHER, ["INTEGRITY", "SEALED", "SIGNED"]),
    ] {
        let variants: Vec<Value> = variants
            .iter()
            .enumerate()
            .map(|(number, name)| json!({"name": name, "value": number + 1}))
            .collect();
        let enums = ir["enums"].as_array_mut().unwrap();
        // The golden IR has `ControlKind` already, since its rules address it.
        if !enums.iter().any(|existing| existing["id"] == id) {
            enums.push(json!({"id": id, "variants": variants}));
        }
    }
    ir
}

fn value(id: &str, variant: &str) -> Value {
    json!({"type": "enum", "id": id, "variant": variant})
}

fn run(ir: &Value) -> Result<Analysis, Vec<String>> {
    analyze(&ir.to_string())
}

fn problems(ir: &Value) -> Vec<String> {
    run(ir).expect_err("the IR should be invalid")
}

/// The golden IR with kinds on the control and `addressed_by` on the rule
/// `STRIDE.T.flow-tampering`.
fn with_kinds(control_kinds: &[Value], addressed_by: &[Value]) -> Value {
    let mut ir = golden();
    ir["controls"][0]["kinds"] = json!(control_kinds);
    let rule = ir["rules"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|rule| rule["id"] == "STRIDE.T.flow-tampering")
        .unwrap();
    rule["addressed_by"] = json!(addressed_by);
    ir
}

/// The IDs of the relevant controls of the threat of the rule on `f-order`.
fn relevant(ir: &Value) -> Vec<String> {
    let analysis = run(ir).unwrap_or_else(|found| panic!("unexpected problems: {found:?}"));
    let threat = analysis
        .threats
        .iter()
        .find(|threat| threat.id == "STRIDE.T.flow-tampering@f-order")
        .expect("the threat exists");
    threat
        .assessment
        .relevant_controls
        .iter()
        .map(|control| control.id.clone())
        .collect()
}

// -- relevance --------------------------------------------------------------

#[test]
fn a_control_is_relevant_if_one_of_its_kinds_is_addressed() {
    let ir = with_kinds(
        &[value(KIND, "AUTHENTICATION"), value(KIND, "INTEGRITY")],
        &[value(KIND, "INTEGRITY")],
    );
    assert_eq!(relevant(&ir), ["order-signing"]);
}

#[test]
fn a_control_with_other_kinds_is_not_relevant() {
    let ir = with_kinds(
        &[value(KIND, "AUTHENTICATION")],
        &[value(KIND, "INTEGRITY")],
    );
    assert!(relevant(&ir).is_empty());
}

#[test]
fn kinds_match_by_enum_and_variant() {
    let ir = with_kinds(&[value(OTHER, "INTEGRITY")], &[value(KIND, "INTEGRITY")]);
    assert!(relevant(&ir).is_empty());
    let ir = with_kinds(&[value(OTHER, "INTEGRITY")], &[value(OTHER, "INTEGRITY")]);
    assert_eq!(relevant(&ir), ["order-signing"]);
    let ir = with_kinds(&[value(OTHER, "SEALED")], &[value(OTHER, "SIGNED")]);
    assert!(relevant(&ir).is_empty());
}

#[test]
fn an_empty_addressed_by_or_no_kinds_means_nothing_is_relevant() {
    let ir = with_kinds(&[value(KIND, "INTEGRITY")], &[]);
    assert!(relevant(&ir).is_empty());
    let ir = with_kinds(&[], &[value(KIND, "INTEGRITY")]);
    assert!(relevant(&ir).is_empty());
}

#[test]
fn a_threat_lists_all_controls_but_only_the_relevant_ones_as_relevant() {
    let ir = with_kinds(
        &[value(KIND, "AUTHENTICATION")],
        &[value(KIND, "INTEGRITY")],
    );
    let analysis = run(&ir).unwrap();
    let threat = analysis
        .threats
        .iter()
        .find(|threat| threat.id == "STRIDE.T.flow-tampering@f-order")
        .unwrap();
    assert_eq!(threat.assessment.controls.len(), 1);
    assert!(threat.assessment.relevant_controls.is_empty());
    assert_eq!(
        threat.assessment.controls[0].kinds[0].variant,
        "AUTHENTICATION"
    );
}

#[test]
fn a_manual_threat_has_the_same_relevance() {
    let mut ir = with_kinds(&[value(KIND, "INTEGRITY")], &[]);
    ir["manual_threats"] = json!([{
        "id": "m", "element": "f-order", "title": "T", "description": "",
        "category": null, "addressed_by": [value(KIND, "INTEGRITY")], "references": []
    }]);
    let analysis = run(&ir).unwrap();
    let threat = analysis
        .threats
        .iter()
        .find(|threat| threat.id == "m@f-order")
        .unwrap();
    let ids: Vec<&str> = threat
        .assessment
        .relevant_controls
        .iter()
        .map(|control| control.id.as_str())
        .collect();
    assert_eq!(ids, ["order-signing"]);
}

#[test]
fn the_keys_may_be_missing_in_hand_written_ir() {
    // Neither kinds nor evidence nor addressed_by: nothing is relevant.
    assert!(relevant(&golden()).is_empty());
}

// -- validation -------------------------------------------------------------

#[test]
fn an_unknown_kind_is_a_problem_of_the_control() {
    let ir = with_kinds(&[value(KIND, "TELEPATHY")], &[]);
    assert_eq!(
        problems(&ir),
        [format!(
            "control 'order-signing': the kind {KIND}.TELEPATHY doesn't exist"
        )]
    );
    let ir = with_kinds(&[value("nowhere.Kind", "X")], &[]);
    assert_eq!(
        problems(&ir),
        ["control 'order-signing': the kind nowhere.Kind.X doesn't exist"]
    );
}

#[test]
fn a_kind_that_is_not_an_enum_value_is_a_problem() {
    let ir = with_kinds(&[json!({"type": "str", "value": "integrity"})], &[]);
    assert_eq!(
        problems(&ir),
        ["control 'order-signing': the kind must be an enum value, got str"]
    );
}

#[test]
fn an_unknown_addressed_by_entry_is_a_problem_of_the_rule() {
    let ir = with_kinds(&[], &[value(KIND, "TELEPATHY")]);
    assert_eq!(
        problems(&ir),
        [format!(
            "rule 'STRIDE.T.flow-tampering': the kind {KIND}.TELEPATHY doesn't exist"
        )]
    );
    let ir = with_kinds(&[], &[json!({"type": "int", "value": 3})]);
    assert_eq!(
        problems(&ir),
        ["rule 'STRIDE.T.flow-tampering': the kind must be an enum value, got int"]
    );
}

#[test]
fn an_unknown_addressed_by_entry_of_a_manual_threat_is_a_problem() {
    let mut ir = golden();
    ir["manual_threats"] = json!([{
        "id": "m", "element": "f-order", "title": "T", "description": "",
        "category": null, "addressed_by": [value(KIND, "TELEPATHY")], "references": []
    }]);
    assert_eq!(
        problems(&ir),
        [format!(
            "manual threat 'm': the kind {KIND}.TELEPATHY doesn't exist"
        )]
    );
}

#[test]
fn an_empty_evidence_entry_is_a_problem() {
    let mut ir = golden();
    ir["controls"][0]["evidence"] = json!(["DOC-1", " "]);
    assert_eq!(
        problems(&ir),
        ["control 'order-signing': an evidence entry is empty"]
    );
}

#[test]
fn the_evidence_is_kept_in_the_view() {
    let mut ir = golden();
    ir["controls"][0]["evidence"] = json!(["DOC-31", "AUDIT-2"]);
    let analysis = run(&ir).unwrap();
    let threat = analysis
        .threats
        .iter()
        .find(|threat| threat.element_id == "f-order")
        .unwrap();
    assert_eq!(
        threat.assessment.controls[0].evidence,
        ["DOC-31", "AUDIT-2"]
    );
}

#[test]
fn the_kinds_of_a_view_are_sorted_whatever_the_order_of_the_ir() {
    let ir = with_kinds(
        &[value(KIND, "INTEGRITY"), value(KIND, "AUTHENTICATION")],
        &[],
    );
    let analysis = run(&ir).unwrap();
    let threat = analysis
        .threats
        .iter()
        .find(|threat| threat.element_id == "f-order")
        .unwrap();
    let kinds: Vec<&str> = threat.assessment.controls[0]
        .kinds
        .iter()
        .map(|kind| kind.variant.as_str())
        .collect();
    assert_eq!(kinds, ["AUTHENTICATION", "INTEGRITY"]);
}
