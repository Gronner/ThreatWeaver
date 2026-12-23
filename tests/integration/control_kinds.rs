//! Control kinds, evidence and `addressed_by` in hand-written IR. The
//! golden IR has the control `order-signing` on the flow `f-order`, and the rule
//! `STRIDE.T.flow-tampering` on flows.

use serde_json::{Value, json};

use crate::common::{add_enum, add_manual, golden, manual, member, problems, rule, run};

const KIND: &str = "threatweaver.model.ControlKind";
const OTHER: &str = "test.Other";

/// The golden IR with another enum that has a variant of the same name as one of
/// `ControlKind`.
fn base() -> Value {
    let mut ir = golden();
    add_enum(
        &mut ir,
        OTHER,
        &[("INTEGRITY", 1), ("SEALED", 2), ("SIGNED", 3)],
    );
    ir
}

/// The golden IR with kinds on the control and `addressed_by` on the rule
/// `STRIDE.T.flow-tampering`.
fn with_kinds(control_kinds: &[Value], addressed_by: &[Value]) -> Value {
    let mut ir = base();
    ir["controls"][0]["kinds"] = json!(control_kinds);
    let rule = rule(&mut ir, "STRIDE.T.flow-tampering");
    rule["addressed_by"] = json!(addressed_by);
    ir
}

/// The IDs of the relevant controls of the threat of the rule on `f-order`.
fn relevant(ir: &Value) -> Vec<String> {
    let analysis = run(ir);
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
        &[member(KIND, "AUTHENTICATION"), member(KIND, "INTEGRITY")],
        &[member(KIND, "INTEGRITY")],
    );
    assert_eq!(relevant(&ir), ["order-signing"]);
}

#[test]
fn a_control_with_other_kinds_is_not_relevant() {
    let ir = with_kinds(
        &[member(KIND, "AUTHENTICATION")],
        &[member(KIND, "INTEGRITY")],
    );
    assert!(relevant(&ir).is_empty());
}

#[test]
fn kinds_match_by_enum_and_variant() {
    let ir = with_kinds(&[member(OTHER, "INTEGRITY")], &[member(KIND, "INTEGRITY")]);
    assert!(relevant(&ir).is_empty());
    let ir = with_kinds(&[member(OTHER, "INTEGRITY")], &[member(OTHER, "INTEGRITY")]);
    assert_eq!(relevant(&ir), ["order-signing"]);
    let ir = with_kinds(&[member(OTHER, "SEALED")], &[member(OTHER, "SIGNED")]);
    assert!(relevant(&ir).is_empty());
}

#[test]
fn an_empty_addressed_by_or_no_kinds_means_nothing_is_relevant() {
    let ir = with_kinds(&[member(KIND, "INTEGRITY")], &[]);
    assert!(relevant(&ir).is_empty());
    let ir = with_kinds(&[], &[member(KIND, "INTEGRITY")]);
    assert!(relevant(&ir).is_empty());
}

#[test]
fn a_threat_lists_all_controls_but_only_the_relevant_ones_as_relevant() {
    let ir = with_kinds(
        &[member(KIND, "AUTHENTICATION")],
        &[member(KIND, "INTEGRITY")],
    );
    let analysis = run(&ir);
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
    let mut ir = with_kinds(&[member(KIND, "INTEGRITY")], &[]);
    ir["manual_threats"] = json!([{
        "id": "m", "element": "f-order", "title": "T", "description": "",
        "category": null, "addressed_by": [member(KIND, "INTEGRITY")], "references": []
    }]);
    let analysis = run(&ir);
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
fn without_kinds_nothing_is_relevant() {
    assert!(relevant(&base()).is_empty());
}

// -- validation -------------------------------------------------------------

#[test]
fn the_keys_are_required() {
    let mut ir = base();
    add_manual(&mut ir, manual("m", "f-order"));
    run(&ir);
    for (list, key) in [
        ("controls", "kinds"),
        ("controls", "evidence"),
        ("rules", "addressed_by"),
        ("manual_threats", "addressed_by"),
    ] {
        let mut ir = ir.clone();
        ir[list][0].as_object_mut().unwrap().remove(key);
        let found = problems(&ir);
        assert_eq!(found.len(), 1);
        assert!(
            found[0].contains(&format!("missing field `{key}`")),
            "{list}: {found:?}"
        );
    }
}

#[test]
fn an_unknown_kind_is_a_problem_of_the_control() {
    let ir = with_kinds(&[member(KIND, "TELEPATHY")], &[]);
    assert_eq!(
        problems(&ir),
        [format!(
            "control 'order-signing': the kind {KIND}.TELEPATHY doesn't exist"
        )]
    );
    let ir = with_kinds(&[member("nowhere.Kind", "X")], &[]);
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
    let ir = with_kinds(&[], &[member(KIND, "TELEPATHY")]);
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
    let mut ir = base();
    ir["manual_threats"] = json!([{
        "id": "m", "element": "f-order", "title": "T", "description": "",
        "category": null, "addressed_by": [member(KIND, "TELEPATHY")], "references": []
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
    let mut ir = base();
    ir["controls"][0]["evidence"] = json!(["DOC-1", " "]);
    assert_eq!(
        problems(&ir),
        ["control 'order-signing': an evidence entry is empty"]
    );
}

#[test]
fn the_evidence_is_kept_in_the_view() {
    let mut ir = base();
    ir["controls"][0]["evidence"] = json!(["DOC-31", "AUDIT-2"]);
    let analysis = run(&ir);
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
        &[member(KIND, "INTEGRITY"), member(KIND, "AUTHENTICATION")],
        &[],
    );
    let analysis = run(&ir);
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
