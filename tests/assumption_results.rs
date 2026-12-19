//! Assumptions, the gaps of `tests/assumptions.rs`: every treatment kind,
//! eliminations of threats that are still generated, entries without a threat,
//! the order of mixed lists and the independence from the lint level.

use _core::analysis::{Analysis, analyze};
use serde_json::{Value, json};

const TAMPERING: &str = "STRIDE.T.flow-tampering@f-order";
const DISCLOSURE: &str = "STRIDE.I.unencrypted-confidential-flow@f-order";
const STORE: &str = "STRIDE.T.flow-tampering@orders/f-store";
const GONE: &str = "STRIDE.I.unencrypted-flow@f-debug-port";
const INVALID_LINT: &str = "treatment-relies-on-invalid-assumption";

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

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).expect("the core returns JSON")
}

fn threat(analysis: &Analysis, id: &str) -> Value {
    json_of(&analysis.threats_json())
        .as_array()
        .unwrap()
        .iter()
        .find(|threat| threat["id"] == id)
        .unwrap_or_else(|| panic!("no threat {id}"))
        .clone()
}

fn assumption_views(analysis: &Analysis) -> Vec<Value> {
    json_of(&analysis.assumptions_json())
        .as_array()
        .unwrap()
        .clone()
}

fn invalid_findings(analysis: &Analysis) -> Vec<&_core::lint::Finding> {
    analysis
        .lints
        .iter()
        .filter(|finding| finding.lint == INVALID_LINT)
        .collect()
}

/// The M0 example with the invalid assumption `pki`, which nothing relies on.
fn with_invalid() -> Value {
    let mut ir = golden();
    add_assumption(&mut ir, assumption("pki", "invalid"));
    ir
}

// -- every treatment kind ------------------------------------------------------

/// A treatment of each kind for the threat `TAMPERING`, which relies on `pki`.
/// The golden entry has a rating, so every kind is valid. Accepting can't be
/// verified.
fn treatments() -> [(&'static str, Value); 4] {
    let relies = json!(["pki"]);
    [
        (
            "accept",
            json!({"kind": "accept", "rationale": "Fine.", "references": [],
                   "assumptions": relies}),
        ),
        (
            "transfer",
            json!({"kind": "transfer", "rationale": "Insured.", "residual": null,
                   "references": [], "assumptions": relies}),
        ),
        (
            "eliminate",
            json!({"kind": "eliminate", "rationale": "Removed.",
                   "change_reference": "ADR-12", "residual": null,
                   "references": [], "assumptions": relies}),
        ),
        // The golden mitigation, which relies on `pki` now.
        ("mitigate", Value::Null),
    ]
}

#[test]
fn every_treatment_kind_flags_the_threat_that_relies_on_an_invalid_assumption() {
    for (kind, treatment) in treatments() {
        let mut ir = with_invalid();
        let target = entry(&mut ir, TAMPERING);
        if treatment.is_null() {
            target["treatment"]["assumptions"] = json!(["pki"]);
        } else {
            target["treatment"] = treatment;
            target["verification"] = Value::Null;
        }
        let analysis = run(&ir);
        let tampering = threat(&analysis, TAMPERING);
        assert_eq!(tampering["treatment"]["kind"], kind);
        assert_eq!(tampering["relies_on_invalid_assumption"], true, "{kind}");
        assert_eq!(
            tampering["treatment"]["assumptions"][0]["threats"],
            json!([TAMPERING]),
            "{kind}"
        );
        assert_eq!(
            assumption_views(&analysis)[0]["threats"],
            json!([TAMPERING])
        );
        let findings = invalid_findings(&analysis);
        assert_eq!(findings.len(), 1, "{kind}");
        assert_eq!(findings[0].threats, [TAMPERING], "{kind}");
        assert_eq!(findings[0].assumptions, ["pki"], "{kind}");
        assert!(
            findings[0]
                .message
                .contains(&format!("the '{kind}' treatment")),
            "{}",
            findings[0].message
        );
    }
}

#[test]
fn an_elimination_of_a_threat_that_is_still_generated_relies_like_any_threat() {
    // Not an eliminated threat: the threat exists, so the entry is its entry.
    let mut ir = with_invalid();
    entry(&mut ir, DISCLOSURE)["treatment"] = json!({"kind": "eliminate",
        "rationale": "Use TLS.", "change_reference": "ADR-12", "residual": null,
        "references": [], "assumptions": ["pki"]});
    let analysis = run(&ir);
    assert!(
        json_of(&analysis.eliminated_json())
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        threat(&analysis, DISCLOSURE)["relies_on_invalid_assumption"],
        true
    );
    assert_eq!(
        assumption_views(&analysis)[0]["threats"],
        json!([DISCLOSURE])
    );
    let findings = invalid_findings(&analysis);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].threats, [DISCLOSURE]);
    assert_eq!(findings[0].elements, ["f-order"]);
}

// -- entries without a threat ----------------------------------------------------

#[test]
fn an_orphaned_entry_still_has_to_name_known_assumptions() {
    let mut ir = golden();
    entry(&mut ir, STORE)["treatment"] = json!({"kind": "accept", "rationale": "Fine.",
        "references": [], "assumptions": ["ghost", "ghost"]});
    let found = problems(&ir);
    assert!(
        found.contains(&format!(
            "assessment entry '{STORE}': unknown assumption 'ghost'"
        )),
        "{found:?}"
    );
}

#[test]
fn an_orphan_is_not_counted_among_the_threats_that_rely_on_an_assumption() {
    // The orphan relies on the invalid assumption, the real threat does too.
    let mut ir = with_invalid();
    entry(&mut ir, STORE)["treatment"] = json!({"kind": "accept", "rationale": "Fine.",
        "references": [], "assumptions": ["pki"]});
    entry(&mut ir, TAMPERING)["treatment"]["assumptions"] = json!(["pki"]);
    let analysis = run(&ir);
    assert_eq!(
        assumption_views(&analysis)[0]["threats"],
        json!([TAMPERING])
    );
    assert_eq!(invalid_findings(&analysis).len(), 1);
}

// -- the lists ---------------------------------------------------------------------

#[test]
fn related_ids_given_twice_are_listed_once_and_evidence_keeps_its_order() {
    let mut ir = golden();
    let mut vpn = assumption("vpn", "validated");
    vpn["elements"] = json!(["f-order", "customer", "f-order"]);
    vpn["boundaries"] = json!(["internet", "internet"]);
    vpn["assets"] = json!(["card-data", "card-data"]);
    vpn["controls"] = json!(["order-signing", "order-signing"]);
    vpn["evidence"] = json!(["B-2", "A-1", "B-2"]);
    add_assumption(&mut ir, vpn);
    let listed = assumption_views(&run(&ir));
    assert_eq!(listed[0]["elements"], json!(["customer", "f-order"]));
    assert_eq!(listed[0]["boundaries"], json!(["internet"]));
    assert_eq!(listed[0]["assets"], json!(["card-data"]));
    assert_eq!(listed[0]["controls"], json!(["order-signing"]));
    assert_eq!(listed[0]["evidence"], json!(["B-2", "A-1", "B-2"]));
}

#[test]
fn threats_and_eliminated_threats_are_listed_in_one_order() {
    let mut ir = with_invalid();
    entry(&mut ir, TAMPERING)["treatment"]["assumptions"] = json!(["pki"]);
    // Accepting the disclosure: same element as the tampering, an earlier rule.
    let accepted = entry(&mut ir, DISCLOSURE);
    accepted["triage"] = Value::Null;
    accepted["verification"] = Value::Null;
    accepted["treatment"] = json!({"kind": "accept", "rationale": "Fine.",
        "references": [], "assumptions": ["pki"]});
    // An elimination on an element that sorts before both.
    ir["assessment"].as_array_mut().unwrap().push(json!({
        "threat": GONE, "triage": null, "rating": null, "verification": null,
        "treatment": {"kind": "eliminate", "rationale": "Removed.",
                      "change_reference": "ADR-12", "residual": null,
                      "references": [], "assumptions": ["pki"]}}));
    let analysis = run(&ir);
    assert_eq!(
        assumption_views(&analysis)[0]["threats"],
        json!([GONE, DISCLOSURE, TAMPERING])
    );
    assert_eq!(invalid_findings(&analysis).len(), 3);
}

// -- the lint level ------------------------------------------------------------------

#[test]
fn the_flag_is_derived_even_if_the_lint_is_allowed() {
    let mut ir = with_invalid();
    entry(&mut ir, TAMPERING)["treatment"]["assumptions"] = json!(["pki"]);
    ir["lints"]["levels"][INVALID_LINT] = json!("allow");
    let analysis = run(&ir);
    assert_eq!(
        threat(&analysis, TAMPERING)["relies_on_invalid_assumption"],
        true
    );
    assert!(invalid_findings(&analysis).is_empty());
}

#[test]
fn the_unvalidated_lint_can_be_raised_to_deny() {
    let mut ir = golden();
    add_assumption(&mut ir, assumption("vpn", "unvalidated"));
    ir["lints"]["levels"]["unvalidated-assumption"] = json!("deny");
    let analysis = run(&ir);
    let denied: Vec<_> = analysis
        .lints
        .iter()
        .filter(|finding| finding.lint == "unvalidated-assumption")
        .collect();
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].level, _core::lint::Level::Deny);
}
