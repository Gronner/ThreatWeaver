//! Assumptions against the golden IR of the M0 web shop: validation, the
//! treatments that rely on them and the results.

use _core::analysis::{Analysis, analyze};
use serde_json::{Value, json};

const TAMPERING: &str = "STRIDE.T.flow-tampering@f-order";
const DISCLOSURE: &str = "STRIDE.I.unencrypted-confidential-flow@f-order";
const STORE: &str = "STRIDE.T.flow-tampering@orders/f-store";
const GONE: &str = "STRIDE.I.unencrypted-flow@f-debug-port";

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

// -- results ---------------------------------------------------------------------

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

fn eliminated(analysis: &Analysis) -> Vec<Value> {
    json_of(&analysis.eliminated_json())
        .as_array()
        .unwrap()
        .clone()
}

fn assumptions(analysis: &Analysis) -> Vec<Value> {
    json_of(&analysis.assumptions_json())
        .as_array()
        .unwrap()
        .clone()
}

/// The M0 example with the assumption `pki` of the given status, which the
/// verified mitigation relies on.
fn relying(status: &str) -> Value {
    let mut ir = golden();
    let mut pki = assumption("pki", status);
    pki["elements"] = json!(["f-order"]);
    pki["evidence"] = json!(["PKI-1"]);
    add_assumption(&mut ir, pki);
    rely_on(&mut ir, TAMPERING, &["pki"]);
    ir
}

fn accepted(threat: &str, ids: &[&str]) -> Value {
    json!({"threat": threat, "triage": null, "verification": null,
           "rating": {"factors": {"level": {"value": {"type": "enum",
               "id": "threatweaver.rating.RiskLevel", "variant": "LOW"},
               "rationale": null}}},
           "treatment": {"kind": "accept", "rationale": "Fine.", "references": [],
                         "assumptions": ids}})
}

fn eliminated_entry(ids: &[&str]) -> Value {
    json!({"threat": GONE, "triage": null, "rating": null, "verification": null,
           "treatment": {"kind": "eliminate", "rationale": "Removed the port.",
                         "change_reference": "ADR-12", "residual": null,
                         "references": [], "assumptions": ids}})
}

#[test]
fn without_assumptions_nothing_is_flagged_and_the_list_is_empty() {
    let analysis = run(&golden());
    assert_eq!(assumptions(&analysis), Vec::<Value>::new());
    for threat in json_of(&analysis.threats_json()).as_array().unwrap() {
        assert_eq!(threat["relies_on_invalid_assumption"], false, "{threat}");
    }
    assert_eq!(
        threat(&analysis, TAMPERING)["treatment"]["assumptions"],
        json!([])
    );
}

#[test]
fn only_an_invalid_assumption_flags_the_threat_and_the_status_stays() {
    for (status, flagged) in [
        ("unvalidated", false),
        ("validated", false),
        ("invalid", true),
    ] {
        let analysis = run(&relying(status));
        let tampering = threat(&analysis, TAMPERING);
        assert_eq!(
            tampering["relies_on_invalid_assumption"], flagged,
            "{status}"
        );
        assert_eq!(tampering["status"], "verified", "{status}");
        // The other threat on the flow doesn't rely on it.
        assert_eq!(
            threat(&analysis, DISCLOSURE)["relies_on_invalid_assumption"],
            false
        );
    }
}

#[test]
fn the_treatment_lists_the_assumptions_it_relies_on() {
    let analysis = run(&relying("invalid"));
    assert_eq!(
        threat(&analysis, TAMPERING)["treatment"]["assumptions"],
        json!([{"id": "pki", "name": "PKI", "description": "", "status": "invalid",
                "elements": ["f-order"], "boundaries": [], "assets": [],
                "controls": [], "evidence": ["PKI-1"], "threats": [TAMPERING]}])
    );
}

#[test]
fn one_invalid_assumption_among_valid_ones_flags_the_treatment() {
    let mut ir = relying("validated");
    add_assumption(&mut ir, assumption("vpn", "invalid"));
    rely_on(&mut ir, TAMPERING, &["pki", "vpn"]);
    let analysis = run(&ir);
    let tampering = threat(&analysis, TAMPERING);
    assert_eq!(tampering["relies_on_invalid_assumption"], true);
    let ids: Vec<&Value> = tampering["treatment"]["assumptions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|view| &view["id"])
        .collect();
    assert_eq!(ids, [&json!("pki"), &json!("vpn")]);
}

#[test]
fn every_assumption_is_listed_with_the_threats_that_rely_on_it() {
    let mut ir = relying("invalid");
    add_assumption(&mut ir, assumption("alone", "unvalidated"));
    ir["assessment"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["threat"] != DISCLOSURE);
    ir["assessment"]
        .as_array_mut()
        .unwrap()
        .push(accepted(DISCLOSURE, &["pki"]));
    let analysis = run(&ir);
    let listed = assumptions(&analysis);
    let summary: Vec<(Value, Value, Value)> = listed
        .iter()
        .map(|view| {
            (
                view["id"].clone(),
                view["status"].clone(),
                view["threats"].clone(),
            )
        })
        .collect();
    // Sorted by ID. Threats sorted like threats: by element, then rule.
    assert_eq!(
        summary,
        [
            (json!("alone"), json!("unvalidated"), json!([])),
            (
                json!("pki"),
                json!("invalid"),
                json!([DISCLOSURE, TAMPERING])
            ),
        ]
    );
    assert_eq!(
        threat(&analysis, DISCLOSURE)["relies_on_invalid_assumption"],
        true
    );
}

#[test]
fn an_eliminated_threat_relies_on_its_assumptions_too() {
    let mut ir = golden();
    add_assumption(&mut ir, assumption("pki", "invalid"));
    ir["assessment"]
        .as_array_mut()
        .unwrap()
        .push(eliminated_entry(&["pki"]));
    let analysis = run(&ir);
    let gone = eliminated(&analysis);
    assert_eq!(gone.len(), 1);
    assert_eq!(gone[0]["relies_on_invalid_assumption"], true);
    assert_eq!(gone[0]["treatment"]["assumptions"][0]["id"], "pki");
    assert_eq!(assumptions(&analysis)[0]["threats"], json!([GONE]));
}

#[test]
fn an_eliminated_threat_without_an_invalid_assumption_is_not_flagged() {
    let mut ir = golden();
    add_assumption(&mut ir, assumption("pki", "validated"));
    ir["assessment"]
        .as_array_mut()
        .unwrap()
        .push(eliminated_entry(&["pki"]));
    let gone = eliminated(&run(&ir));
    assert_eq!(gone[0]["relies_on_invalid_assumption"], false);
}

#[test]
fn an_orphaned_entry_relies_on_nothing() {
    let mut ir = golden();
    add_assumption(&mut ir, assumption("pki", "invalid"));
    let store = entry(&mut ir, STORE);
    store["treatment"] = json!({"kind": "accept", "rationale": "Fine.",
                                "references": [], "assumptions": ["pki"]});
    let analysis = run(&ir);
    assert_eq!(assumptions(&analysis)[0]["threats"], json!([]));
    for threat in json_of(&analysis.threats_json()).as_array().unwrap() {
        assert_eq!(threat["relies_on_invalid_assumption"], false, "{threat}");
    }
}

#[test]
fn the_order_of_the_ir_does_not_change_the_results() {
    let mut forward = relying("invalid");
    add_assumption(&mut forward, assumption("alone", "validated"));
    let mut vpn = assumption("vpn", "invalid");
    vpn["elements"] = json!(["customer", "f-order"]);
    add_assumption(&mut forward, vpn);
    rely_on(&mut forward, TAMPERING, &["pki", "vpn"]);
    forward["assessment"]
        .as_array_mut()
        .unwrap()
        .push(eliminated_entry(&["alone", "vpn"]));

    let mut backward = forward.clone();
    for key in ["assumptions", "assessment", "elements"] {
        backward[key].as_array_mut().unwrap().reverse();
    }
    for assumption in backward["assumptions"].as_array_mut().unwrap() {
        assumption["elements"].as_array_mut().unwrap().reverse();
    }
    rely_on(&mut backward, TAMPERING, &["vpn", "pki"]);
    for item in backward["assessment"].as_array_mut().unwrap() {
        if item["threat"] == GONE {
            item["treatment"]["assumptions"] = json!(["vpn", "alone"]);
        }
    }

    let (left, right) = (run(&forward), run(&backward));
    assert_eq!(left.assumptions_json(), right.assumptions_json());
    assert_eq!(left.threats_json(), right.threats_json());
    assert_eq!(left.eliminated_json(), right.eliminated_json());
    assert_eq!(
        assumptions(&left)
            .iter()
            .map(|view| view["elements"].clone())
            .collect::<Vec<_>>(),
        [
            json!([]),
            json!(["f-order"]),
            json!(["customer", "f-order"])
        ]
    );
}

#[test]
fn an_unknown_assumption_listed_twice_is_reported_once() {
    let mut ir = golden();
    rely_on(&mut ir, TAMPERING, &["ghost", "ghost", "ghost"]);
    assert_eq!(
        problems(&ir),
        [format!(
            "assessment entry '{TAMPERING}': unknown assumption 'ghost'"
        )]
    );
}
