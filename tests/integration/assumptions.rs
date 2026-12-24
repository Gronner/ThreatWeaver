//! Assumptions against the golden IR of the web shop: validation, the
//! treatments that rely on them, the results and the lint level.

use _core::analysis::Analysis;
use serde_json::{Value, json};

use crate::common::{
    DISCLOSURE, STORE, TAMPERING, add_assumption, add_entry, add_manual, assumption, assumptions,
    eliminated, entry, golden, manual, problems, run, threat_json, threats_json,
};

const GONE: &str = "STRIDE.I.unencrypted-flow@f-debug-port";
const INVALID_LINT: &str = "treatment-relies-on-invalid-assumption";

fn rely_on(ir: &mut Value, threat: &str, ids: &[&str]) {
    entry(ir, threat)["treatment"]["assumptions"] = json!(ids);
}

fn invalid_findings(analysis: &Analysis) -> Vec<&_core::lint::Finding> {
    analysis
        .lints
        .iter()
        .filter(|finding| finding.lint == INVALID_LINT)
        .collect()
}

/// The web shop with the invalid assumption `pki`, which nothing relies on.
fn with_invalid() -> Value {
    let mut ir = golden();
    add_assumption(&mut ir, assumption("pki", "invalid"));
    ir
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
            "assumption 'Vpn': IDs consist of lowercase letters, digits and '-', and start with a letter or a digit",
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

/// The web shop with the assumption `pki` of the given status, which the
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
    for threat in threats_json(&analysis) {
        assert_eq!(threat["relies_on_invalid_assumption"], false, "{threat}");
    }
    assert_eq!(
        threat_json(&analysis, TAMPERING)["treatment"]["assumptions"],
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
        let tampering = threat_json(&analysis, TAMPERING);
        assert_eq!(
            tampering["relies_on_invalid_assumption"], flagged,
            "{status}"
        );
        assert_eq!(tampering["status"], "verified", "{status}");
        // The other threat on the flow doesn't rely on it.
        assert_eq!(
            threat_json(&analysis, DISCLOSURE)["relies_on_invalid_assumption"],
            false
        );
    }
}

#[test]
fn the_treatment_lists_the_assumptions_it_relies_on() {
    let analysis = run(&relying("invalid"));
    assert_eq!(
        threat_json(&analysis, TAMPERING)["treatment"]["assumptions"],
        json!(["pki"])
    );
    assert_eq!(
        assumptions(&analysis),
        [
            json!({"id": "pki", "name": "PKI", "description": "", "status": "invalid",
                "elements": ["f-order"], "boundaries": [], "assets": [],
                "controls": [], "evidence": ["PKI-1"], "threats": [TAMPERING]})
        ]
    );
}

/// The web shop with `count` manual threats, whose treatments all rely on
/// `pki`.
fn sharing(count: usize) -> Value {
    let mut ir = with_invalid();
    for index in 0..count {
        // Every ID has the same length, so every threat has the same size.
        let id = format!("shared-{index:04}");
        add_manual(&mut ir, manual(&id, "f-order"));
        add_entry(&mut ir, accepted(&format!("{id}@f-order"), &["pki"]));
    }
    ir
}

#[test]
fn the_result_grows_linearly_with_the_threats_that_share_an_assumption() {
    let sizes = |count: usize| {
        let analysis = run(&sharing(count));
        let data = _core::report::data::build(&analysis);
        [
            analysis.threats_json().len(),
            analysis.assumptions_json().len(),
            serde_json::to_string(&data.threats).unwrap().len(),
        ]
    };
    let (small, medium, large) = (sizes(20), sizes(40), sizes(80));
    for part in 0..small.len() {
        // Twice as many new threats add twice as much.
        assert_eq!(
            large[part] - medium[part],
            2 * (medium[part] - small[part]),
            "part {part}"
        );
    }
}

#[test]
fn one_invalid_assumption_among_valid_ones_flags_the_treatment() {
    let mut ir = relying("validated");
    add_assumption(&mut ir, assumption("vpn", "invalid"));
    rely_on(&mut ir, TAMPERING, &["pki", "vpn"]);
    let analysis = run(&ir);
    let tampering = threat_json(&analysis, TAMPERING);
    assert_eq!(tampering["relies_on_invalid_assumption"], true);
    assert_eq!(tampering["treatment"]["assumptions"], json!(["pki", "vpn"]));
}

#[test]
fn every_assumption_is_listed_with_the_threats_that_rely_on_it() {
    let mut ir = relying("invalid");
    add_assumption(&mut ir, assumption("alone", "unvalidated"));
    ir["assessment"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["threat"] != DISCLOSURE);
    add_entry(&mut ir, accepted(DISCLOSURE, &["pki"]));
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
        threat_json(&analysis, DISCLOSURE)["relies_on_invalid_assumption"],
        true
    );
}

#[test]
fn an_eliminated_threat_relies_on_its_assumptions_too() {
    let mut ir = golden();
    add_assumption(&mut ir, assumption("pki", "invalid"));
    add_entry(&mut ir, eliminated_entry(&["pki"]));
    let analysis = run(&ir);
    let gone = eliminated(&analysis);
    assert_eq!(gone.len(), 1);
    assert_eq!(gone[0]["relies_on_invalid_assumption"], true);
    assert_eq!(gone[0]["treatment"]["assumptions"], json!(["pki"]));
    assert_eq!(assumptions(&analysis)[0]["threats"], json!([GONE]));
}

#[test]
fn an_eliminated_threat_without_an_invalid_assumption_is_not_flagged() {
    let mut ir = golden();
    add_assumption(&mut ir, assumption("pki", "validated"));
    add_entry(&mut ir, eliminated_entry(&["pki"]));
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
    for threat in threats_json(&analysis) {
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
    add_entry(&mut forward, eliminated_entry(&["alone", "vpn"]));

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
        let tampering = threat_json(&analysis, TAMPERING);
        assert_eq!(tampering["treatment"]["kind"], kind);
        assert_eq!(tampering["relies_on_invalid_assumption"], true, "{kind}");
        assert_eq!(
            tampering["treatment"]["assumptions"],
            json!(["pki"]),
            "{kind}"
        );
        assert_eq!(assumptions(&analysis)[0]["threats"], json!([TAMPERING]));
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
    assert!(eliminated(&analysis).is_empty());
    assert_eq!(
        threat_json(&analysis, DISCLOSURE)["relies_on_invalid_assumption"],
        true
    );
    assert_eq!(assumptions(&analysis)[0]["threats"], json!([DISCLOSURE]));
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
    assert_eq!(assumptions(&analysis)[0]["threats"], json!([TAMPERING]));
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
    let listed = assumptions(&run(&ir));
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
    add_entry(
        &mut ir,
        json!({"threat": GONE, "triage": null, "rating": null, "verification": null,
               "treatment": {"kind": "eliminate", "rationale": "Removed.",
                             "change_reference": "ADR-12", "residual": null,
                             "references": [], "assumptions": ["pki"]}}),
    );
    let analysis = run(&ir);
    assert_eq!(
        assumptions(&analysis)[0]["threats"],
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
        threat_json(&analysis, TAMPERING)["relies_on_invalid_assumption"],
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
