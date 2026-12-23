//! Manual threats in the assessment: statuses, orphans, eliminations and
//! duplicates, against the golden IR of the web shop.

use _core::analysis::Analysis;
use serde_json::{Value, json};

use crate::common::{
    DISCLOSURE, STORE, TAMPERING, add_entry, add_manual, bare, eliminate, eliminated, golden,
    manual, orphans, problems, rated, run, status,
};

const SUPPLY_CHAIN: &str = "supply-chain@f-order";

/// The orphans besides the one the golden IR has: the entry of the store flow,
/// whose condition is false.
fn other_orphans(analysis: &Analysis) -> Vec<Value> {
    orphans(analysis)
        .into_iter()
        .filter(|orphan| orphan["threat_id"] != STORE)
        .collect()
}

fn with_supply_chain() -> Value {
    let mut ir = golden();
    add_manual(&mut ir, manual("supply-chain", "f-order"));
    ir
}

// -- statuses ------------------------------------------------------------------

#[test]
fn a_manual_threat_without_an_entry_is_identified() {
    assert_eq!(
        status(&run(&with_supply_chain()), SUPPLY_CHAIN),
        "identified"
    );
}

#[test]
fn a_manual_threat_is_assessed_like_any_other() {
    let mut ir = with_supply_chain();
    let mut entry = rated(SUPPLY_CHAIN, "HIGH");
    entry["treatment"] = json!({"kind": "transfer", "assumptions": [], "rationale": "Insured.",
                                "residual": null, "references": []});
    entry["verification"] = json!({"evidence": ["POL-1"], "date": null, "by": null});
    add_entry(&mut ir, entry);
    let analysis = run(&ir);
    assert_eq!(status(&analysis, SUPPLY_CHAIN), "verified");
    assert!(other_orphans(&analysis).is_empty());

    let mut ir = with_supply_chain();
    let mut entry = bare(SUPPLY_CHAIN);
    entry["triage"] = json!({"kind": "not_applicable", "justification": "No dependencies."});
    add_entry(&mut ir, entry);
    assert_eq!(status(&run(&ir), SUPPLY_CHAIN), "triaged");
}

#[test]
fn a_manual_threat_may_be_a_duplicate_of_a_generated_one_and_the_other_way_round() {
    let mut ir = with_supply_chain();
    let mut entry = bare(SUPPLY_CHAIN);
    entry["triage"] = json!({"kind": "duplicate", "of": TAMPERING, "justification": "Same."});
    add_entry(&mut ir, entry);
    let analysis = run(&ir);
    assert_eq!(status(&analysis, SUPPLY_CHAIN), "triaged");
    assert!(other_orphans(&analysis).is_empty());

    let mut ir = with_supply_chain();
    ir["assessment"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["threat"] != TAMPERING);
    let mut entry = bare(TAMPERING);
    entry["triage"] = json!({"kind": "duplicate", "of": SUPPLY_CHAIN, "justification": "Same."});
    add_entry(&mut ir, entry);
    let analysis = run(&ir);
    assert_eq!(status(&analysis, TAMPERING), "triaged");
    assert!(other_orphans(&analysis).is_empty());
}

#[test]
fn a_duplicate_of_a_missing_manual_threat_is_an_orphan_that_says_so() {
    let mut ir = golden();
    let mut entry = bare(TAMPERING);
    entry["triage"] = json!({"kind": "duplicate", "of": "orders/supply-chain@f-order",
                             "justification": "Same."});
    ir["assessment"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["threat"] != TAMPERING);
    add_entry(&mut ir, entry);
    let found = other_orphans(&run(&ir));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["reason"], "unknown_duplicate_target");
    assert_eq!(
        found[0]["message"],
        "duplicate of 'orders/supply-chain@f-order', which is not a threat of the model: \
         there is no rule or manual threat 'orders/supply-chain'"
    );
}

#[test]
fn a_duplicate_of_a_duplicate_is_found_with_manual_threats_too() {
    let mut ir = with_supply_chain();
    add_manual(&mut ir, manual("other", "f-order"));
    let mut first = bare(SUPPLY_CHAIN);
    first["triage"] = json!({"kind": "duplicate", "of": "other@f-order", "justification": "a"});
    let mut second = bare("other@f-order");
    second["triage"] = json!({"kind": "duplicate", "of": TAMPERING, "justification": "b"});
    add_entry(&mut ir, first);
    add_entry(&mut ir, second);
    ir["assessment"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["threat"] != TAMPERING);
    let mut third = bare(TAMPERING);
    third["triage"] = json!({"kind": "not_applicable", "justification": "c"});
    add_entry(&mut ir, third);
    assert_eq!(
        problems(&ir),
        [
            "assessment entry 'supply-chain@f-order': duplicate of 'other@f-order', \
          which is itself a duplicate of 'STRIDE.T.flow-tampering@f-order'"
        ]
    );
}

// -- orphans -------------------------------------------------------------------

#[test]
fn a_removed_manual_threat_orphans_its_entry_with_suggestions() {
    let mut ir = golden();
    // A manual threat with a nearly equal ID sits on the same element.
    add_manual(&mut ir, manual("supply-chains", "f-order"));
    add_entry(&mut ir, rated("supply-chain@f-order", "LOW"));
    let found = other_orphans(&run(&ir));
    let orphan = &found[0];
    assert_eq!(orphan["threat_id"], SUPPLY_CHAIN);
    assert_eq!(orphan["reason"], "unknown_rule");
    assert_eq!(
        orphan["message"],
        "there is no rule or manual threat 'supply-chain'"
    );
    assert_eq!(
        orphan["suggestions"],
        json!(["supply-chains@f-order", TAMPERING, DISCLOSURE])
    );
}

#[test]
fn a_renamed_element_orphans_the_entry_of_its_manual_threat_and_suggests_the_new_one() {
    let mut ir = golden();
    add_manual(&mut ir, manual("orders/supply-chain", "orders/api"));
    add_entry(&mut ir, rated("orders/supply-chain@orders/web", "LOW"));
    let found = other_orphans(&run(&ir));
    assert_eq!(
        found[0],
        json!({"threat_id": "orders/supply-chain@orders/web", "reason": "unknown_element",
               "message": "there is no element 'orders/web'",
               "suggestions": ["orders/supply-chain@orders/api"]})
    );
}

#[test]
fn a_manual_threat_on_another_element_is_no_match() {
    let mut ir = golden();
    add_manual(&mut ir, manual("orders/supply-chain", "orders/api"));
    add_entry(&mut ir, rated("orders/supply-chain@orders/db", "LOW"));
    let found = other_orphans(&run(&ir));
    assert_eq!(
        found[0],
        json!({"threat_id": "orders/supply-chain@orders/db", "reason": "no_match",
               "message": "manual threat 'orders/supply-chain' targets 'orders/api', not 'orders/db'",
               "suggestions": []})
    );
}

#[test]
fn both_ids_of_a_manual_threat_unknown_name_both() {
    let mut ir = golden();
    add_entry(&mut ir, rated("nope@nowhere", "LOW"));
    let found = other_orphans(&run(&ir));
    assert_eq!(
        found[0]["message"],
        "there is no element 'nowhere' and no rule or manual threat 'nope'"
    );
}

// -- eliminations --------------------------------------------------------------

#[test]
fn the_entry_of_a_removed_manual_threat_may_eliminate_it() {
    let mut ir = golden();
    let mut entry = bare("supply-chain@f-order");
    entry["treatment"] = eliminate(Value::Null);
    add_entry(&mut ir, entry);
    let analysis = run(&ir);
    assert!(other_orphans(&analysis).is_empty());
    let found = eliminated(&analysis);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["id"], SUPPLY_CHAIN);
    assert_eq!(found[0]["rule_id"], "supply-chain");
    assert_eq!(found[0]["element_id"], "f-order");
}

#[test]
fn eliminating_a_manual_threat_that_is_still_there_is_a_treatment() {
    let mut ir = with_supply_chain();
    let mut entry = bare(SUPPLY_CHAIN);
    entry["treatment"] = eliminate(Value::Null);
    add_entry(&mut ir, entry);
    let analysis = run(&ir);
    assert_eq!(status(&analysis, SUPPLY_CHAIN), "treated");
    assert!(eliminated(&analysis).is_empty());
}

// -- determinism ---------------------------------------------------------------

#[test]
fn the_order_of_the_ir_doesnt_change_the_results() {
    let mut ir = with_supply_chain();
    add_manual(&mut ir, manual("aa", "customer"));
    add_entry(&mut ir, rated(SUPPLY_CHAIN, "HIGH"));
    add_entry(&mut ir, rated("aa@orders/db", "LOW"));
    let mut gone = bare("gone@f-order");
    gone["treatment"] = eliminate(Value::Null);
    add_entry(&mut ir, gone);
    let read = |ir: &Value| {
        let analysis = run(ir);
        (
            analysis.threats_json(),
            analysis.orphans_json(),
            analysis.eliminated_json(),
        )
    };
    let expected = read(&ir);
    for key in ["manual_threats", "assessment", "rules", "elements"] {
        ir[key].as_array_mut().unwrap().reverse();
    }
    assert_eq!(read(&ir), expected);
}

#[test]
fn a_duplicate_of_a_manual_threat_on_another_element_is_no_match_without_suggestions() {
    let mut ir = golden();
    add_manual(&mut ir, manual("orders/supply-chain", "orders/api"));
    let mut entry = bare(TAMPERING);
    entry["triage"] = json!({"kind": "duplicate", "of": "orders/supply-chain@f-order",
                             "justification": "Same."});
    ir["assessment"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["threat"] != TAMPERING);
    add_entry(&mut ir, entry);
    let found = other_orphans(&run(&ir));
    assert_eq!(
        found,
        [
            json!({"threat_id": TAMPERING, "reason": "unknown_duplicate_target",
                "message": "duplicate of 'orders/supply-chain@f-order', which is not a threat of \
                            the model: manual threat 'orders/supply-chain' targets 'orders/api', \
                            not 'f-order'",
                "suggestions": []})
        ]
    );
}

#[test]
fn an_entry_names_a_manual_threat_inside_a_component_by_its_prefixed_id() {
    let mut ir = golden();
    add_manual(&mut ir, manual("orders/zz", "orders/api"));
    let mut entry = bare("orders/zz@orders/api");
    entry["triage"] = json!({"kind": "not_applicable", "justification": "No."});
    add_entry(&mut ir, entry);
    let analysis = run(&ir);
    assert_eq!(status(&analysis, "orders/zz@orders/api"), "triaged");
    assert!(other_orphans(&analysis).is_empty());
    // Without the prefix the entry is an orphan that suggests the right ID.
    let mut ir = golden();
    add_manual(&mut ir, manual("orders/zz", "orders/api"));
    add_entry(&mut ir, rated("zz@orders/api", "LOW"));
    let found = other_orphans(&run(&ir));
    assert_eq!(found[0]["threat_id"], "zz@orders/api");
    assert_eq!(found[0]["reason"], "unknown_rule");
    assert_eq!(found[0]["suggestions"][0], "orders/zz@orders/api");
}

#[test]
fn a_threat_id_with_a_wrong_component_path_is_not_a_threat_id() {
    for id in [
        "Orders/x@orders/api",
        "orders//x@orders/api",
        "/x@orders/api",
        "orders/@orders/api",
    ] {
        let mut ir = golden();
        add_entry(&mut ir, rated(id, "LOW"));
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{id}': not a threat ID, expected '<rule-id>@<element-id>'"
            )],
            "{id}"
        );
    }
}
