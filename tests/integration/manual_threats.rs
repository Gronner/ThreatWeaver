//! Manual threats against the golden IR of the web shop: validation, the threats
//! they produce and their assessment.

use _core::analysis::Analysis;
use serde_json::{Value, json};

use crate::common::{
    DISCLOSURE, STORE, TAMPERING, add_entry, add_manual, bare, eliminate, eliminated, golden,
    manual, orphans, problems, rated, run, status, threat,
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

// -- validation ----------------------------------------------------------------

#[test]
fn the_golden_ir_has_no_manual_threats_and_is_valid() {
    let ir = golden();
    assert_eq!(ir["manual_threats"], json!([]));
    assert!(run(&ir).threats.iter().all(|threat| !threat.manual));
}

#[test]
fn the_manual_threats_key_is_required() {
    let mut ir = golden();
    ir.as_object_mut().unwrap().remove("manual_threats");
    let found = problems(&ir);
    assert_eq!(found.len(), 1);
    assert!(
        found[0].contains("missing field `manual_threats`"),
        "{found:?}"
    );
}

#[test]
fn a_manual_threat_may_target_every_kind_of_element() {
    let mut ir = golden();
    for (id, element) in [
        ("a", "customer"),
        ("b", "f-order"),
        ("orders/c", "orders/api"),
        ("orders/d", "orders/db"),
        ("orders/e", "orders/f-store"),
    ] {
        add_manual(&mut ir, manual(id, element));
    }
    run(&ir);
}

#[test]
fn several_manual_threats_may_target_one_element() {
    let mut ir = golden();
    add_manual(&mut ir, manual("first", "f-order"));
    add_manual(&mut ir, manual("second", "f-order"));
    let analysis = run(&ir);
    threat(&analysis, "first@f-order");
    threat(&analysis, "second@f-order");
}

#[test]
fn problems_of_manual_threats_are_reported() {
    let cases = [
        (
            manual("a b", "f-order"),
            "manual threat 'a b': IDs consist of letters, digits, '.', '_' and '-', and start with a letter or a digit",
        ),
        (
            manual("-a", "f-order"),
            "manual threat '-a': IDs consist of letters, digits, '.', '_' and '-', and start with a letter or a digit",
        ),
        (
            manual("a@b", "f-order"),
            "manual threat 'a@b': IDs consist of letters, digits, '.', '_' and '-', and start with a letter or a digit",
        ),
        (
            manual("STRIDE.T.flow-tampering", "f-order"),
            "manual threat 'STRIDE.T.flow-tampering': a rule has this ID",
        ),
        (
            manual("x", "backend"),
            "manual threat 'x': unknown element 'backend'",
        ),
        // A component isn't an element.
        (
            manual("x", "orders"),
            "manual threat 'x': unknown element 'orders'",
        ),
        (
            {
                let mut threat = manual("x", "f-order");
                threat["title"] = json!(" ");
                threat
            },
            "manual threat 'x': the title is empty",
        ),
        (
            {
                let mut threat = manual("x", "f-order");
                threat["category"] = json!({"type": "str", "value": "tampering"});
                threat
            },
            "manual threat 'x': the category must be an enum value, got str",
        ),
        (
            {
                let mut threat = manual("x", "f-order");
                threat["category"] = json!({"type": "enum", "id": "threatweaver.rules.Stride",
                                            "variant": "NOPE"});
                threat
            },
            "manual threat 'x': the category threatweaver.rules.Stride.NOPE doesn't exist",
        ),
    ];
    for (threat, expected) in cases {
        let mut ir = golden();
        add_manual(&mut ir, threat);
        assert_eq!(problems(&ir), [expected]);
    }
}

#[test]
fn two_manual_threats_with_one_id_are_a_problem_on_any_elements() {
    for other in ["f-order", "customer"] {
        let mut ir = golden();
        add_manual(&mut ir, manual("dup", "f-order"));
        add_manual(&mut ir, manual("dup", other));
        assert_eq!(problems(&ir), ["duplicate manual threat ID 'dup'"]);
    }
}

#[test]
fn all_problems_of_manual_threats_are_collected() {
    let mut ir = golden();
    add_manual(&mut ir, manual("a b", "f-order"));
    add_manual(&mut ir, manual("x", "backend"));
    add_manual(&mut ir, manual("x", "f-order"));
    add_manual(&mut ir, manual("STRIDE.S.external-entity", "customer"));
    assert_eq!(
        problems(&ir),
        [
            "duplicate manual threat ID 'x'",
            "manual threat 'a b': IDs consist of letters, digits, '.', '_' and '-', and start with a letter or a digit",
            "manual threat 'x': unknown element 'backend'",
            "manual threat 'STRIDE.S.external-entity': a rule has this ID",
        ]
    );
}

#[test]
fn the_id_starts_with_the_component_path_of_the_element() {
    let mut ir = golden();
    add_manual(&mut ir, manual("api-risk", "orders/api"));
    add_manual(&mut ir, manual("orders/loose", "f-order"));
    add_manual(&mut ir, manual("other/risk", "orders/db"));
    add_manual(&mut ir, manual("orders/orders/deep", "orders/f-store"));
    assert_eq!(
        problems(&ir),
        [
            "manual threat 'api-risk': the ID must start with 'orders/', the component of \
             its element",
            "manual threat 'orders/loose': the ID must have no component path",
            "manual threat 'other/risk': the ID must start with 'orders/', the component of \
             its element",
            "manual threat 'orders/orders/deep': the ID must start with 'orders/', the \
             component of its element",
        ]
    );
}

#[test]
fn an_id_with_a_component_path_that_is_not_an_id_is_a_problem() {
    let mut ir = golden();
    add_manual(&mut ir, manual("Orders/x", "orders/api"));
    add_manual(&mut ir, manual("orders//x", "orders/api"));
    let found = problems(&ir);
    assert!(
        found.iter().any(|problem| problem.contains("'Orders/x'")),
        "{found:?}"
    );
    assert!(
        found.iter().any(|problem| problem.contains("'orders//x'")),
        "{found:?}"
    );
}

#[test]
fn a_threat_id_with_a_component_path_is_parsed_and_sorted_by_its_element() {
    let mut ir = golden();
    add_manual(&mut ir, manual("orders/zz", "orders/api"));
    let analysis = run(&ir);
    let found = threat(&analysis, "orders/zz@orders/api");
    assert_eq!(found.rule_id, "orders/zz");
    assert_eq!(found.element_id, "orders/api");
    let position = |id: &str| analysis.threats.iter().position(|t| t.id == id).unwrap();
    assert!(position("orders/zz@orders/api") > position("STRIDE.R.no-audit-logging@orders/api"));
}

#[test]
fn a_model_without_rules_may_have_manual_threats() {
    let mut ir = golden();
    ir["rules"] = json!([]);
    ir["assessment"] = json!([]);
    add_manual(&mut ir, manual("only", "f-order"));
    let analysis = run(&ir);
    assert_eq!(
        analysis
            .threats
            .iter()
            .map(|threat| threat.id.as_str())
            .collect::<Vec<_>>(),
        ["only@f-order"]
    );
}

// -- the threats ---------------------------------------------------------------

#[test]
fn a_manual_threat_becomes_a_threat() {
    let mut ir = golden();
    let mut supply_chain = manual("supply-chain", "f-order");
    supply_chain["title"] = json!("Compromised {{ dependency }}");
    supply_chain["description"] = json!("A {% bad update");
    supply_chain["category"] =
        json!({"type": "enum", "id": "threatweaver.rules.Stride", "variant": "TAMPERING"});
    supply_chain["references"] = json!(["CAPEC-538", "CWE-1357"]);
    add_manual(&mut ir, supply_chain);
    let analysis = run(&ir);

    let found = threat(&analysis, "supply-chain@f-order");
    assert!(found.manual);
    assert_eq!(found.rule_id, "supply-chain");
    assert_eq!(found.element_id, "f-order");
    // Plain text: nothing is rendered.
    assert_eq!(found.title, "Compromised {{ dependency }}");
    assert_eq!(found.description, "A {% bad update");
    let category = found.category.as_ref().expect("a category");
    assert_eq!(category.enum_id, "threatweaver.rules.Stride");
    assert_eq!(category.variant, "TAMPERING");
    assert_eq!(found.references, ["CAPEC-538", "CWE-1357"]);
    assert!(!found.undecided);
    // Like a rule's threat, it names the assets the flow carries.
    assert_eq!(found.affected_assets, ["card-data", "order-data"]);
    assert_eq!(
        found.affected_assets,
        threat(&analysis, "STRIDE.T.flow-tampering@f-order").affected_assets
    );
    assert!(!threat(&analysis, "STRIDE.T.flow-tampering@f-order").manual);
}

#[test]
fn a_manual_threat_without_category_has_none_and_keeps_the_assets_of_a_store() {
    let mut ir = golden();
    add_manual(&mut ir, manual("orders/leak", "orders/db"));
    let analysis = run(&ir);
    let found = threat(&analysis, "orders/leak@orders/db");
    assert!(found.category.is_none());
    assert_eq!(found.affected_assets, ["order-data"]);
    // An element without assets has none.
    add_manual(&mut ir, manual("spoof", "customer"));
    assert!(
        threat(&run(&ir), "spoof@customer")
            .affected_assets
            .is_empty()
    );
}

#[test]
fn manual_threats_are_sorted_among_the_others_by_element_and_id() {
    let mut ir = golden();
    // Before and after the rules' IDs on f-order, and on another element.
    add_manual(&mut ir, manual("zz", "f-order"));
    add_manual(&mut ir, manual("AA", "f-order"));
    add_manual(&mut ir, manual("mm", "customer"));
    let analysis = run(&ir);
    let ids: Vec<&str> = analysis
        .threats
        .iter()
        .map(|threat| threat.id.as_str())
        .collect();
    let mut sorted = ids.clone();
    sorted.sort_by_key(|id| {
        let (rule, element) = id.split_once('@').unwrap();
        (element.to_owned(), rule.to_owned())
    });
    assert_eq!(ids, sorted);
    let position = |id: &str| ids.iter().position(|found| *found == id).unwrap();
    assert!(position("AA@f-order") < position("STRIDE.I.unencrypted-confidential-flow@f-order"));
    assert!(position("STRIDE.T.flow-tampering@f-order") < position("zz@f-order"));
    assert!(position("mm@customer") < position("AA@f-order"));
}

#[test]
fn the_order_of_the_ir_doesnt_change_the_result() {
    let mut ir = golden();
    add_manual(&mut ir, manual("zz", "f-order"));
    add_manual(&mut ir, manual("AA", "f-order"));
    add_manual(&mut ir, manual("mm", "customer"));
    let expected = run(&ir).threats_json();
    ir["manual_threats"].as_array_mut().unwrap().reverse();
    ir["rules"].as_array_mut().unwrap().reverse();
    ir["elements"].as_array_mut().unwrap().reverse();
    assert_eq!(run(&ir).threats_json(), expected);
}

#[test]
fn threats_of_rules_keep_their_data_next_to_manual_ones() {
    let mut ir = golden();
    let without = run(&ir).threats_json();
    add_manual(&mut ir, manual("extra", "f-order"));
    let with: Value = serde_json::from_str(&run(&ir).threats_json()).unwrap();
    let mut without: Value = serde_json::from_str(&without).unwrap();
    let kept: Vec<Value> = with
        .as_array()
        .unwrap()
        .iter()
        .filter(|threat| threat["id"] != "extra@f-order")
        .cloned()
        .collect();
    assert_eq!(Value::Array(kept), without.take());
}

#[test]
fn every_kind_of_element_gets_its_manual_threat() {
    let mut ir = golden();
    let targets = [
        ("a", "customer", vec![]),
        ("b", "f-order", vec!["card-data", "order-data"]),
        ("orders/c", "orders/api", vec![]),
        ("orders/d", "orders/db", vec!["order-data"]),
        ("orders/e", "orders/f-store", vec!["order-data"]),
    ];
    for (id, element, _) in &targets {
        add_manual(&mut ir, manual(id, element));
    }
    let analysis = run(&ir);
    for (id, element, assets) in targets {
        let found = threat(&analysis, &format!("{id}@{element}"));
        assert!(found.manual, "{id}");
        assert_eq!(found.element_id, element);
        assert_eq!(found.affected_assets, assets, "{id}");
    }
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
