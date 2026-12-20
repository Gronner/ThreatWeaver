//! The assessment against the golden IR of the M0 web shop: the expected
//! statuses and every variation of `docs/milestones/m0/example-model.md`.

use _core::analysis::{Analysis, analyze};
use serde_json::{Value, json};

const SPOOFING: &str = "STRIDE.S.external-entity@customer";
const DISCLOSURE: &str = "STRIDE.I.unencrypted-confidential-flow@f-order";
const TAMPERING: &str = "STRIDE.T.flow-tampering@f-order";
const REPUDIATION: &str = "STRIDE.R.no-audit-logging@orders/api";
const STORE: &str = "STRIDE.T.flow-tampering@orders/f-store";
const LEVEL: &str = "threatweaver.rating.RiskLevel";

fn golden() -> Value {
    serde_json::from_str(include_str!("data/m0_web_shop.ir.json")).expect("the golden file is JSON")
}

fn run(ir: &Value) -> Analysis {
    analyze(&ir.to_string()).unwrap_or_else(|problems| panic!("problems: {problems:#?}"))
}

fn problems(ir: &Value) -> Vec<String> {
    analyze(&ir.to_string()).expect_err("the IR should be invalid")
}

fn element<'a>(ir: &'a mut Value, id: &str) -> &'a mut Value {
    ir["elements"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|element| element["id"] == id)
        .unwrap_or_else(|| panic!("no element {id}"))
}

fn entry<'a>(ir: &'a mut Value, threat: &str) -> &'a mut Value {
    ir["assessment"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["threat"] == threat)
        .unwrap_or_else(|| panic!("no entry {threat}"))
}

fn remove_entry(ir: &mut Value, threat: &str) {
    ir["assessment"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["threat"] != threat);
}

fn bare(threat: &str) -> Value {
    json!({"threat": threat, "triage": null, "rating": null, "treatment": null,
           "verification": null})
}

fn add(ir: &mut Value, entry: Value) {
    ir["assessment"].as_array_mut().unwrap().push(entry);
}

fn level(variant: &str, rationale: Option<&str>) -> Value {
    json!({"value": {"type": "enum", "id": LEVEL, "variant": variant},
           "rationale": rationale})
}

fn rating(variant: &str) -> Value {
    json!({"factors": {"level": level(variant, None)}})
}

fn rated(threat: &str, variant: &str) -> Value {
    let mut entry = bare(threat);
    entry["rating"] = rating(variant);
    entry
}

fn accept() -> Value {
    json!({"kind": "accept", "assumptions": [], "rationale": "Accepted.", "references": []})
}

fn eliminate() -> Value {
    json!({"kind": "eliminate", "assumptions": [], "rationale": "Orders go over TLS.",
           "change_reference": "ADR-12", "residual": null, "references": []})
}

fn threat_json(analysis: &Analysis, id: &str) -> Value {
    let threats: Vec<Value> = serde_json::from_str(&analysis.threats_json()).unwrap();
    threats
        .into_iter()
        .find(|threat| threat["id"] == id)
        .unwrap_or_else(|| panic!("no threat {id}"))
}

fn status(analysis: &Analysis, id: &str) -> String {
    threat_json(analysis, id)["status"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn orphans(analysis: &Analysis) -> Vec<Value> {
    serde_json::from_str(&analysis.orphans_json()).unwrap()
}

fn eliminated(analysis: &Analysis) -> Vec<Value> {
    serde_json::from_str(&analysis.eliminated_json()).unwrap()
}

fn control_states(analysis: &Analysis, id: &str) -> Vec<(String, String)> {
    threat_json(analysis, id)["controls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|control| {
            (
                control["id"].as_str().unwrap().to_owned(),
                control["state"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

// -- the example --------------------------------------------------------------

#[test]
fn the_example_gives_the_expected_statuses_and_order() {
    let analysis = run(&golden());
    let statuses: Vec<(&str, String)> = analysis
        .threats
        .iter()
        .map(|threat| {
            (
                threat.id.as_str(),
                format!("{:?}", threat.assessment.status),
            )
        })
        .collect();
    assert_eq!(
        statuses,
        [
            (SPOOFING, "Triaged".to_owned()),
            (DISCLOSURE, "Rated".to_owned()),
            (TAMPERING, "Verified".to_owned()),
            (REPUDIATION, "Identified".to_owned()),
        ]
    );
    assert!(eliminated(&analysis).is_empty());
}

#[test]
fn the_mitigation_has_a_computed_residual_and_keeps_its_verification() {
    let analysis = run(&golden());
    let threat = threat_json(&analysis, TAMPERING);
    assert_eq!(threat["rating"]["level"]["variant"], "HIGH");
    assert_eq!(threat["rating"]["level"]["weight"], 3);
    assert_eq!(threat["rating"]["level"]["scale"], LEVEL);
    assert_eq!(
        threat["rating"]["factors"][0],
        json!({"name": "level", "scale": LEVEL, "variant": "HIGH", "weight": 3,
               "rationale": "Orders cross the internet unencrypted.", "changed": false})
    );
    assert_eq!(
        threat["residual"]["factors"][0],
        json!({"name": "level", "scale": LEVEL, "variant": "LOW", "weight": 1,
               "rationale": "Changing an order needs the signing key.", "changed": true})
    );
    assert_eq!(threat["residual"]["level"]["variant"], "LOW");
    assert_eq!(
        threat["verification"],
        json!({"evidence": ["TEST-117"], "date": "2027-01-15", "by": "QA"})
    );
    assert_eq!(threat["treatment"]["kind"], "mitigate");
    assert_eq!(threat["treatment"]["controls"][0]["id"], "order-signing");
    assert_eq!(threat["treatment"]["controls"][0]["state"], "implemented");
    assert_eq!(threat["triage"], Value::Null);
}

#[test]
fn a_verified_mitigation_makes_its_control_implemented_on_every_threat_of_the_element() {
    let analysis = run(&golden());
    let implemented = vec![("order-signing".to_owned(), "implemented".to_owned())];
    assert_eq!(control_states(&analysis, TAMPERING), implemented);
    // A control on the element doesn't treat the other threat (ADR-0010).
    assert_eq!(control_states(&analysis, DISCLOSURE), implemented);
    assert_eq!(status(&analysis, DISCLOSURE), "rated");
    assert!(control_states(&analysis, REPUDIATION).is_empty());
}

#[test]
fn the_triage_and_the_rating_are_in_the_result() {
    let analysis = run(&golden());
    let spoofing = threat_json(&analysis, SPOOFING);
    assert_eq!(
        spoofing["triage"],
        json!({"kind": "not_applicable",
               "justification": "The shop has no customer accounts. Posing as a customer gains nothing."})
    );
    assert_eq!(spoofing["rating"], Value::Null);
    assert_eq!(spoofing["residual"], Value::Null);
    let identified = threat_json(&analysis, REPUDIATION);
    for key in ["triage", "rating", "treatment", "residual", "verification"] {
        assert_eq!(identified[key], Value::Null, "{key}");
    }
}

#[test]
fn the_expected_orphan() {
    let analysis = run(&golden());
    assert_eq!(
        orphans(&analysis),
        [json!({
            "threat_id": STORE,
            "reason": "no_match",
            "message": "the condition of rule 'STRIDE.T.flow-tampering' is false for \
                        'orders/f-store'",
            "suggestions": [],
        })]
    );
}

#[test]
fn without_an_assessment_everything_is_identified() {
    let mut ir = golden();
    ir["assessment"] = json!([]);
    let analysis = run(&ir);
    assert_eq!(analysis.threats.len(), 4);
    for threat in &analysis.threats {
        assert_eq!(status(&analysis, &threat.id), "identified");
    }
    assert!(orphans(&analysis).is_empty());
    assert!(eliminated(&analysis).is_empty());
    // Without an assessment every control is implemented.
    assert_eq!(
        control_states(&analysis, TAMPERING),
        [("order-signing".to_owned(), "implemented".to_owned())]
    );
}

#[test]
fn the_order_of_the_entries_does_not_change_the_result() {
    let expected = run(&golden());
    let mut ir = golden();
    ir["assessment"].as_array_mut().unwrap().reverse();
    ir["elements"].as_array_mut().unwrap().reverse();
    ir["controls"].as_array_mut().unwrap().reverse();
    let shuffled = run(&ir);
    assert_eq!(shuffled.threats_json(), expected.threats_json());
    assert_eq!(shuffled.orphans_json(), expected.orphans_json());
    assert_eq!(shuffled.eliminated_json(), expected.eliminated_json());
    for _ in 0..20 {
        assert_eq!(run(&golden()).threats_json(), expected.threats_json());
    }
}

// -- variations ---------------------------------------------------------------

#[test]
fn a_renamed_element_orphans_its_entry_with_a_suggestion() {
    let text = golden().to_string().replace("orders/api", "orders/web");
    let mut ir: Value = serde_json::from_str(&text).unwrap();
    add(&mut ir, rated(REPUDIATION, "MEDIUM"));
    let analysis = run(&ir);
    // Orphans are sorted by element ID, then rule ID.
    assert_eq!(
        orphans(&analysis),
        [
            json!({"threat_id": REPUDIATION, "reason": "unknown_element",
                   "message": "there is no element 'orders/api'",
                   "suggestions": ["STRIDE.R.no-audit-logging@orders/web"]}),
            json!({"threat_id": STORE, "reason": "no_match",
                   "message": "the condition of rule 'STRIDE.T.flow-tampering' is false for \
                               'orders/f-store'",
                   "suggestions": []}),
        ]
    );
    assert_eq!(
        status(&analysis, "STRIDE.R.no-audit-logging@orders/web"),
        "identified"
    );
}

#[test]
fn a_typo_in_the_element_suggests_the_threat_of_the_same_rule() {
    let mut ir = golden();
    add(&mut ir, rated("STRIDE.T.flow-tampering@f-ordr", "LOW"));
    let found = orphans(&run(&ir));
    assert_eq!(found.len(), 2);
    assert_eq!(
        found[0],
        json!({"threat_id": "STRIDE.T.flow-tampering@f-ordr", "reason": "unknown_element",
               "message": "there is no element 'f-ordr'",
               "suggestions": [TAMPERING]})
    );
}

#[test]
fn a_typo_in_the_rule_suggests_the_threats_of_the_same_element_nearest_first() {
    let mut ir = golden();
    add(&mut ir, rated("STRIDE.T.flow-tamper@f-order", "LOW"));
    let found = orphans(&run(&ir));
    assert_eq!(
        found[0],
        json!({"threat_id": "STRIDE.T.flow-tamper@f-order", "reason": "unknown_rule",
               "message": "there is no rule or manual threat 'STRIDE.T.flow-tamper'",
               "suggestions": [TAMPERING, DISCLOSURE]})
    );
}

#[test]
fn both_ids_unknown_is_an_unknown_element_that_names_both() {
    let mut ir = golden();
    add(&mut ir, rated("nope@nowhere", "LOW"));
    let found = orphans(&run(&ir));
    let orphan = found
        .iter()
        .find(|orphan| orphan["threat_id"] == "nope@nowhere")
        .unwrap();
    assert_eq!(orphan["reason"], "unknown_element");
    assert_eq!(
        orphan["message"],
        "there is no element 'nowhere' and no rule or manual threat 'nope'"
    );
    assert_eq!(orphan["suggestions"], json!([]));
}

#[test]
fn a_rule_on_the_wrong_type_is_no_match_without_suggestions() {
    let mut ir = golden();
    add(&mut ir, rated("STRIDE.T.flow-tampering@orders/db", "LOW"));
    let found = orphans(&run(&ir));
    let orphan = found
        .iter()
        .find(|orphan| orphan["threat_id"] == "STRIDE.T.flow-tampering@orders/db")
        .unwrap();
    assert_eq!(orphan["reason"], "no_match");
    assert_eq!(
        orphan["message"],
        "rule 'STRIDE.T.flow-tampering' targets Flow, but 'orders/db' is a DataStore"
    );
    assert_eq!(orphan["suggestions"], json!([]));
}

#[test]
fn an_unverified_mitigation_makes_the_control_planned() {
    let mut ir = golden();
    entry(&mut ir, TAMPERING)["verification"] = Value::Null;
    let analysis = run(&ir);
    assert_eq!(status(&analysis, TAMPERING), "treated");
    let planned = vec![("order-signing".to_owned(), "planned".to_owned())];
    assert_eq!(control_states(&analysis, TAMPERING), planned);
    assert_eq!(control_states(&analysis, DISCLOSURE), planned);
    assert_eq!(
        threat_json(&analysis, TAMPERING)["treatment"]["controls"][0]["state"],
        "planned"
    );
}

#[test]
fn a_duplicate_of_a_misspelled_target_is_orphaned_and_the_threat_stays_identified() {
    let mut ir = golden();
    let target = "STRIDE.T.flow-tampering@f-ordr";
    let duplicate = entry(&mut ir, DISCLOSURE);
    duplicate["rating"] = Value::Null;
    duplicate["triage"] = json!({"kind": "duplicate", "of": target, "justification": "Same."});
    let analysis = run(&ir);
    assert_eq!(status(&analysis, DISCLOSURE), "identified");
    assert_eq!(threat_json(&analysis, DISCLOSURE)["triage"], Value::Null);
    let found = orphans(&analysis);
    assert_eq!(
        found[0],
        json!({"threat_id": DISCLOSURE, "reason": "unknown_duplicate_target",
               "message": "duplicate of 'STRIDE.T.flow-tampering@f-ordr', which is not a \
                           threat of the model: there is no element 'f-ordr'",
               "suggestions": [TAMPERING]})
    );
}

#[test]
fn a_duplicate_of_the_right_target_is_triaged() {
    let mut ir = golden();
    let duplicate = entry(&mut ir, DISCLOSURE);
    duplicate["rating"] = Value::Null;
    duplicate["triage"] = json!({"kind": "duplicate", "of": TAMPERING, "justification": "Same."});
    let analysis = run(&ir);
    assert_eq!(status(&analysis, DISCLOSURE), "triaged");
    assert_eq!(
        threat_json(&analysis, DISCLOSURE)["triage"],
        json!({"kind": "duplicate", "of": TAMPERING, "justification": "Same."})
    );
    assert_eq!(orphans(&analysis).len(), 1); // only the f-store entry
}

#[test]
fn an_accepted_risk_is_treated_with_the_rating_as_residual() {
    let mut ir = golden();
    let mut accepted = rated(REPUDIATION, "MEDIUM");
    accepted["treatment"] = accept();
    add(&mut ir, accepted);
    let analysis = run(&ir);
    assert_eq!(status(&analysis, REPUDIATION), "treated");
    let threat = threat_json(&analysis, REPUDIATION);
    assert_eq!(threat["residual"], threat["rating"]);
    assert_eq!(threat["residual"]["level"]["variant"], "MEDIUM");
    assert_eq!(threat["residual"]["factors"][0]["changed"], false);
    // Accept can't be verified.
    entry(&mut ir, REPUDIATION)["verification"] =
        json!({"evidence": ["TEST-1"], "date": null, "by": null});
    assert_eq!(
        problems(&ir),
        [format!(
            "assessment entry '{REPUDIATION}': 'accept' can't be verified, there is nothing to \
             implement"
        )]
    );
}

#[test]
fn an_elimination_of_a_present_threat_is_treated_with_the_lowest_level() {
    let mut ir = golden();
    entry(&mut ir, DISCLOSURE)["treatment"] = eliminate();
    let analysis = run(&ir);
    assert_eq!(status(&analysis, DISCLOSURE), "treated");
    let threat = threat_json(&analysis, DISCLOSURE);
    assert_eq!(threat["residual"]["level"]["variant"], "NONE");
    // The cause is gone: nothing is left to rate, whatever the scheme.
    assert_eq!(threat["residual"]["factors"], json!([]));
    assert_eq!(threat["residual"]["value"], Value::Null);
    assert_eq!(threat["treatment"]["change_reference"], "ADR-12");
    assert!(eliminated(&analysis).is_empty());
}

#[test]
fn an_elimination_survives_its_threat_and_other_entries_do_not() {
    let mut ir = golden();
    entry(&mut ir, DISCLOSURE)["treatment"] = eliminate();
    let props = &mut element(&mut ir, "f-order")["props"];
    props["encrypted"] = json!({"type": "bool", "value": true});
    let analysis = run(&ir);
    let ids: Vec<&str> = analysis
        .threats
        .iter()
        .map(|threat| threat.id.as_str())
        .collect();
    assert_eq!(ids, [SPOOFING, REPUDIATION]);
    let found = eliminated(&analysis);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["id"], DISCLOSURE);
    assert_eq!(
        found[0]["rule_id"],
        "STRIDE.I.unencrypted-confidential-flow"
    );
    assert_eq!(found[0]["element_id"], "f-order");
    assert_eq!(found[0]["treatment"]["change_reference"], "ADR-12");
    assert_eq!(found[0]["residual"]["level"]["variant"], "NONE");
    assert_eq!(found[0]["rating"]["level"]["variant"], "HIGH");
    // The verified mitigation loses its threat, so it is orphaned.
    let found = orphans(&analysis);
    assert_eq!(
        found[0],
        json!({"threat_id": TAMPERING, "reason": "no_match",
               "message": "the condition of rule 'STRIDE.T.flow-tampering' is false for 'f-order'",
               "suggestions": []})
    );
    assert_eq!(analysis.threats.len(), 2);
}

#[test]
fn an_elimination_without_a_rating_has_the_lowest_level_as_residual() {
    let mut ir = golden();
    let mut gone = bare("STRIDE.I.unencrypted-flow@f-debug-port");
    gone["treatment"] = eliminate();
    add(&mut ir, gone);
    let found = eliminated(&run(&ir));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["rating"], Value::Null);
    assert_eq!(found[0]["residual"]["level"]["variant"], "NONE");
    assert_eq!(found[0]["residual"]["factors"], json!([]));
}

#[test]
fn an_unset_value_keeps_the_threat_undecided_and_assessed() {
    let mut ir = golden();
    element(&mut ir, "f-confirm")["props"]
        .as_object_mut()
        .unwrap()
        .remove("encrypted");
    let confirm = "STRIDE.T.flow-tampering@f-confirm";
    add(&mut ir, rated(confirm, "LOW"));
    let analysis = run(&ir);
    assert_eq!(status(&analysis, confirm), "rated");
    assert_eq!(threat_json(&analysis, confirm)["undecided"], true);
    // With the value back, the threat is gone and the entry is orphaned.
    element(&mut ir, "f-confirm")["props"]["encrypted"] = json!({"type": "bool", "value": true});
    let found = orphans(&run(&ir));
    let orphan = found
        .iter()
        .find(|orphan| orphan["threat_id"] == confirm)
        .unwrap();
    assert_eq!(orphan["reason"], "no_match");
}

#[test]
fn a_duplicate_of_a_duplicate_is_a_problem_only_when_everything_else_is_valid() {
    let duplicate = |of: &str| {
        let mut entry = bare("");
        entry["triage"] = json!({"kind": "duplicate", "of": of, "justification": "Same."});
        entry
    };
    let mut ir = golden();
    remove_entry(&mut ir, DISCLOSURE);
    let mut chain = duplicate(TAMPERING);
    chain["threat"] = json!(DISCLOSURE);
    add(&mut ir, chain);
    let mut next = duplicate(REPUDIATION);
    next["threat"] = json!(TAMPERING);
    next["triage"]["of"] = json!(REPUDIATION);
    // `TAMPERING` has a rating and a treatment, so make it a plain duplicate.
    remove_entry(&mut ir, TAMPERING);
    add(&mut ir, next);
    assert_eq!(
        problems(&ir),
        [format!(
            "assessment entry '{DISCLOSURE}': duplicate of '{TAMPERING}', which is itself a \
             duplicate of '{REPUDIATION}'"
        )]
    );
    // Another problem comes first and hides the check on the threats.
    entry(&mut ir, SPOOFING)["triage"]["justification"] = json!("");
    assert_eq!(
        problems(&ir),
        [format!(
            "assessment entry '{SPOOFING}': the justification is empty"
        )]
    );
    // A duplicate whose target isn't generated is orphaned, not chained.
    let mut ir = golden();
    entry(&mut ir, DISCLOSURE)["rating"] = Value::Null;
    entry(&mut ir, DISCLOSURE)["triage"] = json!({"kind": "duplicate", "of": "STRIDE.T.flow-tampering@orders/f-store", "justification": "Same."});
    entry(&mut ir, SPOOFING)["triage"] =
        json!({"kind": "duplicate", "of": DISCLOSURE, "justification": "Same."});
    let analysis = run(&ir);
    assert_eq!(status(&analysis, SPOOFING), "triaged");
    assert_eq!(status(&analysis, DISCLOSURE), "identified");
}

// -- status of every valid entry shape ------------------------------------------

fn with(mut entry: Value, key: &str, value: Value) -> Value {
    entry[key] = value;
    entry
}

fn verification() -> Value {
    json!({"evidence": ["TEST-1"], "date": null, "by": null})
}

fn mitigate() -> Value {
    json!({"kind": "mitigate", "assumptions": [], "rationale": "Done.", "controls": [], "references": [],
           "residual": {"factors": {"level": level("LOW", None)}}})
}

fn transfer(residual: Value) -> Value {
    json!({"kind": "transfer", "assumptions": [], "rationale": "Insured.", "residual": residual, "references": []})
}

#[test]
fn the_status_follows_the_entry_when_the_threat_is_generated() {
    let triage = json!({"kind": "not_applicable", "justification": "No."});
    let duplicate = json!({"kind": "duplicate", "of": TAMPERING, "justification": "Same."});
    let bad_duplicate =
        json!({"kind": "duplicate", "of": "nope@nowhere", "justification": "Same."});
    let rated = rated(REPUDIATION, "HIGH");
    let treated = |treatment: Value| with(rated.clone(), "treatment", treatment);
    let verified = |entry: Value| with(entry, "verification", verification());
    let eliminated_without_rating = with(bare(REPUDIATION), "treatment", eliminate());
    // (entry, status if the threat is generated, orphaned if it isn't, eliminated if it isn't)
    let rows: Vec<(Value, &str, bool)> = vec![
        (with(bare(REPUDIATION), "triage", triage), "triaged", false),
        (
            with(bare(REPUDIATION), "triage", duplicate),
            "triaged",
            false,
        ),
        (
            with(bare(REPUDIATION), "triage", bad_duplicate),
            "identified",
            false,
        ),
        (rated.clone(), "rated", false),
        (treated(accept()), "treated", false),
        (treated(mitigate()), "treated", false),
        (verified(treated(mitigate())), "verified", false),
        (treated(transfer(Value::Null)), "treated", false),
        (
            verified(treated(transfer(rating("LOW")))),
            "verified",
            false,
        ),
        (treated(eliminate()), "treated", true),
        (verified(treated(eliminate())), "verified", true),
        (eliminated_without_rating.clone(), "treated", true),
        (verified(eliminated_without_rating), "verified", true),
    ];
    for (shape, expected, eliminates) in rows {
        // The threat is generated: the entry decides the status.
        let mut ir = golden();
        add(&mut ir, shape.clone());
        let analysis = run(&ir);
        assert_eq!(status(&analysis, REPUDIATION), expected, "{shape}");
        // The threat is not generated: an elimination is eliminated, all else is an orphan.
        let mut ir = golden();
        let gone = "STRIDE.R.no-audit-logging@gone";
        add(&mut ir, with(shape.clone(), "threat", json!(gone)));
        let analysis = run(&ir);
        let is_eliminated = eliminated(&analysis)
            .iter()
            .any(|threat| threat["id"] == gone);
        let is_orphan = orphans(&analysis)
            .iter()
            .any(|orphan| orphan["threat_id"] == gone);
        assert_eq!(
            (is_eliminated, is_orphan),
            (eliminates, !eliminates),
            "{shape}"
        );
    }
}

#[test]
fn a_transfer_without_a_residual_keeps_the_rating() {
    let mut ir = golden();
    add(
        &mut ir,
        with(
            rated(REPUDIATION, "HIGH"),
            "treatment",
            transfer(Value::Null),
        ),
    );
    let threat = threat_json(&run(&ir), REPUDIATION);
    assert_eq!(threat["residual"], threat["rating"]);
    let mut ir = golden();
    add(
        &mut ir,
        with(
            rated(REPUDIATION, "HIGH"),
            "treatment",
            transfer(rating("MEDIUM")),
        ),
    );
    let threat = threat_json(&run(&ir), REPUDIATION);
    assert_eq!(threat["residual"]["level"]["variant"], "MEDIUM");
    assert_eq!(threat["residual"]["factors"][0]["changed"], true);
}

// -- control states ------------------------------------------------------------

fn attach_control(ir: &mut Value, element_id: &str, id: &str) {
    if !ir["controls"]
        .as_array()
        .unwrap()
        .iter()
        .any(|control| control["id"] == id)
    {
        ir["controls"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": id, "name": id, "description": ""}));
    }
    element(ir, element_id)["controls"]
        .as_array_mut()
        .unwrap()
        .push(json!(id));
}

#[test]
fn one_verified_mitigation_is_enough_to_implement_a_control() {
    let mut ir = golden();
    // A second, unverified mitigation of the same control.
    let mut second = with(rated(REPUDIATION, "HIGH"), "treatment", mitigate());
    second["treatment"]["controls"] = json!(["order-signing"]);
    add(&mut ir, second);
    let state = |ir: &Value| control_states(&run(ir), TAMPERING)[0].1.clone();
    assert_eq!(state(&ir), "implemented");
    // Both unverified: planned.
    entry(&mut ir, TAMPERING)["verification"] = Value::Null;
    assert_eq!(state(&ir), "planned");
    // Only the other one is verified.
    entry(&mut ir, REPUDIATION)["verification"] = verification();
    assert_eq!(state(&ir), "implemented");
}

#[test]
fn a_control_may_come_from_another_element() {
    let mut ir = golden();
    attach_control(&mut ir, "orders/api", "input-validation");
    entry(&mut ir, TAMPERING)["treatment"]["controls"] =
        json!(["input-validation", "order-signing"]);
    entry(&mut ir, TAMPERING)["verification"] = Value::Null;
    let analysis = run(&ir);
    // The threat view lists the controls of its own element ...
    assert_eq!(
        control_states(&analysis, TAMPERING),
        [("order-signing".to_owned(), "planned".to_owned())]
    );
    assert_eq!(
        control_states(&analysis, REPUDIATION),
        [("input-validation".to_owned(), "planned".to_owned())]
    );
    // ... and the treatment view the controls it references, wherever they are.
    let treatment = &threat_json(&analysis, TAMPERING)["treatment"];
    let referenced: Vec<&str> = treatment["controls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|control| control["id"].as_str().unwrap())
        .collect();
    assert_eq!(referenced, ["input-validation", "order-signing"]);
}

#[test]
fn an_orphaned_mitigation_does_not_make_a_control_planned() {
    let mut ir = golden();
    attach_control(&mut ir, "orders/api", "order-signing");
    entry(&mut ir, TAMPERING)["verification"] = Value::Null;
    assert_eq!(
        control_states(&run(&ir), REPUDIATION),
        [("order-signing".to_owned(), "planned".to_owned())]
    );
    // The flow is encrypted, so the mitigated threat is gone and its entry is orphaned.
    element(&mut ir, "f-order")["props"]["encrypted"] = json!({"type": "bool", "value": true});
    assert_eq!(
        control_states(&run(&ir), REPUDIATION),
        [("order-signing".to_owned(), "implemented".to_owned())]
    );
}

#[test]
fn a_mitigation_may_come_without_controls() {
    let mut ir = golden();
    entry(&mut ir, TAMPERING)["treatment"]["controls"] = json!([]);
    let analysis = run(&ir);
    assert_eq!(status(&analysis, TAMPERING), "verified");
    assert_eq!(
        threat_json(&analysis, TAMPERING)["treatment"]["controls"],
        json!([])
    );
}
