//! Manual threats against the golden IR of the M0 web shop: validation and the
//! threats they produce.

use _core::analysis::{Analysis, analyze};
use serde_json::{Value, json};

fn golden() -> Value {
    serde_json::from_str(include_str!("data/m0_web_shop.ir.json")).expect("the golden file is JSON")
}

fn run(ir: &Value) -> Analysis {
    analyze(&ir.to_string()).unwrap_or_else(|problems| panic!("problems: {problems:#?}"))
}

fn problems(ir: &Value) -> Vec<String> {
    analyze(&ir.to_string()).expect_err("the IR should be invalid")
}

fn manual(id: &str, element: &str) -> Value {
    json!({"id": id, "element": element, "title": format!("Title of {id}"),
           "description": "", "category": null, "references": []})
}

fn add(ir: &mut Value, threat: Value) {
    ir["manual_threats"].as_array_mut().unwrap().push(threat);
}

fn threat<'a>(analysis: &'a Analysis, id: &str) -> &'a _core::threat::Threat {
    analysis
        .threats
        .iter()
        .find(|threat| threat.id == id)
        .unwrap_or_else(|| panic!("no threat {id}"))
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
        add(&mut ir, manual(id, element));
    }
    run(&ir);
}

#[test]
fn several_manual_threats_may_target_one_element() {
    let mut ir = golden();
    add(&mut ir, manual("first", "f-order"));
    add(&mut ir, manual("second", "f-order"));
    let analysis = run(&ir);
    threat(&analysis, "first@f-order");
    threat(&analysis, "second@f-order");
}

#[test]
fn problems_of_manual_threats_are_reported() {
    let cases = [
        (
            manual("a b", "f-order"),
            "manual threat 'a b': IDs consist of letters, digits, '.', '_' and '-'",
        ),
        (
            manual("-a", "f-order"),
            "manual threat '-a': IDs consist of letters, digits, '.', '_' and '-'",
        ),
        (
            manual("a@b", "f-order"),
            "manual threat 'a@b': IDs consist of letters, digits, '.', '_' and '-'",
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
        add(&mut ir, threat);
        assert_eq!(problems(&ir), [expected]);
    }
}

#[test]
fn two_manual_threats_with_one_id_are_a_problem_on_any_elements() {
    for other in ["f-order", "customer"] {
        let mut ir = golden();
        add(&mut ir, manual("dup", "f-order"));
        add(&mut ir, manual("dup", other));
        assert_eq!(problems(&ir), ["duplicate manual threat ID 'dup'"]);
    }
}

#[test]
fn all_problems_of_manual_threats_are_collected() {
    let mut ir = golden();
    add(&mut ir, manual("a b", "f-order"));
    add(&mut ir, manual("x", "backend"));
    add(&mut ir, manual("x", "f-order"));
    add(&mut ir, manual("STRIDE.S.external-entity", "customer"));
    assert_eq!(
        problems(&ir),
        [
            "duplicate manual threat ID 'x'",
            "manual threat 'a b': IDs consist of letters, digits, '.', '_' and '-'",
            "manual threat 'x': unknown element 'backend'",
            "manual threat 'STRIDE.S.external-entity': a rule has this ID",
        ]
    );
}

#[test]
fn the_id_starts_with_the_component_path_of_the_element() {
    let mut ir = golden();
    add(&mut ir, manual("api-risk", "orders/api"));
    add(&mut ir, manual("orders/loose", "f-order"));
    add(&mut ir, manual("other/risk", "orders/db"));
    add(&mut ir, manual("orders/orders/deep", "orders/f-store"));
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
    add(&mut ir, manual("Orders/x", "orders/api"));
    add(&mut ir, manual("orders//x", "orders/api"));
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
    add(&mut ir, manual("orders/zz", "orders/api"));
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
    add(&mut ir, manual("only", "f-order"));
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
    add(&mut ir, supply_chain);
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
    add(&mut ir, manual("orders/leak", "orders/db"));
    let analysis = run(&ir);
    let found = threat(&analysis, "orders/leak@orders/db");
    assert!(found.category.is_none());
    assert_eq!(found.affected_assets, ["order-data"]);
    // An element without assets has none.
    add(&mut ir, manual("spoof", "customer"));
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
    add(&mut ir, manual("zz", "f-order"));
    add(&mut ir, manual("AA", "f-order"));
    add(&mut ir, manual("mm", "customer"));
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
    add(&mut ir, manual("zz", "f-order"));
    add(&mut ir, manual("AA", "f-order"));
    add(&mut ir, manual("mm", "customer"));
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
    add(&mut ir, manual("extra", "f-order"));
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
        add(&mut ir, manual(id, element));
    }
    let analysis = run(&ir);
    for (id, element, assets) in targets {
        let found = threat(&analysis, &format!("{id}@{element}"));
        assert!(found.manual, "{id}");
        assert_eq!(found.element_id, element);
        assert_eq!(found.affected_assets, assets, "{id}");
    }
}
