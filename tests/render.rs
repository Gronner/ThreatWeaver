//! Titles and descriptions of rules, against the golden IR of the M0 web shop.

use _core::analysis::analyze;
use serde_json::{Value, json};

const DISCLOSURE: &str = "STRIDE.I.unencrypted-confidential-flow";
const TAMPERING: &str = "STRIDE.T.flow-tampering";
const REPUDIATION: &str = "STRIDE.R.no-audit-logging";

fn golden() -> Value {
    serde_json::from_str(include_str!("data/m0_web_shop.ir.json")).expect("the golden file is JSON")
}

fn rule<'a>(ir: &'a mut Value, id: &str) -> &'a mut Value {
    ir["rules"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|rule| rule["id"] == id)
        .unwrap_or_else(|| panic!("no rule {id}"))
}

/// The title and description of a threat, in the order of the IR.
fn texts(ir: &Value, threat: &str) -> (String, String) {
    let analysis = analyze(&ir.to_string()).unwrap_or_else(|problems| panic!("{problems:#?}"));
    let threats: Vec<Value> = serde_json::from_str(&analysis.threats_json()).unwrap();
    let found = threats
        .iter()
        .find(|candidate| candidate["id"] == threat)
        .unwrap_or_else(|| panic!("no threat {threat}"));
    (
        found["title"].as_str().unwrap().to_owned(),
        found["description"].as_str().unwrap().to_owned(),
    )
}

fn set(ir: &mut Value, rule_id: &str, title: &str, description: &str) {
    let rule = rule(ir, rule_id);
    rule["title"] = json!(title);
    rule["description"] = json!(description);
}

fn problems(ir: &Value) -> Vec<String> {
    analyze(&ir.to_string()).expect_err("the IR should be invalid")
}

#[test]
fn the_golden_rules_are_rendered() {
    let ir = golden();
    assert_eq!(
        texts(&ir, "STRIDE.S.external-entity@customer"),
        (
            "Customer can be spoofed".to_owned(),
            "An attacker may pose as Customer.".to_owned()
        )
    );
    let (title, description) = texts(&ir, &format!("{DISCLOSURE}@f-order"));
    assert!(title.starts_with("Confidential data sent unencrypted over "));
    assert!(!title.contains("{{"));
    assert!(description.ends_with(" is sent unencrypted."));
    assert!(description.contains("Card data"));
    assert!(!description.contains("{{"));
    assert_eq!(texts(&ir, &format!("{REPUDIATION}@orders/api")).1, "");
}

#[test]
fn a_plain_string_is_kept() {
    let mut ir = golden();
    set(
        &mut ir,
        TAMPERING,
        "Tampering.",
        "Not a template: { } and % too.",
    );
    assert_eq!(
        texts(&ir, &format!("{TAMPERING}@f-order")),
        (
            "Tampering.".to_owned(),
            "Not a template: { } and % too.".to_owned()
        )
    );
}

#[test]
fn flows_expose_their_endpoints_and_data() {
    let mut ir = golden();
    set(
        &mut ir,
        TAMPERING,
        "{{ source.name }} -> {{ destination.name }}",
        "{{ target.source.id }}/{{ target.destination.id }}: {% for asset in data %}{{ asset.id }};{% endfor %}",
    );
    let (title, description) = texts(&ir, &format!("{TAMPERING}@f-order"));
    assert_eq!(title, "Customer -> Orders API");
    assert_eq!(description, "customer/orders/api: card-data;order-data;");
}

#[test]
fn properties_render_as_their_natural_form() {
    let mut ir = golden();
    set(
        &mut ir,
        TAMPERING,
        "encrypted={{ target.props.encrypted }}",
        "{{ target.id }} in {{ target.boundary }}, component {{ target.component }}",
    );
    let (title, description) = texts(&ir, &format!("{TAMPERING}@f-order"));
    assert_eq!(title, "encrypted=False");
    assert_eq!(description, "f-order in None, component None");
}

#[test]
fn an_enum_renders_as_its_variant() {
    let mut ir = golden();
    set(
        &mut ir,
        DISCLOSURE,
        "{{ data[0].props.confidentiality }}",
        "{{ data | map(attribute='props') | map(attribute='confidentiality') | join(',') }}",
    );
    assert_eq!(
        texts(&ir, &format!("{DISCLOSURE}@f-order")),
        ("HIGH".to_owned(), "HIGH,MEDIUM".to_owned())
    );
}

#[test]
fn an_unset_property_renders_as_none_and_does_not_fail() {
    let mut ir = golden();
    let flow = ir["elements"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|element| element["id"] == "f-order")
        .unwrap();
    flow["props"].as_object_mut().unwrap().remove("encrypted");
    set(&mut ir, TAMPERING, "{{ target.props.encrypted }}", "");
    assert_eq!(texts(&ir, &format!("{TAMPERING}@f-order")).0, "None");
}

#[test]
fn controls_are_listed_by_id() {
    let mut ir = golden();
    set(
        &mut ir,
        TAMPERING,
        "{{ controls | map(attribute='id') | join(',') }}",
        "{{ target.controls | length }}",
    );
    assert_eq!(
        texts(&ir, &format!("{TAMPERING}@f-order")),
        ("order-signing".to_owned(), "1".to_owned())
    );
}

#[test]
fn a_syntax_error_is_a_problem() {
    let mut ir = golden();
    set(&mut ir, TAMPERING, "{{ target.name", "{% if %}");
    let found = problems(&ir);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(found[0].starts_with(&format!("rule '{TAMPERING}': title: ")));
    assert!(found[1].starts_with(&format!("rule '{TAMPERING}': description: ")));
}

#[test]
fn an_unknown_attribute_is_a_problem_once_per_rule() {
    let mut ir = golden();
    set(&mut ir, TAMPERING, "{{ target.nmae }}", "{{ target.name }}");
    let found = problems(&ir);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].starts_with(&format!("rule '{TAMPERING}': title: ")));
    assert!(found[0].contains("undefined"), "{found:#?}");
    assert!(found[0].ends_with("(on 'f-confirm')"), "{found:#?}");
}

#[test]
fn a_variable_the_target_lacks_is_a_problem() {
    let mut ir = golden();
    set(&mut ir, REPUDIATION, "{{ source.name }}", "{{ data }}");
    let found = problems(&ir);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(found[0].ends_with("(on 'orders/api')"), "{found:#?}");
    assert!(found[1].contains("description"), "{found:#?}");
}

#[test]
fn includes_and_macros_are_not_available() {
    let mut ir = golden();
    set(
        &mut ir,
        TAMPERING,
        "{% include 'other' %}",
        "{% macro m() %}x{% endmacro %}",
    );
    assert_eq!(problems(&ir).len(), 2);
}

#[test]
fn a_runaway_template_runs_out_of_fuel() {
    let mut ir = golden();
    set(
        &mut ir,
        TAMPERING,
        "{% for i in range(100000000) %}x{% endfor %}",
        "",
    );
    let found = problems(&ir);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].starts_with(&format!("rule '{TAMPERING}': title: ")));
}

#[test]
fn a_template_of_a_rule_without_elements_is_only_parsed() {
    let mut ir = golden();
    set(&mut ir, TAMPERING, "{{ target.nmae }}", "{{ target.name");
    ir["elements"]
        .as_array_mut()
        .unwrap()
        .retain(|element| element["flow"].is_null());
    let found = problems(&ir);
    // The unknown attribute can't be found without a flow to render it for.
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].starts_with(&format!("rule '{TAMPERING}': description: ")));
}
