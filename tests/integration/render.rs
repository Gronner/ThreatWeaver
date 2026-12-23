//! Titles and descriptions of rules, against the golden IR of the web shop.

use serde_json::{Value, json};

use crate::common::{element, golden, problems, rule, run, threat_json};

const DISCLOSURE: &str = "STRIDE.I.unencrypted-confidential-flow";
const TAMPERING: &str = "STRIDE.T.flow-tampering";
const REPUDIATION: &str = "STRIDE.R.no-audit-logging";

/// The title and description of a threat, in the order of the IR.
fn texts(ir: &Value, threat: &str) -> (String, String) {
    let found = threat_json(&run(ir), threat);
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
    let flow = element(&mut ir, "f-order");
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
    let found = problems(&ir);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(
        found[0].contains("syntax error: unknown statement include"),
        "{found:#?}"
    );
    assert!(
        found[1].contains("syntax error: unknown statement macro"),
        "{found:#?}"
    );
}

#[test]
fn a_misspelled_name_in_an_if_is_a_problem() {
    let mut ir = golden();
    set(&mut ir, TAMPERING, "{% if target.nmae %}x{% endif %}", "");
    let found = problems(&ir);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].starts_with(&format!("rule '{TAMPERING}': title: ")));
}

#[test]
fn a_none_value_still_works_in_an_if_and_with_default() {
    let mut ir = golden();
    set(
        &mut ir,
        TAMPERING,
        "{% if target.boundary %}in{% else %}out{% endif %}",
        "{{ target.component | default('none') }}",
    );
    assert_eq!(
        texts(&ir, &format!("{TAMPERING}@f-order")),
        ("out".to_owned(), "None".to_owned())
    );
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

#[test]
fn the_golden_texts_are_exact() {
    let ir = golden();
    assert_eq!(
        texts(&ir, &format!("{DISCLOSURE}@f-order")),
        (
            "Confidential data sent unencrypted over Place order".to_owned(),
            "Card data, Order data is sent unencrypted.".to_owned()
        )
    );
    assert_eq!(
        texts(&ir, &format!("{REPUDIATION}@orders/api")).0,
        "No audit logging in Orders API"
    );
}

#[test]
fn an_element_knows_its_component_and_boundary() {
    let mut ir = golden();
    set(
        &mut ir,
        REPUDIATION,
        "{{ target.component }}/{{ target.boundary }}",
        "",
    );
    assert_eq!(
        texts(&ir, &format!("{REPUDIATION}@orders/api")).0,
        "orders/cloud"
    );
}

#[test]
fn controls_have_a_name_and_a_description() {
    let mut ir = golden();
    set(
        &mut ir,
        TAMPERING,
        "{% for control in controls %}{{ control.name }}{% endfor %}",
        "{% for control in target.controls %}{{ control.description }}{% endfor %}",
    );
    assert_eq!(
        texts(&ir, &format!("{TAMPERING}@f-order")),
        (
            "Signed orders".to_owned(),
            "The client signs each order, and the API checks the signature.".to_owned()
        )
    );
}

#[test]
fn a_nested_loop_runs_out_of_fuel() {
    // `range` alone refuses more than 100000 items, so only nesting reaches
    // the fuel limit.
    let mut ir = golden();
    set(
        &mut ir,
        TAMPERING,
        "{% for i in range(1000) %}{% for j in range(1000) %}x{% endfor %}{% endfor %}",
        "",
    );
    let found = problems(&ir);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].contains("ran out of fuel"), "{found:#?}");
}

#[test]
fn an_include_of_an_existing_template_is_a_syntax_error() {
    // Template names are `<rule index>.<part>`, so `0.title` always exists.
    let mut ir = golden();
    set(&mut ir, TAMPERING, "{% include '0.title' %}", "");
    let found = problems(&ir);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0].contains("syntax error: unknown statement include"),
        "{found:#?}"
    );
}

#[test]
fn title_and_description_name_their_own_first_failing_element() {
    let mut ir = golden();
    set(
        &mut ir,
        TAMPERING,
        "{% if target.id == 'orders/f-store' %}{{ nope }}{% endif %}",
        "{% if target.id == 'f-order' %}{{ nope }}{% endif %}",
    );
    let found = problems(&ir);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(found[0].contains("title: ") && found[0].ends_with("(on 'orders/f-store')"));
    assert!(found[1].contains("description: ") && found[1].ends_with("(on 'f-order')"));
}

#[test]
fn problems_keep_the_order_of_the_rules_and_name_the_first_element() {
    let mut ir = golden();
    let template = rule(&mut ir, TAMPERING).clone();
    let flows: Vec<String> = ir["elements"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|element| !element["flow"].is_null())
        .map(|element| element["id"].as_str().unwrap().to_owned())
        .collect();
    let last = flows.last().unwrap();
    assert!(flows.len() > 1);
    let mut rules = Vec::new();
    let mut expected = Vec::new();
    // Many rules, so that threads that finish early would mix up the order.
    for index in (0..200).rev() {
        let id = format!("r-{index}");
        let mut rule = template.clone();
        rule["id"] = json!(id);
        rule["title"] = json!("{{ nope }}");
        rule["description"] = json!(format!(
            "{{% if target.id == '{last}' %}}{{{{ nope }}}}{{% endif %}}"
        ));
        rules.push(rule);
        expected.push(format!(
            "rule '{id}': title: undefined value (on '{}')",
            flows[0]
        ));
        expected.push(format!(
            "rule '{id}': description: undefined value (on '{last}')"
        ));
    }
    ir["rules"] = json!(rules);
    ir["assessment"] = json!([]);
    assert_eq!(problems(&ir), expected);
}

#[test]
fn plain_text_that_is_too_long_to_render_is_a_problem() {
    let mut ir = golden();
    set(&mut ir, TAMPERING, "", &"x".repeat(7_000_000));
    let found = problems(&ir);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].contains("description: ") && found[0].contains("ran out of fuel"));
    assert!(found[0].ends_with("(on 'f-confirm')"));
}

#[test]
fn templates_are_not_rendered_while_the_model_has_other_problems() {
    let mut ir = golden();
    set(&mut ir, TAMPERING, "{{ target.nmae }}", "");
    let flow = element(&mut ir, "f-order");
    flow["flow"]["source"] = json!("nope");
    let found = problems(&ir);
    assert!(!found.is_empty());
    assert!(
        found.iter().all(|problem| !problem.contains("title:")),
        "{found:#?}"
    );
}

// -- the counterpart of a paired flow -----------------------------------------

/// The rule with no condition, so that every flow has a threat.
fn on_every_flow(ir: &mut Value, title: &str) {
    let rule = rule(ir, TAMPERING);
    rule["when"] = Value::Null;
    rule["title"] = json!(title);
}

#[test]
fn a_flow_template_can_use_its_counterpart() {
    let mut ir = golden();
    on_every_flow(
        &mut ir,
        "{{ target.name }}{% if pair %}: {{ pair.id }} ({{ pair.name }}) \
         {{ pair.source.id }} to {{ pair.destination.id }}, \
         encrypted {{ pair.props.encrypted }}{% endif %}",
    );
    let (paired, _) = texts(&ir, &format!("{TAMPERING}@f-order"));
    assert_eq!(
        paired,
        "Place order: f-confirm (Confirm order) orders/api to customer, encrypted True"
    );
    let (other_way, _) = texts(&ir, &format!("{TAMPERING}@f-confirm"));
    assert_eq!(
        other_way,
        "Confirm order: f-order (Place order) customer to orders/api, encrypted False"
    );
    // The unpaired flow renders without the counterpart.
    let (unpaired, _) = texts(&ir, &format!("{TAMPERING}@orders/f-store"));
    assert_eq!(unpaired, "Store order");
}

#[test]
fn the_counterpart_is_also_a_property_of_the_target() {
    let mut ir = golden();
    on_every_flow(&mut ir, "{{ target.pair.id if target.pair else 'none' }}");
    assert_eq!(texts(&ir, &format!("{TAMPERING}@f-order")).0, "f-confirm");
    assert_eq!(texts(&ir, &format!("{TAMPERING}@orders/f-store")).0, "none");
}

#[test]
fn an_unguarded_counterpart_is_a_problem_for_the_unpaired_flow() {
    let mut ir = golden();
    on_every_flow(&mut ir, "{{ pair.name }}");
    let found = problems(&ir);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0].starts_with(&format!("rule '{TAMPERING}': title: ")),
        "{found:#?}"
    );
    assert!(found[0].contains("undefined"), "{found:#?}");
    assert!(found[0].ends_with("(on 'orders/f-store')"), "{found:#?}");
}

#[test]
fn the_counterpart_only_exists_on_flows() {
    let mut ir = golden();
    let rule = rule(&mut ir, REPUDIATION);
    rule["title"] = json!("{% if pair %}x{% endif %}");
    let found = problems(&ir);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].contains("undefined"), "{found:#?}");
}
