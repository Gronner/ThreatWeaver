//! `Flow.pair.where(...)` and `Flow.pair.is_set()` against the golden IR of the
//! web shop. The golden file has the pair `f-order` (unencrypted) and `f-confirm`
//! (encrypted), and the unpaired, unencrypted flow `orders/f-store`.

use serde_json::{Value, json};

use crate::common::{decided, element, golden, item, problems, threatened, undecided, with_rule};

const FLOW: &str = "threatweaver.model.Flow";
const FLOW_PROPS: &str = "threatweaver.props.FlowProps";

fn encrypted() -> Value {
    json!({"op": "prop", "schema": FLOW_PROPS, "name": "encrypted"})
}

fn pair_relation() -> Value {
    json!({"op": "rel", "owner": FLOW, "name": "pair"})
}

fn where_pair(predicate: Value) -> Value {
    json!({"op": "pair", "owner": FLOW, "predicate": predicate})
}

fn is_paired() -> Value {
    json!({"op": "is_set", "args": [pair_relation()]})
}

fn not(operand: Value) -> Value {
    json!({"op": "not", "args": [operand]})
}

fn and(left: Value, right: Value) -> Value {
    json!({"op": "and", "args": [left, right]})
}

fn derived_crosses_boundary() -> Value {
    json!({"op": "derived", "owner": FLOW, "name": "crosses_boundary"})
}

fn on_flows(when: Value) -> Value {
    with_rule(golden(), FLOW, FLOW_PROPS, when)
}

// -- evaluation ---------------------------------------------------------------

#[test]
fn where_evaluates_the_predicate_on_the_counterpart() {
    // f-order is unencrypted, its counterpart f-confirm is encrypted, and the
    // other way round. The unpaired flow has no counterpart: unknown.
    let ir = on_flows(where_pair(encrypted()));
    assert_eq!(
        threatened(&ir),
        [decided("f-order"), undecided("orders/f-store"),]
    );
    let ir = on_flows(where_pair(not(encrypted())));
    assert_eq!(
        threatened(&ir),
        [decided("f-confirm"), undecided("orders/f-store")]
    );
}

#[test]
fn is_set_over_the_pair_is_never_unknown() {
    let ir = on_flows(is_paired());
    assert_eq!(threatened(&ir), [decided("f-confirm"), decided("f-order")]);
    let ir = on_flows(not(is_paired()));
    assert_eq!(threatened(&ir), [decided("orders/f-store")]);
}

#[test]
fn the_is_set_guard_makes_an_unpaired_flow_false() {
    let ir = on_flows(and(is_paired(), where_pair(encrypted())));
    assert_eq!(threatened(&ir), [decided("f-order")]);
}

#[test]
fn unknown_properties_of_the_counterpart_stay_unknown() {
    // Nobody sets `authenticated`, so the counterpart's value is unknown.
    let authenticated = json!({"op": "prop", "schema": FLOW_PROPS, "name": "authenticated"});
    let ir = on_flows(and(is_paired(), where_pair(authenticated)));
    assert_eq!(
        threatened(&ir),
        [undecided("f-confirm"), undecided("f-order")]
    );
}

#[test]
fn an_optional_bool_that_is_none_on_the_counterpart_is_unknown() {
    let mut ir = on_flows(and(is_paired(), where_pair(encrypted())));
    let fields = item(&mut ir, "schemas", FLOW_PROPS)["fields"]
        .as_array_mut()
        .unwrap();
    let field = fields
        .iter_mut()
        .find(|field| field["name"] == "encrypted")
        .unwrap();
    field["type"] = json!({"type": "optional", "item": {"type": "bool"}});
    element(&mut ir, "f-confirm")["props"]["encrypted"] = json!({"type": "none"});
    assert_eq!(threatened(&ir), [undecided("f-order")]);
}

#[test]
fn derived_values_in_where_refer_to_the_counterpart() {
    // Both flows of the pair cross a boundary, the unpaired flow is inside the
    // cloud boundary.
    let ir = on_flows(and(is_paired(), where_pair(derived_crosses_boundary())));
    assert_eq!(threatened(&ir), [decided("f-confirm"), decided("f-order")]);
    let ir = on_flows(and(
        is_paired(),
        where_pair(not(derived_crosses_boundary())),
    ));
    assert_eq!(threatened(&ir), []);
}

#[test]
fn relations_in_where_refer_to_the_counterpart() {
    // f-order carries card-data (HIGH), f-confirm only order-data (MEDIUM).
    let confidential = json!({
        "op": "any",
        "relation": {"op": "rel", "owner": FLOW, "name": "data"},
        "predicate": {"op": "ge", "args": [
            {"op": "prop", "schema": "threatweaver.model.Asset", "name": "confidentiality"},
            {"op": "lit", "value": {
                "type": "enum", "id": "threatweaver.props.Level", "variant": "HIGH"}},
        ]},
    });
    let ir = on_flows(and(is_paired(), where_pair(confidential)));
    assert_eq!(threatened(&ir), [decided("f-confirm")]);
}

// -- validation ---------------------------------------------------------------

#[test]
fn a_pair_condition_needs_a_flow_target() {
    let ir = with_rule(
        golden(),
        "threatweaver.model.Process",
        "threatweaver.props.ProcessProps",
        is_paired(),
    );
    assert_eq!(
        problems(&ir),
        [format!(
            "rule 'r': a value of {FLOW} is used, but 'orders/api' is not a {FLOW}"
        )]
    );
}

#[test]
fn a_pair_cannot_be_nested_in_where() {
    let nested = on_flows(where_pair(where_pair(encrypted())));
    assert_eq!(
        problems(&nested),
        ["rule 'r': 'pair' can't be nested, the counterpart of the counterpart is the flow itself"]
    );
    let asking_for_the_pair = on_flows(where_pair(is_paired()));
    assert_eq!(
        problems(&asking_for_the_pair),
        ["rule 'r': 'pair' can't be nested, the counterpart of the counterpart is the flow itself"]
    );
}

#[test]
fn a_pair_is_only_available_on_the_target() {
    let any_asset = json!({
        "op": "any",
        "relation": {"op": "rel", "owner": FLOW, "name": "data"},
        "predicate": where_pair(encrypted()),
    });
    assert_eq!(
        problems(&on_flows(any_asset)),
        [format!(
            "rule 'r': 'pair' of {FLOW} is only available on the target"
        )]
    );
}

#[test]
fn the_predicate_may_only_use_the_flow_properties() {
    let audit_logging = json!({
        "op": "prop", "schema": "webshop.WebAppProps", "name": "audit_logging"});
    assert_eq!(
        problems(&on_flows(where_pair(audit_logging))),
        [format!(
            "rule 'r': the property 'audit_logging' of 'webshop.WebAppProps' is not \
             available on '{FLOW_PROPS}'"
        )]
    );
}

#[test]
fn the_predicate_must_be_a_bool() {
    let protocol = json!({"op": "prop", "schema": FLOW_PROPS, "name": "protocol"});
    let found = problems(&on_flows(where_pair(protocol)));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("rule 'r': 'pair' needs a bool, got "),
        "{found:?}"
    );
}

#[test]
fn the_pair_relation_only_works_with_where_and_is_set() {
    assert_eq!(
        problems(&on_flows(pair_relation())),
        [format!(
            "rule 'r': the relation 'pair' of {FLOW} can only be used with where or is_set"
        )]
    );
    let any_pair = json!({
        "op": "any", "relation": pair_relation(),
        "predicate": {"op": "lit", "value": {"type": "bool", "value": true}}});
    assert_eq!(
        problems(&on_flows(any_pair)),
        [format!("rule 'r': unknown relation 'pair' of {FLOW}")]
    );
}

#[test]
fn where_needs_a_pair_relation_and_is_set_a_property_or_the_pair() {
    let wrong_owner = json!({"op": "pair", "owner": "threatweaver.model.Process",
                             "predicate": encrypted()});
    let found = problems(&on_flows(wrong_owner));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("pair"), "{found:?}");
    let other_relation = json!({"op": "is_set", "args": [
        {"op": "rel", "owner": FLOW, "name": "data"}]});
    assert_eq!(
        problems(&on_flows(other_relation)),
        ["rule 'r': is_set needs a property or the pair of a flow"]
    );
}
