//! Rule evaluation on small hand-written IR documents: every operator, the
//! three-valued logic through the whole pipeline, relations and defaults.

use _core::analysis::{Analysis, analyze};
use serde_json::{Value, json};

const PROCESS: &str = "threatweaver.model.Process";
const EXTERNAL: &str = "threatweaver.model.ExternalEntity";
const FLOW: &str = "threatweaver.model.Flow";
const DATA_STORE: &str = "threatweaver.model.DataStore";

// -- building blocks ----------------------------------------------------------

fn prop(name: &str) -> Value {
    json!({"op": "prop", "schema": "t.P", "name": name})
}

fn conf() -> Value {
    json!({"op": "prop", "schema": "threatweaver.model.DataAsset", "name": "conf"})
}

fn op(name: &str, args: &[Value]) -> Value {
    json!({"op": name, "args": args})
}

fn lit(value: Value) -> Value {
    json!({"op": "lit", "value": value})
}

fn int(n: i64) -> Value {
    json!({"type": "int", "value": n})
}

fn boolean(b: bool) -> Value {
    json!({"type": "bool", "value": b})
}

fn level(variant: &str) -> Value {
    json!({"type": "enum", "id": "t.Level", "variant": variant})
}

fn quantifier(name: &str, owner: &str, predicate: Value) -> Value {
    json!({"op": name,
           "relation": {"op": "rel", "owner": owner, "name": "data"},
           "predicate": predicate})
}

/// A model with one process `p` (schema `t.P`), two external entities, a flow `f` and
/// a data store `db`. `f` and `db` hold the assets `d0`, `d1`, ... whose
/// `conf` is given (or unset for `None`).
fn base(props: Value, levels: &[Option<&str>]) -> Value {
    let assets: Vec<Value> = levels
        .iter()
        .enumerate()
        .map(|(i, level_)| {
            let props = match level_ {
                Some(v) => json!({"conf": level(v)}),
                None => json!({}),
            };
            json!({"id": format!("d{i}"), "name": "D", "description": "",
                   "types": ["threatweaver.model.DataAsset"], "schema": "threatweaver.model.DataAsset", "props": props})
        })
        .collect();
    let data: Vec<String> = (0..levels.len()).map(|i| format!("d{i}")).collect();
    let element = |id: &str, ty: &str, schema: &str, props: Value| {
        json!({"id": id, "name": id, "description": "",
               "types": ["threatweaver.model.Element", ty], "schema": schema,
               "props": props, "component": null, "boundary": null})
    };
    let mut flow = element("f", FLOW, "t.Empty", json!({}));
    flow["flow"] = json!({"source": "a", "destination": "b", "data": data, "pair": null});
    let mut store = element("db", DATA_STORE, "t.Empty", json!({}));
    store["store"] = json!({"data": data});
    json!({
        "ir_version": 1,
        "model": {"id": "m", "name": "M", "description": ""},
        "profile": null,
        "enums": [{"id": "t.Level", "variants": [
            {"name": "LOW", "value": 1}, {"name": "HIGH", "value": 3}]}],
        "schemas": [
            {"id": "t.Empty", "mro": ["t.Empty"], "fields": []},
            {"id": "threatweaver.model.DataAsset", "mro": ["threatweaver.model.DataAsset"], "fields": [
                {"name": "conf", "type": {"type": "enum", "id": "t.Level"}, "required": false}]},
            {"id": "t.P", "mro": ["t.P"], "fields": [
                {"name": "b", "type": {"type": "bool"}, "required": false},
                {"name": "n", "type": {"type": "int"}, "required": false},
                {"name": "x", "type": {"type": "float"}, "required": false},
                {"name": "s", "type": {"type": "str"}, "required": false},
                {"name": "lvl", "type": {"type": "enum", "id": "t.Level"}, "required": false},
                {"name": "o", "type": {"type": "optional", "item": {"type": "int"}},
                 "required": false},
                {"name": "dflt", "type": {"type": "bool"}, "required": false,
                 "default": {"type": "bool", "value": true}}
            ]}
        ],
        "components": [],
        "boundaries": [],
        "assets": assets,
        "elements": [
            element("a", EXTERNAL, "t.Empty", json!({})),
            element("b", EXTERNAL, "t.Empty", json!({})),
            element("p", PROCESS, "t.P", props),
            flow,
            store,
        ],
        "rules": [],
    })
}

fn with_rule(mut ir: Value, target: &str, schema: &str, when: Value) -> Value {
    ir["rules"] = json!([{"id": "r", "category": null, "target": target, "schema": schema,
                          "when": when, "title": "", "description": "", "references": []}]);
    ir
}

fn run(ir: &Value) -> Result<Analysis, Vec<String>> {
    analyze(&ir.to_string())
}

/// The outcome of a rule on one element.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// No threat: the condition is false.
    None,
    /// A threat, the condition is true.
    Threat,
    /// A threat, the condition is unknown.
    Undecided,
}

fn outcome(ir: &Value, element: &str) -> Outcome {
    let analysis = run(ir).unwrap_or_else(|p| panic!("unexpected problems: {p:?}"));
    match analysis.threats.iter().find(|t| t.element_id == element) {
        None => Outcome::None,
        Some(t) if t.undecided => Outcome::Undecided,
        Some(_) => Outcome::Threat,
    }
}

/// The rule `when` on the process `p` with these properties.
fn on_process(props: Value, when: Value) -> Outcome {
    outcome(&with_rule(base(props, &[]), PROCESS, "t.P", when), "p")
}

/// The rule `when` on the flow `f` (or the store `db`) carrying these assets.
fn on_data(owner: &str, levels: &[Option<&str>], when: Value) -> Outcome {
    let element = if owner == FLOW { "f" } else { "db" };
    outcome(
        &with_rule(base(json!({}), levels), owner, "t.Empty", when),
        element,
    )
}

// -- three-valued logic -------------------------------------------------------

#[test]
fn a_bare_boolean_property_and_its_negation() {
    use Outcome::*;
    assert_eq!(on_process(json!({"b": boolean(true)}), prop("b")), Threat);
    assert_eq!(on_process(json!({"b": boolean(false)}), prop("b")), None);
    assert_eq!(on_process(json!({}), prop("b")), Undecided);
    assert_eq!(on_process(json!({}), op("not", &[prop("b")])), Undecided);
    assert_eq!(
        on_process(json!({"b": boolean(false)}), op("not", &[prop("b")])),
        Threat
    );
}

#[test]
fn and_and_or_decide_around_an_unknown_side() {
    use Outcome::*;
    let unset = || json!({});
    let t = || lit(boolean(true));
    let f = || lit(boolean(false));
    assert_eq!(on_process(unset(), op("and", &[prop("b"), f()])), None);
    assert_eq!(on_process(unset(), op("and", &[f(), prop("b")])), None);
    assert_eq!(on_process(unset(), op("and", &[prop("b"), t()])), Undecided);
    assert_eq!(on_process(unset(), op("or", &[prop("b"), t()])), Threat);
    assert_eq!(on_process(unset(), op("or", &[t(), prop("b")])), Threat);
    assert_eq!(on_process(unset(), op("or", &[prop("b"), f()])), Undecided);
    assert_eq!(on_process(unset(), op("or", &[f(), f()])), None);
}

#[test]
fn a_rule_without_condition_matches_every_element_of_its_type() {
    let ir = with_rule(base(json!({}), &[]), EXTERNAL, "t.Empty", Value::Null);
    let analysis = run(&ir).unwrap();
    let ids: Vec<&str> = analysis.threats.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ids, ["r@a", "r@b"]);
}

#[test]
fn a_rule_matches_subtypes_of_its_target_but_not_parents() {
    let web_app = json!(["threatweaver.model.Element", PROCESS, "t.WebApp"]);
    // A rule on `Process` matches a `WebApp`.
    let mut ir = with_rule(base(json!({}), &[]), PROCESS, "t.P", Value::Null);
    ir["elements"][2]["types"] = web_app.clone();
    assert_eq!(outcome(&ir, "p"), Outcome::Threat);
    // A rule on `WebApp` doesn't match a plain `Process`.
    let mut ir = with_rule(base(json!({}), &[]), "t.WebApp", "t.P", Value::Null);
    assert_eq!(outcome(&ir, "p"), Outcome::None);
    ir["elements"][2]["types"] = web_app;
    assert_eq!(outcome(&ir, "p"), Outcome::Threat);
}

// -- comparisons --------------------------------------------------------------

#[test]
fn every_comparison_operator() {
    use Outcome::*;
    let n = |v| json!({"n": int(v)});
    let cmp = |name: &str, rhs: i64| op(name, &[prop("n"), lit(int(rhs))]);
    for (name, below, equal, above) in [
        ("eq", None, Threat, None),
        ("ne", Threat, None, Threat),
        ("lt", Threat, None, None),
        ("le", Threat, Threat, None),
        ("gt", None, None, Threat),
        ("ge", None, Threat, Threat),
    ] {
        assert_eq!(on_process(n(1), cmp(name, 2)), below, "1 {name} 2");
        assert_eq!(on_process(n(2), cmp(name, 2)), equal, "2 {name} 2");
        assert_eq!(on_process(n(3), cmp(name, 2)), above, "3 {name} 2");
        assert_eq!(
            on_process(json!({}), cmp(name, 2)),
            Undecided,
            "unset {name} 2"
        );
    }
}

#[test]
fn ints_and_floats_compare_by_value() {
    use Outcome::*;
    let x = json!({"x": {"type": "float", "value": 2.5}});
    assert_eq!(
        on_process(x.clone(), op("gt", &[prop("x"), lit(int(2))])),
        Threat
    );
    assert_eq!(on_process(x, op("lt", &[prop("x"), lit(int(2))])), None);
    let one = json!({"n": int(1)});
    let float_one = lit(json!({"type": "float", "value": 1.0}));
    assert_eq!(on_process(one, op("eq", &[prop("n"), float_one])), Threat);
}

#[test]
fn strings_compare_and_order_lexically() {
    use Outcome::*;
    let s = json!({"s": {"type": "str", "value": "https"}});
    let lit_s = |v: &str| lit(json!({"type": "str", "value": v}));
    assert_eq!(
        on_process(s.clone(), op("eq", &[prop("s"), lit_s("https")])),
        Threat
    );
    assert_eq!(
        on_process(s.clone(), op("eq", &[prop("s"), lit_s("http")])),
        None
    );
    assert_eq!(on_process(s, op("gt", &[prop("s"), lit_s("http")])), Threat);
}

#[test]
fn enums_order_by_their_number_not_their_name() {
    use Outcome::*;
    // By name, "HIGH" < "LOW". By number, 3 > 1.
    let high = json!({"lvl": level("HIGH")});
    assert_eq!(
        on_process(high.clone(), op("gt", &[prop("lvl"), lit(level("LOW"))])),
        Threat
    );
    assert_eq!(
        on_process(high, op("eq", &[prop("lvl"), lit(level("LOW"))])),
        None
    );
}

#[test]
fn none_equals_only_none() {
    use Outcome::*;
    let none = || json!({"o": {"type": "none"}});
    let lit_none = || lit(json!({"type": "none"}));
    assert_eq!(
        on_process(none(), op("eq", &[prop("o"), lit_none()])),
        Threat
    );
    assert_eq!(
        on_process(none(), op("eq", &[prop("o"), lit(int(1))])),
        None
    );
    assert_eq!(
        on_process(json!({"o": int(1)}), op("eq", &[prop("o"), lit_none()])),
        None
    );
    assert_eq!(
        on_process(json!({}), op("eq", &[prop("o"), lit_none()])),
        Undecided
    );
}

#[test]
fn in_a_list() {
    use Outcome::*;
    let list = lit(json!({"type": "list", "items": [int(1), int(2)]}));
    let is_in = || op("in", &[prop("n"), list.clone()]);
    assert_eq!(on_process(json!({"n": int(2)}), is_in()), Threat);
    assert_eq!(on_process(json!({"n": int(3)}), is_in()), None);
    assert_eq!(on_process(json!({}), is_in()), Undecided);
}

#[test]
fn is_set_is_never_unknown() {
    use Outcome::*;
    let is_set = |name: &str| op("is_set", &[prop(name)]);
    assert_eq!(on_process(json!({}), is_set("n")), None);
    assert_eq!(on_process(json!({"n": int(0)}), is_set("n")), Threat);
    // A default counts as set, and so does `none` of an optional property.
    assert_eq!(on_process(json!({}), is_set("dflt")), Threat);
    assert_eq!(
        on_process(json!({"o": {"type": "none"}}), is_set("o")),
        Threat
    );
    // So it can exclude elements whose data is missing.
    let guarded = op("and", &[is_set("b"), op("not", &[prop("b")])]);
    assert_eq!(on_process(json!({}), guarded), None);
}

#[test]
fn a_default_is_used_and_a_set_value_wins_over_it() {
    use Outcome::*;
    let not_dflt = || op("not", &[prop("dflt")]);
    assert_eq!(on_process(json!({}), not_dflt()), None);
    assert_eq!(
        on_process(json!({"dflt": boolean(false)}), not_dflt()),
        Threat
    );
}

// -- relations ----------------------------------------------------------------

fn high_conf() -> Value {
    op("ge", &[conf(), lit(level("HIGH"))])
}

#[test]
fn any_and_all_over_the_carried_assets() {
    use Outcome::*;
    let any = || quantifier("any", FLOW, high_conf());
    let all = || quantifier("all", FLOW, high_conf());
    let cases: [(&[Option<&str>], Outcome, Outcome); 6] = [
        (&[Some("HIGH"), Some("LOW")], Threat, None),
        (&[Some("HIGH"), Some("HIGH")], Threat, Threat),
        (&[Some("LOW")], None, None),
        // An unknown item decides only if nothing else does.
        (&[Option::None, Some("LOW")], Undecided, None),
        (&[Option::None, Some("HIGH")], Threat, Undecided),
        // Over nothing, `any` is false and `all` is true.
        (&[], None, Threat),
    ];
    for (levels, expect_any, expect_all) in cases {
        assert_eq!(on_data(FLOW, levels, any()), expect_any, "any {levels:?}");
        assert_eq!(on_data(FLOW, levels, all()), expect_all, "all {levels:?}");
    }
}

#[test]
fn any_over_the_stored_assets() {
    let any = || quantifier("any", DATA_STORE, high_conf());
    assert_eq!(on_data(DATA_STORE, &[Some("HIGH")], any()), Outcome::Threat);
    assert_eq!(on_data(DATA_STORE, &[Some("LOW")], any()), Outcome::None);
}

#[test]
fn defaults_of_related_assets_are_used() {
    let mut ir = with_rule(
        base(json!({}), &[None]),
        FLOW,
        "t.Empty",
        quantifier("any", FLOW, high_conf()),
    );
    ir["schemas"][1]["fields"][0]["default"] = level("HIGH");
    assert_eq!(outcome(&ir, "f"), Outcome::Threat);
}

#[test]
fn affected_assets_are_sorted_and_unique() {
    let mut ir = with_rule(
        base(json!({}), &[Some("LOW"), Some("LOW")]),
        FLOW,
        "t.Empty",
        Value::Null,
    );
    ir["elements"][3]["flow"]["data"] = json!(["d1", "d0", "d1"]);
    let analysis = run(&ir).unwrap();
    assert_eq!(analysis.threats[0].affected_assets, ["d0", "d1"]);
}

#[test]
fn a_flow_between_elements_outside_any_boundary_does_not_cross() {
    let crosses = json!({"op": "derived", "owner": FLOW, "name": "crosses_boundary"});
    assert_eq!(on_data(FLOW, &[], crosses.clone()), Outcome::None);
    let mut ir = with_rule(base(json!({}), &[]), FLOW, "t.Empty", crosses);
    ir["boundaries"] = json!([{"id": "z", "name": "Z", "description": "", "parent": null}]);
    ir["elements"][0]["boundary"] = json!("z");
    assert_eq!(outcome(&ir, "f"), Outcome::Threat);
}

// -- type errors in conditions ------------------------------------------------
// They are found by validation, so they don't depend on the data or on the
// elements a rule matches.

#[test]
fn a_condition_that_is_not_a_bool_is_a_validation_error() {
    let ir = with_rule(base(json!({}), &[]), PROCESS, "t.P", lit(int(1)));
    let problems = run(&ir).unwrap_err();
    assert_eq!(
        problems,
        ["rule 'r': the condition must be a bool, got int"]
    );
}

#[test]
fn enums_of_different_types_cannot_be_ordered() {
    let mut ir = base(json!({"lvl": level("HIGH")}), &[]);
    ir["enums"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id": "t.Other", "variants": [{"name": "HIGH", "value": 3}]}));
    let other = lit(json!({"type": "enum", "id": "t.Other", "variant": "HIGH"}));
    let ir = with_rule(ir, PROCESS, "t.P", op("ge", &[prop("lvl"), other]));
    let problems = run(&ir).unwrap_err();
    assert_eq!(
        problems,
        ["rule 'r': can't order enum t.Level and enum t.Other"]
    );
}

// -- fixes from the review of the core ----------------------------------------

#[test]
fn nothing_is_in_an_empty_list_even_for_an_unset_needle() {
    use Outcome::*;
    let empty = lit(json!({"type": "list", "items": []}));
    assert_eq!(
        on_process(json!({}), op("in", &[prop("n"), empty.clone()])),
        None
    );
    assert_eq!(
        on_process(json!({}), op("not", &[op("in", &[prop("n"), empty])])),
        Threat
    );
}

#[test]
fn a_subclass_can_redeclare_a_default() {
    use Outcome::*;
    let mut ir = base(json!({}), &[]);
    ir["schemas"].as_array_mut().unwrap().push(json!(
        {"id": "t.Safe", "mro": ["t.Safe", "t.P"], "fields": [
            {"name": "b", "type": {"type": "bool"}, "required": false,
             "default": {"type": "bool", "value": true}}]}
    ));
    ir["elements"][2]["schema"] = json!("t.Safe");
    // `b` is declared by t.P without a default, t.Safe makes it true. The
    // expression names t.P, the value comes from the schema of the element.
    let ir = with_rule(ir, PROCESS, "t.Safe", op("not", &[prop("b")]));
    assert_eq!(outcome(&ir, "p"), None);
    let is_set = op("is_set", &[prop("b")]);
    let mut ir = ir;
    ir["rules"][0]["when"] = is_set;
    assert_eq!(outcome(&ir, "p"), Threat);
}

#[test]
fn ordering_an_optional_that_is_none_is_undecided_but_it_is_set() {
    use Outcome::*;
    let none = json!({"o": {"type": "none"}});
    let ge = || op("ge", &[prop("o"), lit(int(3))]);
    assert_eq!(on_process(none.clone(), ge()), Undecided);
    assert_eq!(on_process(none.clone(), op("is_set", &[prop("o")])), Threat);
    assert_eq!(on_process(json!({"o": int(5)}), ge()), Threat);
    assert_eq!(on_process(json!({"o": int(1)}), ge()), None);
    // Equality with none is decided.
    let is_none = op("eq", &[prop("o"), lit(json!({"type": "none"}))]);
    assert_eq!(on_process(none, is_none.clone()), Threat);
    assert_eq!(on_process(json!({"o": int(5)}), is_none), None);
}

#[test]
fn a_type_error_is_found_even_if_no_element_matches_the_rule() {
    let when = op(
        "eq",
        &[prop("n"), lit(json!({"type": "str", "value": "x"}))],
    );
    let ir = with_rule(base(json!({}), &[]), "t.NoSuchType", "t.P", when);
    assert_eq!(
        run(&ir).unwrap_err(),
        ["rule 'r': can't compare int with str"]
    );
}

#[test]
fn a_type_error_does_not_depend_on_the_data() {
    let when = op(
        "eq",
        &[prop("n"), lit(json!({"type": "str", "value": "x"}))],
    );
    for props in [json!({}), json!({"n": int(3)})] {
        let ir = with_rule(base(props, &[]), PROCESS, "t.P", when.clone());
        assert_eq!(
            run(&ir).unwrap_err(),
            ["rule 'r': can't compare int with str"]
        );
    }
}

#[test]
fn types_of_conditions_are_checked() {
    let b = || prop("b");
    let n = || prop("n");
    let cases: [(Value, &str); 6] = [
        (
            op("and", &[b(), n()]),
            "rule 'r': 'and' needs a bool, got int",
        ),
        (op("not", &[n()]), "rule 'r': 'not' needs a bool, got int"),
        (op("lt", &[b(), b()]), "rule 'r': can't order bool and bool"),
        (
            op("in", &[n(), n()]),
            "rule 'r': 'in' needs a list, got int",
        ),
        (
            op(
                "in",
                &[
                    n(),
                    lit(json!({"type": "list", "items": [
                {"type": "str", "value": "a"}]})),
                ],
            ),
            "rule 'r': can't look for int in a list of str",
        ),
        (
            op("ge", &[n(), lit(json!({"type": "none"}))]),
            "rule 'r': can't order int and none",
        ),
    ];
    for (when, expected) in cases {
        let ir = with_rule(base(json!({}), &[]), PROCESS, "t.P", when);
        assert_eq!(run(&ir).unwrap_err(), [expected]);
    }
}

#[test]
fn numbers_and_none_fit_in_comparisons() {
    // int with float, anything with none.
    let ir = |when| with_rule(base(json!({}), &[]), PROCESS, "t.P", when);
    let float = lit(json!({"type": "float", "value": 1.5}));
    assert!(run(&ir(op("lt", &[prop("n"), float]))).is_ok());
    assert!(run(&ir(op("eq", &[prop("s"), lit(json!({"type": "none"}))]))).is_ok());
}

// -- rules are checked against the elements they apply to ----------------------

#[test]
fn a_list_literal_may_start_with_none() {
    use Outcome::*;
    let list = |items: Value| lit(json!({"type": "list", "items": items}));
    let first_none = json!([{"type": "none"}, int(1)]);
    let last_none = json!([int(1), {"type": "none"}]);
    for items in [first_none, last_none] {
        let is_in = || op("in", &[prop("o"), list(items.clone())]);
        assert_eq!(on_process(json!({"o": int(1)}), is_in()), Threat);
        assert_eq!(on_process(json!({"o": {"type": "none"}}), is_in()), Threat);
        assert_eq!(on_process(json!({"o": int(2)}), is_in()), None);
    }
    // A list of nothing but none has no item type.
    let only_none = list(json!([{"type": "none"}]));
    assert_eq!(
        on_process(
            json!({"o": {"type": "none"}}),
            op("in", &[prop("o"), only_none])
        ),
        Threat
    );
}

#[test]
fn a_derived_value_of_a_type_the_target_does_not_have_is_reported_once() {
    let crosses = json!({"op": "derived", "owner": FLOW, "name": "crosses_boundary"});
    let ir = with_rule(base(json!({}), &[]), PROCESS, "t.P", crosses);
    assert_eq!(
        run(&ir).unwrap_err(),
        [
            "rule 'r': a value of threatweaver.model.Flow is used, but 'p' is not a \
          threatweaver.model.Flow"
        ]
    );
}

#[test]
fn a_relation_of_a_type_the_target_does_not_have_is_reported() {
    let any = quantifier("any", FLOW, lit(boolean(true)));
    let ir = with_rule(base(json!({}), &[]), PROCESS, "t.P", any);
    assert_eq!(
        run(&ir).unwrap_err(),
        [
            "rule 'r': a value of threatweaver.model.Flow is used, but 'p' is not a \
          threatweaver.model.Flow"
        ]
    );
}

#[test]
fn the_schema_of_the_matched_elements_must_derive_from_the_schema_of_the_rule() {
    // `a` and `b` are external entities with schema t.Empty. Two elements
    // are wrong, one is reported, and the other is counted.
    let ir = with_rule(base(json!({}), &[]), EXTERNAL, "t.P", lit(boolean(true)));
    assert_eq!(
        run(&ir).unwrap_err(),
        ["rule 'r': the schema 't.Empty' of 'a' doesn't derive from 't.P' (and 1 more)"]
    );
}

#[test]
fn a_reference_is_not_a_condition() {
    let reference = lit(json!({"type": "ref", "kind": "element", "value": "p"}));
    let ir = with_rule(base(json!({}), &[]), PROCESS, "t.P", reference);
    assert_eq!(
        run(&ir).unwrap_err(),
        ["rule 'r': references can't be used in conditions"]
    );
}

#[test]
fn a_rule_that_matches_no_element_has_nothing_to_evaluate() {
    // The checks against elements need elements. Types are still checked.
    let crosses = json!({"op": "derived", "owner": FLOW, "name": "crosses_boundary"});
    let ir = with_rule(base(json!({}), &[]), "t.NoSuchType", "t.P", crosses);
    assert!(run(&ir).unwrap().threats.is_empty());
}
