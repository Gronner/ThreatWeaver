//! Rule evaluation on small hand-written IR documents: every operator, the
//! three-valued logic through the whole pipeline, relations and defaults.

use serde_json::{Value, json};

use crate::common::{minimal, problems, push, run, with_rule};

const PROCESS: &str = "threatweaver.model.Process";
const EXTERNAL: &str = "threatweaver.model.ExternalEntity";
const FLOW: &str = "threatweaver.model.Flow";
const DATA_STORE: &str = "threatweaver.model.DataStore";

// -- building blocks ----------------------------------------------------------

fn property(name: &str) -> Value {
    json!({"op": "prop", "schema": "t.P", "name": name})
}

fn confidentiality() -> Value {
    json!({"op": "prop", "schema": "threatweaver.model.Asset", "name": "conf"})
}

fn operation(name: &str, args: &[Value]) -> Value {
    json!({"op": name, "args": args})
}

fn literal(value: Value) -> Value {
    json!({"op": "lit", "value": value})
}

fn integer(n: i64) -> Value {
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
        .map(|(index, confidentiality_level)| {
            let props = match confidentiality_level {
                Some(v) => json!({"conf": level(v)}),
                None => json!({}),
            };
            json!({"id": format!("d{index}"), "name": "D", "description": "",
                   "types": ["threatweaver.model.Asset"], "schema": "threatweaver.model.Asset", "props": props})
        })
        .collect();
    let data: Vec<String> = (0..levels.len()).map(|index| format!("d{index}")).collect();
    let element = |id: &str, ty: &str, schema: &str, props: Value| {
        json!({"id": id, "name": id, "description": "",
               "types": ["threatweaver.model.Element", ty], "schema": schema,
               "props": props, "component": null, "boundary": null,
               "controls": [], "assets": []})
    };
    let mut flow = element("f", FLOW, "t.Empty", json!({}));
    flow["flow"] = json!({"source": "a", "destination": "b", "data": data, "pair": null});
    let mut store = element("db", DATA_STORE, "t.Empty", json!({}));
    store["store"] = json!({"data": data});
    let mut ir = minimal();
    ir["schemas"] = json!([
        {"id": "t.Empty", "mro": ["t.Empty"], "fields": []},
        {"id": "threatweaver.model.Asset", "mro": ["threatweaver.model.Asset"], "fields": [
            {"name": "conf", "type": {"type": "enum", "id": "t.Level"}, "required": false}]},
        {"id": "t.P", "mro": ["t.P"], "fields": [
            {"name": "b", "type": {"type": "bool"}, "required": false},
            {"name": "n", "type": {"type": "int"}, "required": false},
            {"name": "x", "type": {"type": "float"}, "required": false},
            {"name": "s", "type": {"type": "str"}, "required": false},
            {"name": "lvl", "type": {"type": "enum", "id": "t.Level"}, "required": false},
            {"name": "o", "type": {"type": "optional", "item": {"type": "int"}},
             "required": false},
            {"name": "ob", "type": {"type": "optional", "item": {"type": "bool"}},
             "required": false},
            {"name": "ol", "type": {"type": "optional", "item":
                {"type": "list", "item": {"type": "int"}}}, "required": false},
            {"name": "dflt", "type": {"type": "bool"}, "required": false,
             "default": {"type": "bool", "value": true}}
        ]}
    ]);
    ir["assets"] = json!(assets);
    ir["elements"] = json!([
        element("a", EXTERNAL, "t.Empty", json!({})),
        element("b", EXTERNAL, "t.Empty", json!({})),
        element("p", PROCESS, "t.P", props),
        flow,
        store,
    ]);
    ir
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
    let analysis = run(ir);
    match analysis
        .threats
        .iter()
        .find(|threat| threat.element_id == element)
    {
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
    assert_eq!(
        on_process(json!({"b": boolean(true)}), property("b")),
        Threat
    );
    assert_eq!(
        on_process(json!({"b": boolean(false)}), property("b")),
        None
    );
    assert_eq!(on_process(json!({}), property("b")), Undecided);
    assert_eq!(
        on_process(json!({}), operation("not", &[property("b")])),
        Undecided
    );
    assert_eq!(
        on_process(
            json!({"b": boolean(false)}),
            operation("not", &[property("b")])
        ),
        Threat
    );
}

#[test]
fn and_and_or_decide_around_an_unknown_side() {
    use Outcome::*;
    let unset = || json!({});
    let always = || literal(boolean(true));
    let never = || literal(boolean(false));
    assert_eq!(
        on_process(unset(), operation("and", &[property("b"), never()])),
        None
    );
    assert_eq!(
        on_process(unset(), operation("and", &[never(), property("b")])),
        None
    );
    assert_eq!(
        on_process(unset(), operation("and", &[property("b"), always()])),
        Undecided
    );
    assert_eq!(
        on_process(unset(), operation("or", &[property("b"), always()])),
        Threat
    );
    assert_eq!(
        on_process(unset(), operation("or", &[always(), property("b")])),
        Threat
    );
    assert_eq!(
        on_process(unset(), operation("or", &[property("b"), never()])),
        Undecided
    );
    assert_eq!(
        on_process(unset(), operation("or", &[never(), never()])),
        None
    );
}

#[test]
fn a_rule_without_condition_matches_every_element_of_its_type() {
    let ir = with_rule(base(json!({}), &[]), EXTERNAL, "t.Empty", Value::Null);
    let analysis = run(&ir);
    let ids: Vec<&str> = analysis
        .threats
        .iter()
        .map(|threat| threat.id.as_str())
        .collect();
    assert_eq!(ids, ["r@a", "r@b"]);
}

#[test]
fn a_type_that_is_repeated_in_the_chain_gives_one_threat() {
    let mut ir = base(json!({}), &[]);
    let expected = run(&with_rule(ir.clone(), PROCESS, "t.P", Value::Null)).threats_json();
    let types = json!([PROCESS, "threatweaver.model.Element", PROCESS]);
    ir["elements"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|element| element["id"] == "p")
        .unwrap()["types"] = types;
    let threats = run(&with_rule(ir, PROCESS, "t.P", Value::Null)).threats_json();
    assert!(threats.contains("r@p"));
    assert_eq!(threats, expected);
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
    let with_n = |value| json!({"n": integer(value)});
    let compare_n =
        |name: &str, right: i64| operation(name, &[property("n"), literal(integer(right))]);
    for (name, below, equal, above) in [
        ("eq", None, Threat, None),
        ("ne", Threat, None, Threat),
        ("lt", Threat, None, None),
        ("le", Threat, Threat, None),
        ("gt", None, None, Threat),
        ("ge", None, Threat, Threat),
    ] {
        assert_eq!(
            on_process(with_n(1), compare_n(name, 2)),
            below,
            "1 {name} 2"
        );
        assert_eq!(
            on_process(with_n(2), compare_n(name, 2)),
            equal,
            "2 {name} 2"
        );
        assert_eq!(
            on_process(with_n(3), compare_n(name, 2)),
            above,
            "3 {name} 2"
        );
        assert_eq!(
            on_process(json!({}), compare_n(name, 2)),
            Undecided,
            "unset {name} 2"
        );
    }
}

#[test]
fn ints_and_floats_compare_by_value() {
    use Outcome::*;
    let float_props = json!({"x": {"type": "float", "value": 2.5}});
    assert_eq!(
        on_process(
            float_props.clone(),
            operation("gt", &[property("x"), literal(integer(2))])
        ),
        Threat
    );
    assert_eq!(
        on_process(
            float_props,
            operation("lt", &[property("x"), literal(integer(2))])
        ),
        None
    );
    let one = json!({"n": integer(1)});
    let float_one = literal(json!({"type": "float", "value": 1.0}));
    assert_eq!(
        on_process(one, operation("eq", &[property("n"), float_one])),
        Threat
    );
}

#[test]
fn neighboring_floats_are_told_apart() {
    use Outcome::*;
    let float = |value: f64| json!({"type": "float", "value": value});
    let below_one = 0.999_999_999_999_999_9;
    for (value, operand, less, equal) in [
        (below_one, 1.0, Threat, None),
        (1.0, below_one, None, None),
        (below_one, below_one, None, Threat),
        (-below_one, -1.0, None, None),
        (5e-324, 0.0, None, None),
    ] {
        let on_value = |name: &str| {
            on_process(
                json!({"x": float(value)}),
                operation(name, &[property("x"), literal(float(operand))]),
            )
        };
        assert_eq!(on_value("lt"), less, "{value} < {operand}");
        assert_eq!(on_value("eq"), equal, "{value} == {operand}");
    }
}

#[test]
fn strings_compare_and_order_lexically() {
    use Outcome::*;
    let str_props = json!({"s": {"type": "str", "value": "https"}});
    let literal_str = |text: &str| literal(json!({"type": "str", "value": text}));
    assert_eq!(
        on_process(
            str_props.clone(),
            operation("eq", &[property("s"), literal_str("https")])
        ),
        Threat
    );
    assert_eq!(
        on_process(
            str_props.clone(),
            operation("eq", &[property("s"), literal_str("http")])
        ),
        None
    );
    assert_eq!(
        on_process(
            str_props,
            operation("gt", &[property("s"), literal_str("http")])
        ),
        Threat
    );
}

#[test]
fn enums_order_by_their_number_not_their_name() {
    use Outcome::*;
    // By name, "HIGH" < "LOW". By number, 3 > 1.
    let high = json!({"lvl": level("HIGH")});
    assert_eq!(
        on_process(
            high.clone(),
            operation("gt", &[property("lvl"), literal(level("LOW"))])
        ),
        Threat
    );
    assert_eq!(
        on_process(
            high,
            operation("eq", &[property("lvl"), literal(level("LOW"))])
        ),
        None
    );
}

#[test]
fn none_equals_only_none() {
    use Outcome::*;
    let none = || json!({"o": {"type": "none"}});
    let lit_none = || literal(json!({"type": "none"}));
    assert_eq!(
        on_process(none(), operation("eq", &[property("o"), lit_none()])),
        Threat
    );
    assert_eq!(
        on_process(
            none(),
            operation("eq", &[property("o"), literal(integer(1))])
        ),
        None
    );
    assert_eq!(
        on_process(
            json!({"o": integer(1)}),
            operation("eq", &[property("o"), lit_none()])
        ),
        None
    );
    assert_eq!(
        on_process(json!({}), operation("eq", &[property("o"), lit_none()])),
        Undecided
    );
}

#[test]
fn in_a_list() {
    use Outcome::*;
    let list = literal(json!({"type": "list", "items": [integer(1), integer(2)]}));
    let is_in = || operation("in", &[property("n"), list.clone()]);
    assert_eq!(on_process(json!({"n": integer(2)}), is_in()), Threat);
    assert_eq!(on_process(json!({"n": integer(3)}), is_in()), None);
    assert_eq!(on_process(json!({}), is_in()), Undecided);
}

#[test]
fn is_set_is_never_unknown() {
    use Outcome::*;
    let is_set = |name: &str| operation("is_set", &[property(name)]);
    assert_eq!(on_process(json!({}), is_set("n")), None);
    assert_eq!(on_process(json!({"n": integer(0)}), is_set("n")), Threat);
    // A default counts as set, and so does `none` of an optional property.
    assert_eq!(on_process(json!({}), is_set("dflt")), Threat);
    assert_eq!(
        on_process(json!({"o": {"type": "none"}}), is_set("o")),
        Threat
    );
    // So it can exclude elements whose data is missing.
    let guarded = operation("and", &[is_set("b"), operation("not", &[property("b")])]);
    assert_eq!(on_process(json!({}), guarded), None);
}

#[test]
fn a_default_is_used_and_a_set_value_wins_over_it() {
    use Outcome::*;
    let not_dflt = || operation("not", &[property("dflt")]);
    assert_eq!(on_process(json!({}), not_dflt()), None);
    assert_eq!(
        on_process(json!({"dflt": boolean(false)}), not_dflt()),
        Threat
    );
}

// -- relations ----------------------------------------------------------------

fn high_conf() -> Value {
    operation("ge", &[confidentiality(), literal(level("HIGH"))])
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
    let analysis = run(&ir);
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
    let ir = with_rule(base(json!({}), &[]), PROCESS, "t.P", literal(integer(1)));
    let problems = problems(&ir);
    assert_eq!(
        problems,
        ["rule 'r': the condition must be a bool, got int"]
    );
}

#[test]
fn enums_of_different_types_cannot_be_ordered() {
    let mut ir = base(json!({"lvl": level("HIGH")}), &[]);
    push(
        &mut ir,
        "enums",
        json!({"id": "t.Other", "variants": [{"name": "HIGH", "value": 3}]}),
    );
    let other = literal(json!({"type": "enum", "id": "t.Other", "variant": "HIGH"}));
    let ir = with_rule(
        ir,
        PROCESS,
        "t.P",
        operation("ge", &[property("lvl"), other]),
    );
    let problems = problems(&ir);
    assert_eq!(
        problems,
        ["rule 'r': can't order enum t.Level and enum t.Other"]
    );
}

// -- empty lists, redeclared defaults and types that never fit ----------------

#[test]
fn nothing_is_in_an_empty_list_even_for_an_unset_needle() {
    use Outcome::*;
    let empty = literal(json!({"type": "list", "items": []}));
    assert_eq!(
        on_process(json!({}), operation("in", &[property("n"), empty.clone()])),
        None
    );
    assert_eq!(
        on_process(
            json!({}),
            operation("not", &[operation("in", &[property("n"), empty])])
        ),
        Threat
    );
}

#[test]
fn a_subclass_can_redeclare_a_default() {
    use Outcome::*;
    let mut ir = base(json!({}), &[]);
    push(
        &mut ir,
        "schemas",
        json!(
            {"id": "t.Safe", "mro": ["t.Safe", "t.P"], "fields": [
                {"name": "b", "type": {"type": "bool"}, "required": false,
                 "default": {"type": "bool", "value": true}}]}
        ),
    );
    ir["elements"][2]["schema"] = json!("t.Safe");
    // `b` is declared by t.P without a default, t.Safe makes it true. The
    // expression names t.P, the value comes from the schema of the element.
    let ir = with_rule(ir, PROCESS, "t.Safe", operation("not", &[property("b")]));
    assert_eq!(outcome(&ir, "p"), None);
    let is_set = operation("is_set", &[property("b")]);
    let mut ir = ir;
    ir["rules"][0]["when"] = is_set;
    assert_eq!(outcome(&ir, "p"), Threat);
}

#[test]
fn ordering_an_optional_that_is_none_is_undecided_but_it_is_set() {
    use Outcome::*;
    let none = json!({"o": {"type": "none"}});
    let ge = || operation("ge", &[property("o"), literal(integer(3))]);
    assert_eq!(on_process(none.clone(), ge()), Undecided);
    assert_eq!(
        on_process(none.clone(), operation("is_set", &[property("o")])),
        Threat
    );
    assert_eq!(on_process(json!({"o": integer(5)}), ge()), Threat);
    assert_eq!(on_process(json!({"o": integer(1)}), ge()), None);
    // Equality with none is decided.
    let is_none = operation("eq", &[property("o"), literal(json!({"type": "none"}))]);
    assert_eq!(on_process(none, is_none.clone()), Threat);
    assert_eq!(on_process(json!({"o": integer(5)}), is_none), None);
}

#[test]
fn an_optional_bool_that_is_none_is_unknown_as_a_condition() {
    use Outcome::*;
    let on_none = |when: Value| on_process(json!({"ob": {"type": "none"}}), when);
    let flag = || property("ob");
    let truth = |value: bool| literal(boolean(value));
    assert_eq!(on_none(flag()), Undecided);
    assert_eq!(on_none(operation("not", &[flag()])), Undecided);
    for (name, other, expected) in [
        ("and", true, Undecided),
        ("and", false, None),
        ("or", true, Threat),
        ("or", false, Undecided),
    ] {
        let left = operation(name, &[flag(), truth(other)]);
        assert_eq!(on_none(left), expected, "none {name} {other}");
        let right = operation(name, &[truth(other), flag()]);
        assert_eq!(on_none(right), expected, "{other} {name} none");
    }
    // Equality and is_set are decided.
    let is_none = operation("eq", &[flag(), literal(json!({"type": "none"}))]);
    assert_eq!(on_none(is_none), Threat);
    assert_eq!(on_none(operation("eq", &[flag(), truth(true)])), None);
    assert_eq!(on_none(operation("is_set", &[flag()])), Threat);
}

#[test]
fn nothing_is_known_about_a_list_that_is_none() {
    use Outcome::*;
    let is_in = || operation("in", &[property("n"), property("ol")]);
    let props = |list: Value| json!({"n": integer(1), "ol": list});
    assert_eq!(
        on_process(props(json!({"type": "none"})), is_in()),
        Undecided
    );
    let list = json!({"type": "list", "items": [integer(1)]});
    assert_eq!(on_process(props(list), is_in()), Threat);
}

#[test]
fn a_literal_none_is_no_condition() {
    let none = || literal(json!({"type": "none"}));
    for (when, expected) in [
        (none(), "the condition must be a bool, got none"),
        (operation("not", &[none()]), "'not' needs a bool, got none"),
        (
            operation("or", &[property("ob"), none()]),
            "'or' needs a bool, got none",
        ),
        (
            operation("and", &[none(), property("ob")]),
            "'and' needs a bool, got none",
        ),
    ] {
        let ir = with_rule(base(json!({}), &[]), PROCESS, "t.P", when);
        assert_eq!(problems(&ir), [format!("rule 'r': {expected}")]);
    }
}

#[test]
fn a_type_error_is_found_even_if_no_element_matches_the_rule() {
    let when = operation(
        "eq",
        &[property("n"), literal(json!({"type": "str", "value": "x"}))],
    );
    let ir = with_rule(base(json!({}), &[]), "t.NoSuchType", "t.P", when);
    assert_eq!(problems(&ir), ["rule 'r': can't compare int with str"]);
}

#[test]
fn a_type_error_does_not_depend_on_the_data() {
    let when = operation(
        "eq",
        &[property("n"), literal(json!({"type": "str", "value": "x"}))],
    );
    for props in [json!({}), json!({"n": integer(3)})] {
        let ir = with_rule(base(props, &[]), PROCESS, "t.P", when.clone());
        assert_eq!(problems(&ir), ["rule 'r': can't compare int with str"]);
    }
}

#[test]
fn types_of_conditions_are_checked() {
    let bool_property = || property("b");
    let int_property = || property("n");
    let cases: [(Value, &str); 6] = [
        (
            operation("and", &[bool_property(), int_property()]),
            "rule 'r': 'and' needs a bool, got int",
        ),
        (
            operation("not", &[int_property()]),
            "rule 'r': 'not' needs a bool, got int",
        ),
        (
            operation("lt", &[bool_property(), bool_property()]),
            "rule 'r': can't order bool and bool",
        ),
        (
            operation("in", &[int_property(), int_property()]),
            "rule 'r': 'in' needs a list, got int",
        ),
        (
            operation(
                "in",
                &[
                    int_property(),
                    literal(json!({"type": "list", "items": [
                {"type": "str", "value": "a"}]})),
                ],
            ),
            "rule 'r': can't look for int in a list of str",
        ),
        (
            operation("ge", &[int_property(), literal(json!({"type": "none"}))]),
            "rule 'r': can't order int and none",
        ),
    ];
    for (when, expected) in cases {
        let ir = with_rule(base(json!({}), &[]), PROCESS, "t.P", when);
        assert_eq!(problems(&ir), [expected]);
    }
}

#[test]
fn numbers_and_none_fit_in_comparisons() {
    // int with float, anything with none.
    let ir = |when| with_rule(base(json!({}), &[]), PROCESS, "t.P", when);
    let float = literal(json!({"type": "float", "value": 1.5}));
    run(&ir(operation("lt", &[property("n"), float])));
    let none = literal(json!({"type": "none"}));
    run(&ir(operation("eq", &[property("s"), none])));
}

// -- rules are checked against the elements they apply to ----------------------

#[test]
fn a_list_literal_may_start_with_none() {
    use Outcome::*;
    let list = |items: Value| literal(json!({"type": "list", "items": items}));
    let first_none = json!([{"type": "none"}, integer(1)]);
    let last_none = json!([integer(1), {"type": "none"}]);
    for items in [first_none, last_none] {
        let is_in = || operation("in", &[property("o"), list(items.clone())]);
        assert_eq!(on_process(json!({"o": integer(1)}), is_in()), Threat);
        assert_eq!(on_process(json!({"o": {"type": "none"}}), is_in()), Threat);
        assert_eq!(on_process(json!({"o": integer(2)}), is_in()), None);
    }
    // A list of nothing but none has no item type.
    let only_none = list(json!([{"type": "none"}]));
    assert_eq!(
        on_process(
            json!({"o": {"type": "none"}}),
            operation("in", &[property("o"), only_none])
        ),
        Threat
    );
}

/// The model of `base` with a property `nested` of `t.P`: a list of lists of
/// lists of int, with this value.
fn with_nested(value: Value) -> Value {
    let mut ir = base(json!({"nested": value}), &[]);
    let list = |item: Value| json!({"type": "list", "item": item});
    ir["schemas"][2]["fields"].as_array_mut().unwrap().push(
        json!({"name": "nested", "type": list(list(list(json!({"type": "int"})))),
               "required": false}),
    );
    ir
}

#[test]
fn the_type_of_a_nested_list_literal_does_not_depend_on_its_order() {
    let list = |items: &[Value]| json!({"type": "list", "items": items});
    let text = || json!({"type": "str", "value": "x"});
    let none = || json!({"type": "none"});
    let one = || list(&[list(&[list(&[integer(1)])])]);
    let check = |operand: Value| {
        let when = operation("eq", &[property("nested"), literal(operand)]);
        with_rule(with_nested(one()), PROCESS, "t.P", when)
    };
    // An empty list, or one of nothing but none, says nothing about its items.
    for (open, typed) in [
        (list(&[]), list(&[list(&[text()])])),
        (list(&[list(&[])]), list(&[list(&[text()])])),
        (list(&[list(&[none()])]), list(&[list(&[text()])])),
    ] {
        for items in [[open.clone(), typed.clone()], [typed, open]] {
            assert_eq!(
                problems(&check(list(&items))),
                ["rule 'r': can't compare list of list of list of int with \
                  list of list of list of str"],
                "{items:?}"
            );
        }
    }
    // Inside a single item, too.
    let inner = list(&[list(&[list(&[]), list(&[text()])])]);
    assert_eq!(problems(&check(inner)).len(), 1);
}

#[test]
fn a_nested_list_literal_that_mixes_types_is_a_problem_after_an_empty_list() {
    let list = |items: &[Value]| json!({"type": "list", "items": items});
    let text = list(&[json!({"type": "str", "value": "x"})]);
    let number = list(&[integer(1)]);
    let operand = list(&[list(&[list(&[]), number, text])]);
    let when = operation("eq", &[property("nested"), literal(operand)]);
    let ir = with_rule(with_nested(list(&[])), PROCESS, "t.P", when);
    assert_eq!(
        problems(&ir),
        ["rule 'r': a list mixes list of int and list of str"]
    );
}

#[test]
fn a_list_literal_may_mix_ints_and_floats() {
    use Outcome::*;
    let list = |items: &[Value]| json!({"type": "list", "items": items});
    let float = || json!({"type": "float", "value": 2.5});
    for items in [[integer(1), float()], [float(), integer(1)]] {
        for (name, value, expected) in [
            ("n", integer(1), Threat),
            ("n", integer(2), None),
            ("x", float(), Threat),
        ] {
            let when = operation("in", &[property(name), literal(list(&items))]);
            assert_eq!(on_process(json!({name: value}), when), expected);
        }
        // The first number names the type in a message.
        let when = operation("in", &[property("s"), literal(list(&items))]);
        let first = items[0]["type"].as_str().unwrap();
        assert_eq!(
            problems(&with_rule(base(json!({}), &[]), PROCESS, "t.P", when)),
            [format!("rule 'r': can't look for str in a list of {first}")]
        );
    }
    let nested = list(&[list(&[list(&[integer(1)]), list(&[float()])])]);
    let when = operation("eq", &[property("nested"), literal(nested)]);
    let value = list(&[list(&[list(&[integer(1)])])]);
    assert_eq!(
        outcome(&with_rule(with_nested(value), PROCESS, "t.P", when), "p"),
        None
    );
}

#[test]
fn a_derived_value_of_a_type_the_target_does_not_have_is_reported_once() {
    let crosses = json!({"op": "derived", "owner": FLOW, "name": "crosses_boundary"});
    let ir = with_rule(base(json!({}), &[]), PROCESS, "t.P", crosses);
    assert_eq!(
        problems(&ir),
        [
            "rule 'r': a value of threatweaver.model.Flow is used, but 'p' is not a \
          threatweaver.model.Flow"
        ]
    );
}

#[test]
fn a_relation_of_a_type_the_target_does_not_have_is_reported() {
    let any = quantifier("any", FLOW, literal(boolean(true)));
    let ir = with_rule(base(json!({}), &[]), PROCESS, "t.P", any);
    assert_eq!(
        problems(&ir),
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
    let ir = with_rule(
        base(json!({}), &[]),
        EXTERNAL,
        "t.P",
        literal(boolean(true)),
    );
    assert_eq!(
        problems(&ir),
        ["rule 'r': the schema 't.Empty' of 'a' doesn't derive from 't.P' (and 1 more)"]
    );
}

#[test]
fn a_reference_is_not_a_condition() {
    let reference = literal(json!({"type": "ref", "kind": "element", "value": "p"}));
    let ir = with_rule(base(json!({}), &[]), PROCESS, "t.P", reference);
    assert_eq!(
        problems(&ir),
        ["rule 'r': references can't be used in conditions"]
    );
}

#[test]
fn a_rule_that_matches_no_element_has_nothing_to_evaluate() {
    // The checks against elements need elements. Types are still checked.
    let crosses = json!({"op": "derived", "owner": FLOW, "name": "crosses_boundary"});
    let ir = with_rule(base(json!({}), &[]), "t.NoSuchType", "t.P", crosses);
    assert!(run(&ir).threats.is_empty());
}
