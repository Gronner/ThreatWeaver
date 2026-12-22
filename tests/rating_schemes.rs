//! Rating schemes written in the combination vocabulary, against the golden
//! IR of the web shop: the worked example of
//! `docs/milestones/v1/rating-schemes.md` (sections 1 and 3, variations 1 to 6
//! and 18 to 21) and the weights of the scales.

use _core::analysis::{Analysis, analyze};
use serde_json::{Value, json};

const TAMPERING: &str = "STRIDE.T.flow-tampering@f-order";
const DISCLOSURE: &str = "STRIDE.I.unencrypted-confidential-flow@f-order";
const REPUDIATION: &str = "STRIDE.R.no-audit-logging@orders/api";

const LIKELIHOOD: &str = "model.Likelihood";
const IMPACT: &str = "model.Impact";
const ACME_LEVEL: &str = "model.AcmeLevel";
const EXPOSURE: &str = "model.Exposure";
const HARM: &str = "model.Harm";
const RISK_LEVEL: &str = "threatweaver.rating.RiskLevel";

fn golden() -> Value {
    serde_json::from_str(include_str!("data/webshop.ir.json")).expect("the golden file is JSON")
}

fn run(ir: &Value) -> Analysis {
    analyze(&ir.to_string()).unwrap_or_else(|problems| panic!("problems: {problems:#?}"))
}

fn problems(ir: &Value) -> Vec<String> {
    analyze(&ir.to_string()).expect_err("the IR should be invalid")
}

fn threats(analysis: &Analysis) -> Vec<Value> {
    serde_json::from_str(&analysis.threats_json()).unwrap()
}

fn threat(analysis: &Analysis, id: &str) -> Value {
    threats(analysis)
        .into_iter()
        .find(|threat| threat["id"] == id)
        .unwrap_or_else(|| panic!("no threat {id}"))
}

fn eliminated(analysis: &Analysis) -> Vec<Value> {
    serde_json::from_str(&analysis.eliminated_json()).unwrap()
}

fn enum_definition(id: &str, variants: &[(&str, i64)]) -> Value {
    json!({"id": id, "variants": variants.iter()
        .map(|(name, value)| json!({"name": name, "value": value}))
        .collect::<Vec<_>>()})
}

fn member(id: &str, variant: &str) -> Value {
    json!({"type": "enum", "id": id, "variant": variant})
}

fn number(value: i64) -> Value {
    json!({"type": "int", "value": value})
}

fn factor(name: &str) -> Value {
    json!({"op": "factor", "name": name})
}

fn add_enum(ir: &mut Value, definition: Value) {
    ir["enums"].as_array_mut().unwrap().push(definition);
}

fn add_acme_scales(ir: &mut Value) {
    add_enum(
        ir,
        enum_definition(
            LIKELIHOOD,
            &[("RARE", 1), ("UNLIKELY", 2), ("POSSIBLE", 3), ("LIKELY", 4)],
        ),
    );
    add_enum(
        ir,
        enum_definition(
            IMPACT,
            &[("MINOR", 1), ("MODERATE", 2), ("MAJOR", 3), ("SEVERE", 4)],
        ),
    );
    add_enum(
        ir,
        enum_definition(
            ACME_LEVEL,
            &[("LOW", 1), ("MEDIUM", 2), ("HIGH", 3), ("CRITICAL", 4)],
        ),
    );
}

/// Section 1 of the worked example: the 4×4 matrix with the organization's own
/// levels, without `NONE`.
fn acme_risk() -> Value {
    let rows = [
        ("RARE", ["LOW", "LOW", "MEDIUM", "MEDIUM"]),
        ("UNLIKELY", ["LOW", "MEDIUM", "MEDIUM", "HIGH"]),
        ("POSSIBLE", ["MEDIUM", "MEDIUM", "HIGH", "CRITICAL"]),
        ("LIKELY", ["MEDIUM", "HIGH", "CRITICAL", "CRITICAL"]),
    ];
    let cells: Vec<Value> = rows
        .iter()
        .map(|(variant, results)| {
            json!({"variant": variant,
                   "results": results.iter().map(|level| member(ACME_LEVEL, level)).collect::<Vec<_>>()})
        })
        .collect();
    json!({"id": "acme.risk-4x4", "kind": "composed", "levels": ACME_LEVEL,
           "factors": [{"name": "likelihood", "scale": LIKELIHOOD},
                       {"name": "impact", "scale": IMPACT}],
           "level": {"op": "matrix", "row": factor("likelihood"),
                     "column": factor("impact"), "cells": cells},
           "value": null})
}

fn acme_model() -> Value {
    let mut ir = golden();
    add_acme_scales(&mut ir);
    ir["rating_scheme"] = acme_risk();
    ir["assessment"] = json!([]);
    ir
}

fn rated_factor(scale: &str, variant: &str, rationale: &str) -> Value {
    json!({"value": member(scale, variant), "rationale": rationale})
}

fn acme_rating(likelihood: &str, impact: &str) -> Value {
    json!({"factors": {
        "likelihood": rated_factor(LIKELIHOOD, likelihood, "Orders cross the internet."),
        "impact": rated_factor(IMPACT, impact, "A changed order ships to the wrong address."),
    }})
}

fn entry(threat: &str, rating: Value, treatment: Value) -> Value {
    json!({"threat": threat, "triage": null, "rating": rating,
           "treatment": treatment, "verification": null})
}

fn mitigate(residual: Value) -> Value {
    json!({"kind": "mitigate", "assumptions": [], "rationale": "Signed orders.",
           "residual": residual, "controls": [], "references": []})
}

fn eliminate(residual: Value) -> Value {
    json!({"kind": "eliminate", "assumptions": [], "rationale": "Audit logging is on.",
           "change_reference": "ADR-12", "residual": residual, "references": []})
}

fn set_entries(ir: &mut Value, entries: Vec<Value>) {
    ir["assessment"] = Value::Array(entries);
}

fn names(rating: &Value) -> Vec<&str> {
    rating["factors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|factor| factor["name"].as_str().unwrap())
        .collect()
}

// -- section 1: a matrix with the organization's own levels ------------------

#[test]
fn a_matrix_gives_the_level_and_the_residual_changes_one_factor() {
    let mut ir = acme_model();
    let residual = json!({"factors": {
        "likelihood": rated_factor(LIKELIHOOD, "RARE", "Changing an order needs the key."),
    }});
    set_entries(
        &mut ir,
        vec![
            entry(
                TAMPERING,
                acme_rating("POSSIBLE", "MAJOR"),
                mitigate(residual),
            ),
            entry(DISCLOSURE, acme_rating("LIKELY", "SEVERE"), Value::Null),
        ],
    );
    let analysis = run(&ir);
    let tampering = threat(&analysis, TAMPERING);
    assert_eq!(tampering["rating"]["level"]["variant"], "HIGH");
    assert_eq!(tampering["rating"]["level"]["scale"], ACME_LEVEL);
    assert_eq!(tampering["rating"]["value"], Value::Null);
    assert_eq!(tampering["rating"]["vector"], Value::Null);
    assert_eq!(tampering["residual"]["level"]["variant"], "MEDIUM");
    // The factors keep the order of the scheme, not the alphabetical one.
    assert_eq!(names(&tampering["rating"]), ["likelihood", "impact"]);
    assert_eq!(names(&tampering["residual"]), ["likelihood", "impact"]);
    let changed: Vec<(&str, bool)> = tampering["residual"]["factors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|factor| {
            (
                factor["variant"].as_str().unwrap(),
                factor["changed"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(changed, [("RARE", true), ("MAJOR", false)]);
    // The unchanged factor keeps its original rationale.
    assert_eq!(
        tampering["residual"]["factors"][1]["rationale"],
        "A changed order ships to the wrong address."
    );
    assert_eq!(
        threat(&analysis, DISCLOSURE)["rating"]["level"]["variant"],
        "CRITICAL"
    );
}

#[test]
fn an_elimination_without_a_residual_has_no_factors_and_the_lowest_level() {
    // Variations 1 and 2: the lowest level is `LOW` here, not `NONE`.
    let mut ir = acme_model();
    set_entries(
        &mut ir,
        vec![
            entry(REPUDIATION, Value::Null, eliminate(Value::Null)),
            entry(
                TAMPERING,
                acme_rating("LIKELY", "MINOR"),
                eliminate(Value::Null),
            ),
        ],
    );
    let analysis = run(&ir);
    for id in [REPUDIATION, TAMPERING] {
        let residual = &threat(&analysis, id)["residual"];
        assert_eq!(residual["factors"], json!([]), "{id}");
        assert_eq!(residual["level"]["variant"], "LOW", "{id}");
        assert_eq!(residual["level"]["scale"], ACME_LEVEL, "{id}");
        assert_eq!(residual["value"], Value::Null, "{id}");
    }
}

#[test]
fn an_elimination_with_a_residual_is_computed_like_any_other() {
    // Variation 3.
    let mut ir = acme_model();
    let residual = json!({"factors": {
        "likelihood": rated_factor(LIKELIHOOD, "UNLIKELY", "Rarely."),
    }});
    set_entries(
        &mut ir,
        vec![entry(
            TAMPERING,
            acme_rating("LIKELY", "MODERATE"),
            eliminate(residual),
        )],
    );
    let found = threat(&run(&ir), TAMPERING);
    // UNLIKELY × MODERATE
    assert_eq!(found["residual"]["level"]["variant"], "MEDIUM");
    assert_eq!(names(&found["residual"]), ["likelihood", "impact"]);
    assert_eq!(found["residual"]["factors"][0]["changed"], true);
    assert_eq!(found["residual"]["factors"][1]["changed"], false);
}

#[test]
fn the_simple_scheme_eliminates_to_none_without_factors() {
    // Variation 4.
    let mut ir = golden();
    let tampering = ir["assessment"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["threat"] == TAMPERING)
        .unwrap();
    tampering["treatment"] = eliminate(Value::Null);
    tampering["verification"] = Value::Null;
    let found = threat(&run(&ir), TAMPERING);
    assert_eq!(found["residual"]["factors"], json!([]));
    assert_eq!(found["residual"]["level"]["variant"], "NONE");
    assert_eq!(found["residual"]["level"]["scale"], RISK_LEVEL);
}

#[test]
fn an_eliminated_threat_without_a_rating_has_the_same_residual() {
    let mut ir = acme_model();
    set_entries(
        &mut ir,
        vec![entry(
            "STRIDE.I.unencrypted-flow@f-debug-port",
            Value::Null,
            eliminate(Value::Null),
        )],
    );
    let found = eliminated(&run(&ir));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["residual"]["level"]["variant"], "LOW");
    assert_eq!(found[0]["residual"]["factors"], json!([]));
}

#[test]
fn the_rows_of_a_matrix_are_checked() {
    // Variations 5 and 6, as the core sees them.
    let mut ir = acme_model();
    ir["rating_scheme"]["level"]["cells"][0]["results"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert_eq!(
        problems(&ir),
        [format!(
            "rating scheme 'acme.risk-4x4', level: the row of 'RARE' has 3 cells, '{IMPACT}' has \
             4 members"
        )]
    );
    let mut ir = acme_model();
    ir["rating_scheme"]["level"]["cells"]
        .as_array_mut()
        .unwrap()
        .remove(3);
    assert_eq!(
        problems(&ir),
        ["rating scheme 'acme.risk-4x4', level: the matrix has no entry for 'LIKELY'"]
    );
    let mut ir = acme_model();
    ir["rating_scheme"]["level"]["cells"][1]["variant"] = json!("RARE");
    assert_eq!(
        problems(&ir),
        [
            "rating scheme 'acme.risk-4x4', level: the matrix has 'RARE' twice",
            "rating scheme 'acme.risk-4x4', level: the matrix has no entry for 'UNLIKELY'",
        ]
    );
}

#[test]
fn the_scales_of_a_scheme_have_unique_weights() {
    let mut ir = acme_model();
    ir["enums"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|definition| definition["id"] == ACME_LEVEL)
        .unwrap()["variants"][1]["value"] = json!(1);
    let found = problems(&ir);
    assert_eq!(
        found,
        [format!(
            "rating scheme 'acme.risk-4x4': the scale '{ACME_LEVEL}' gives the variants 'LOW', \
             'MEDIUM' the same weight 1"
        )]
    );
}

#[test]
fn the_level_has_to_be_on_the_level_scale() {
    let mut ir = acme_model();
    // The matrix gives members of another scale than the declared level scale.
    ir["rating_scheme"]["levels"] = json!(RISK_LEVEL);
    let found = problems(&ir);
    assert_eq!(
        found,
        [format!(
            "rating scheme 'acme.risk-4x4', level: the level must give a member of the level \
             scale '{RISK_LEVEL}'"
        )]
    );
}

// -- section 3: a custom scheme with a risk value ----------------------------

fn custom_model() -> Value {
    let mut ir = golden();
    add_enum(
        &mut ir,
        enum_definition(
            EXPOSURE,
            &[
                ("REMOTE", 1),
                ("LIMITED", 2),
                ("MODERATE", 3),
                ("LIKELY", 4),
                ("CERTAIN", 5),
            ],
        ),
    );
    add_enum(
        &mut ir,
        enum_definition(
            HARM,
            &[
                ("NEGLIGIBLE", 1),
                ("NOTICEABLE", 2),
                ("SERIOUS", 3),
                ("GRAVE", 4),
                ("DISASTROUS", 5),
            ],
        ),
    );
    let table = [
        [1, 1, 1, 2, 2],
        [1, 1, 2, 2, 3],
        [1, 2, 2, 3, 4],
        [1, 2, 3, 4, 5],
        [2, 3, 4, 5, 5],
    ];
    let exposures = ["REMOTE", "LIMITED", "MODERATE", "LIKELY", "CERTAIN"];
    let cells: Vec<Value> = exposures
        .iter()
        .zip(table)
        .map(|(variant, row)| {
            json!({"variant": variant,
                   "results": row.iter().map(|value| number(*value)).collect::<Vec<_>>()})
        })
        .collect();
    let risk_value = json!({"op": "matrix", "row": factor("exposure"),
        "column": {"op": "max", "args": [factor("safety"), factor("financial")]},
        "cells": cells});
    ir["rating_scheme"] = json!({
        "id": "acme.risk-5x5", "kind": "composed", "levels": RISK_LEVEL,
        "factors": [{"name": "exposure", "scale": EXPOSURE},
                    {"name": "safety", "scale": HARM},
                    {"name": "financial", "scale": HARM}],
        "level": {"op": "thresholds", "arg": risk_value, "below": member(RISK_LEVEL, "NONE"),
                  "bounds": [{"at_least": 1, "result": member(RISK_LEVEL, "LOW")},
                             {"at_least": 3, "result": member(RISK_LEVEL, "MEDIUM")},
                             {"at_least": 5, "result": member(RISK_LEVEL, "HIGH")}]},
        "value": risk_value,
    });
    ir["assessment"] = json!([]);
    ir
}

fn custom_rating(exposure: &str, safety: &str, financial: &str) -> Value {
    json!({"factors": {
        "exposure": rated_factor(EXPOSURE, exposure, "e"),
        "safety": rated_factor(HARM, safety, "s"),
        "financial": rated_factor(HARM, financial, "f"),
    }})
}

#[test]
fn a_custom_scheme_gives_a_level_and_a_risk_value() {
    let mut ir = custom_model();
    let residual = json!({"factors": {"exposure": rated_factor(EXPOSURE, "REMOTE", "key")}});
    set_entries(
        &mut ir,
        vec![entry(
            TAMPERING,
            custom_rating("LIKELY", "NOTICEABLE", "SERIOUS"),
            mitigate(residual),
        )],
    );
    let found = threat(&run(&ir), TAMPERING);
    // LIKELY × max(NOTICEABLE, SERIOUS) is 3.
    assert_eq!(found["rating"]["value"], "3");
    assert_eq!(found["rating"]["level"]["variant"], "MEDIUM");
    assert_eq!(found["residual"]["value"], "1");
    assert_eq!(found["residual"]["level"]["variant"], "LOW");
    assert_eq!(
        names(&found["residual"]),
        ["exposure", "safety", "financial"]
    );
}

#[test]
fn an_elimination_has_no_value_even_if_the_scheme_has_one() {
    let mut ir = custom_model();
    set_entries(
        &mut ir,
        vec![entry(REPUDIATION, Value::Null, eliminate(Value::Null))],
    );
    let found = threat(&run(&ir), REPUDIATION);
    assert_eq!(found["residual"]["value"], Value::Null);
    assert_eq!(found["residual"]["level"]["variant"], "NONE");
    assert_eq!(found["residual"]["factors"], json!([]));
}

#[test]
fn a_factor_that_neither_level_nor_value_uses_is_a_problem() {
    // Variation 18.
    let mut ir = custom_model();
    ir["rating_scheme"]["value"] = Value::Null;
    ir["rating_scheme"]["level"]["arg"]["column"] = factor("safety");
    assert_eq!(
        problems(&ir),
        [
            "rating scheme 'acme.risk-5x5': factor 'financial' is used by neither the level nor \
          the value"
        ]
    );
}

#[test]
fn broken_steps_are_problems() {
    // Variation 19.
    let mut ir = custom_model();
    ir["rating_scheme"]["level"]["bounds"] = json!([
        {"at_least": 3, "result": member(RISK_LEVEL, "MEDIUM")},
        {"at_least": 1, "result": member(RISK_LEVEL, "LOW")},
    ]);
    assert_eq!(
        problems(&ir),
        [
            "rating scheme 'acme.risk-5x5', level: the bounds of 'thresholds' must be strictly \
          increasing"
        ]
    );
    // A number where a level is needed.
    let mut ir = custom_model();
    ir["rating_scheme"]["level"] = ir["rating_scheme"]["value"].clone();
    assert_eq!(
        problems(&ir),
        [format!(
            "rating scheme 'acme.risk-5x5', level: the level must give a member of the level \
             scale '{RISK_LEVEL}'"
        )]
    );
    // A lookup that misses a member.
    let mut ir = custom_model();
    ir["rating_scheme"]["level"] = json!({"op": "lookup", "arg": factor("exposure"),
        "table": [{"variant": "REMOTE", "result": member(RISK_LEVEL, "LOW")}]});
    ir["rating_scheme"]["factors"] = json!([{"name": "exposure", "scale": EXPOSURE}]);
    ir["rating_scheme"]["value"] = Value::Null;
    assert_eq!(
        problems(&ir),
        [
            "rating scheme 'acme.risk-5x5', level: the lookup table has no entry for 'LIMITED', \
             'MODERATE', 'LIKELY', 'CERTAIN'"
        ]
    );
}

#[test]
fn a_value_that_is_a_member_is_a_problem() {
    let mut ir = custom_model();
    ir["rating_scheme"]["value"] = ir["rating_scheme"]["level"].clone();
    assert_eq!(
        problems(&ir),
        ["rating scheme 'acme.risk-5x5', value: the value must give a number, not a member"]
    );
}

#[test]
fn a_sum_that_could_leave_the_64_bit_range_is_a_problem() {
    // Variation 21.
    let mut ir = custom_model();
    let big = 1_i64 << 62;
    add_enum(
        &mut ir,
        enum_definition("model.Big", &[("SMALL", 1), ("BIG", big)]),
    );
    ir["rating_scheme"]["factors"] = json!([
        {"name": "exposure", "scale": "model.Big"},
        {"name": "safety", "scale": "model.Big"},
        {"name": "financial", "scale": "model.Big"},
    ]);
    ir["rating_scheme"]["level"] = json!({"op": "thresholds",
        "arg": {"op": "sum", "args": [factor("exposure"), factor("safety"), factor("financial")]},
        "below": member(RISK_LEVEL, "NONE"),
        "bounds": [{"at_least": 1, "result": member(RISK_LEVEL, "LOW")}]});
    ir["rating_scheme"]["value"] = Value::Null;
    assert_eq!(
        problems(&ir),
        ["rating scheme 'acme.risk-5x5', level: the sum could leave the range of a 64-bit integer"]
    );
}

#[test]
fn a_scheme_with_unknown_pieces_reports_them() {
    let mut ir = custom_model();
    ir["rating_scheme"]["level"] = json!({"op": "sum", "args": []});
    ir["rating_scheme"]["factors"][0]["scale"] = json!("model.Nowhere");
    ir["rating_scheme"]["kind"] = json!("matrix");
    assert_eq!(
        problems(&ir),
        [
            "rating scheme 'acme.risk-5x5': unknown kind 'matrix'",
            "rating scheme 'acme.risk-5x5': unknown scale 'model.Nowhere' of factor 'exposure'",
        ]
    );
    let mut ir = custom_model();
    ir["rating_scheme"]["level"]["arg"]["row"] = factor("ghost");
    let found = problems(&ir);
    assert!(
        found.contains(&"rating scheme 'acme.risk-5x5', level: unknown factor 'ghost'".to_owned()),
        "{found:?}"
    );
}

// -- the report data ----------------------------------------------------------

fn report_data(ir: &Value) -> Value {
    serde_json::to_value(_core::report::data::build(&run(ir))).unwrap()
}

#[test]
fn the_report_data_of_the_simple_scheme_has_one_factor_and_no_matrix() {
    let data = report_data(&golden());
    assert_eq!(data["format_version"], 8);
    let scheme = &data["rating_scheme"];
    assert_eq!(scheme["kind"], "composed");
    assert_eq!(scheme["has_value"], false);
    assert_eq!(scheme["level_is_factor"], true);
    assert_eq!(scheme["matrix"], Value::Null);
    assert_eq!(scheme["factors"].as_array().unwrap().len(), 1);
    assert_eq!(scheme["factors"][0]["name"], "level");
    assert_eq!(scheme["factors"][0]["scale"], RISK_LEVEL);
    assert_eq!(scheme["factors"][0]["variants"][0]["variant"], "NONE");
}

#[test]
fn the_report_data_of_a_matrix_has_the_table_lowest_first() {
    let mut ir = acme_model();
    // The rows in another order than the weights, to see them sorted.
    ir["rating_scheme"]["level"]["cells"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let data = report_data(&ir);
    let scheme = &data["rating_scheme"];
    assert_eq!(scheme["scale"], ACME_LEVEL);
    assert_eq!(scheme["has_value"], false);
    assert_eq!(scheme["level_is_factor"], false);
    let level_names: Vec<&str> = scheme["levels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|level| level["variant"].as_str().unwrap())
        .collect();
    assert_eq!(level_names, ["LOW", "MEDIUM", "HIGH", "CRITICAL"]);
    assert_eq!(scheme["factors"][0]["name"], "likelihood");
    assert_eq!(scheme["factors"][1]["name"], "impact");
    assert_eq!(scheme["factors"][1]["variants"][3]["variant"], "SEVERE");
    assert_eq!(
        scheme["matrix"],
        json!({"row": "likelihood", "column": "impact", "cells": [
            ["LOW", "LOW", "MEDIUM", "MEDIUM"],
            ["LOW", "MEDIUM", "MEDIUM", "HIGH"],
            ["MEDIUM", "MEDIUM", "HIGH", "CRITICAL"],
            ["MEDIUM", "HIGH", "CRITICAL", "CRITICAL"],
        ]})
    );
}

#[test]
fn a_scheme_whose_level_is_no_matrix_of_two_factors_has_no_matrix() {
    let data = report_data(&custom_model());
    let scheme = &data["rating_scheme"];
    assert_eq!(scheme["has_value"], true);
    assert_eq!(scheme["matrix"], Value::Null);
    let factors: Vec<&str> = scheme["factors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|factor| factor["name"].as_str().unwrap())
        .collect();
    assert_eq!(factors, ["exposure", "safety", "financial"]);
    // A matrix over a step that isn't a factor isn't a table of two factors.
    let mut ir = acme_model();
    ir["rating_scheme"]["level"]["row"] = json!({"op": "max", "args": [factor("likelihood")]});
    assert_eq!(report_data(&ir)["rating_scheme"]["matrix"], Value::Null);
}

#[test]
fn the_threats_of_the_report_data_carry_values_and_changed_factors() {
    let mut ir = custom_model();
    let residual = json!({"factors": {"exposure": rated_factor(EXPOSURE, "REMOTE", "key")}});
    set_entries(
        &mut ir,
        vec![entry(
            TAMPERING,
            custom_rating("LIKELY", "NOTICEABLE", "SERIOUS"),
            mitigate(residual),
        )],
    );
    let data = report_data(&ir);
    let found = data["threats"]
        .as_array()
        .unwrap()
        .iter()
        .find(|threat| threat["id"] == TAMPERING)
        .unwrap();
    assert_eq!(found["rating"]["value"], "3");
    assert_eq!(found["residual"]["value"], "1");
    assert_eq!(found["residual"]["factors"][0]["changed"], true);
    assert_eq!(found["residual"]["factors"][1]["changed"], false);
}
