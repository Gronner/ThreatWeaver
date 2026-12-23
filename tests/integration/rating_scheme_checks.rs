//! Mistakes in schemes written in the combination vocabulary, on a scheme with a
//! single factor, and `residual-above-rating` with a risk value in such a scheme.
//! `rating_schemes.rs` has the schemes of an organization.

use std::collections::BTreeSet;

use _core::rating::cvss::{self, Version};
use serde_json::{Value, json};

use crate::common::{
    RISK_LEVEL, TAMPERING, add_enum, factor, golden, item, member, number, problems, run,
};

const SCORE: &str = "model.Score";

fn bound(at_least: i64, variant: &str) -> Value {
    json!({"at_least": at_least, "result": member(RISK_LEVEL, variant)})
}

/// A scheme with one factor `score` on `model.Score` (weights 1 to 4), whose
/// level is `thresholds(score)` and whose value is `sum(score)`.
fn score_model() -> Value {
    let mut ir = golden();
    add_enum(
        &mut ir,
        SCORE,
        &[("ONE", 1), ("TWO", 2), ("THREE", 3), ("FOUR", 4)],
    );
    ir["rating_scheme"] = json!({
        "id": "test.score", "kind": "composed", "levels": RISK_LEVEL,
        "factors": [{"name": "score", "scale": SCORE}],
        "level": {"op": "thresholds", "arg": factor("score"),
                  "below": member(RISK_LEVEL, "NONE"),
                  "bounds": [bound(1, "LOW"), bound(3, "MEDIUM")]},
        "value": {"op": "sum", "args": [factor("score")]},
    });
    ir["assessment"] = json!([]);
    ir
}

fn score_rating(variant: &str) -> Value {
    json!({"factors": {"score": {"value": member(SCORE, variant), "rationale": "r"}}})
}

fn scheme_problem(place: &str, message: &str) -> String {
    format!("rating scheme 'test.score', {place}: {message}")
}

#[test]
fn the_score_scheme_is_valid() {
    // The other tests edit it.
    run(&score_model());
}

#[test]
fn thresholds_without_bounds_are_a_problem() {
    let mut ir = score_model();
    ir["rating_scheme"]["level"]["bounds"] = json!([]);
    assert_eq!(
        problems(&ir),
        [scheme_problem(
            "level",
            "'thresholds' needs at least one bound"
        )]
    );
}

#[test]
fn equal_bounds_are_not_strictly_increasing() {
    let mut ir = score_model();
    ir["rating_scheme"]["level"]["bounds"] = json!([bound(3, "LOW"), bound(3, "MEDIUM")]);
    assert_eq!(
        problems(&ir),
        [scheme_problem(
            "level",
            "the bounds of 'thresholds' must be strictly increasing"
        )]
    );
}

#[test]
fn thresholds_that_map_to_numbers_are_a_problem() {
    let mut ir = score_model();
    ir["rating_scheme"]["value"] = json!({"op": "thresholds", "arg": factor("score"),
        "below": number(0), "bounds": [{"at_least": 1, "result": number(1)}]});
    assert_eq!(
        problems(&ir),
        [scheme_problem(
            "value",
            "'thresholds' maps to members of a scale, not to numbers"
        )]
    );
}

#[test]
fn a_sum_that_could_fall_below_the_64_bit_range_is_a_problem() {
    let mut ir = score_model();
    add_enum(&mut ir, "model.Deep", &[("DEEP", i64::MIN / 2 - 1)]);
    ir["rating_scheme"]["factors"] = json!([
        {"name": "score", "scale": SCORE},
        {"name": "first", "scale": "model.Deep"},
        {"name": "second", "scale": "model.Deep"},
    ]);
    ir["rating_scheme"]["value"] = json!({"op": "sum",
        "args": [factor("score"), factor("first"), factor("second")]});
    assert_eq!(
        problems(&ir),
        [scheme_problem(
            "value",
            "the sum could leave the range of a 64-bit integer"
        )]
    );
}

#[test]
fn a_factor_listed_twice_is_a_problem() {
    let mut ir = score_model();
    ir["rating_scheme"]["factors"] = json!([
        {"name": "score", "scale": SCORE},
        {"name": "score", "scale": SCORE},
    ]);
    assert_eq!(
        problems(&ir),
        ["rating scheme 'test.score': factor 'score' is listed twice"]
    );
}

#[test]
fn scales_without_variants_are_problems() {
    let mut ir = score_model();
    add_enum(&mut ir, "model.Empty", &[]);
    ir["rating_scheme"]["levels"] = json!("model.Empty");
    assert_eq!(
        problems(&ir),
        ["rating scheme 'test.score': the level scale 'model.Empty' has no variants"]
    );
    let mut ir = score_model();
    add_enum(&mut ir, "model.Empty", &[]);
    ir["rating_scheme"]["factors"][0]["scale"] = json!("model.Empty");
    assert_eq!(
        problems(&ir),
        ["rating scheme 'test.score': the scale 'model.Empty' of factor 'score' has no variants"]
    );
}

#[test]
fn a_composed_scheme_needs_a_level() {
    let mut ir = score_model();
    ir["rating_scheme"]["level"] = Value::Null;
    assert_eq!(
        problems(&ir),
        ["rating scheme 'test.score': a composed scheme needs a level"]
    );
}

fn number_cells() -> Vec<Value> {
    ["ONE", "TWO", "THREE", "FOUR"]
        .iter()
        .map(|variant| {
            json!({"variant": variant,
                   "results": [number(1), number(2), number(3), number(4)]})
        })
        .collect()
}

#[test]
fn the_row_and_column_of_a_matrix_need_members() {
    let total = json!({"op": "sum", "args": [factor("score")]});
    let mut ir = score_model();
    ir["rating_scheme"]["value"] = json!({"op": "matrix",
        "row": total, "column": factor("score"), "cells": number_cells()});
    assert_eq!(
        problems(&ir),
        [scheme_problem(
            "value",
            "'matrix' needs a member as its argument, got a number"
        )]
    );
    let mut ir = score_model();
    ir["rating_scheme"]["value"] = json!({"op": "matrix",
        "row": factor("score"), "column": total, "cells": number_cells()});
    assert_eq!(
        problems(&ir),
        [scheme_problem(
            "value",
            "'matrix' needs a member as its argument, got a number"
        )]
    );
}

#[test]
fn matrix_cells_that_mix_numbers_and_members_are_a_problem() {
    let mut ir = score_model();
    let mut cells = number_cells();
    cells[2]["results"][1] = member(RISK_LEVEL, "LOW");
    ir["rating_scheme"]["value"] = json!({"op": "matrix",
        "row": factor("score"), "column": factor("score"), "cells": cells});
    assert_eq!(
        problems(&ir),
        [scheme_problem(
            "value",
            "the cells of the matrix mix numbers and members"
        )]
    );
}

#[test]
fn matrix_cells_of_different_scales_are_a_problem() {
    let mut ir = score_model();
    let low = member(RISK_LEVEL, "LOW");
    let cells: Vec<Value> = ["ONE", "TWO", "THREE", "FOUR"]
        .iter()
        .map(|variant| {
            json!({"variant": variant,
                   "results": [low, member(SCORE, "ONE"), low, low]})
        })
        .collect();
    ir["rating_scheme"]["level"] = json!({"op": "matrix",
        "row": factor("score"), "column": factor("score"), "cells": cells});
    assert_eq!(
        problems(&ir),
        [scheme_problem(
            "level",
            "the cells of the matrix are members of different scales"
        )]
    );
}

#[test]
fn an_unknown_factor_is_the_only_problem() {
    let mut ir = score_model();
    ir["rating_scheme"]["value"] = factor("ghost");
    assert_eq!(
        problems(&ir),
        [scheme_problem("value", "unknown factor 'ghost'")]
    );
}

#[test]
fn a_residual_with_the_same_level_and_a_higher_value_is_above_its_rating() {
    let mut ir = score_model();
    ir["lints"]["levels"]["residual-above-rating"] = json!("warn");
    // ONE is LOW with the value 1; TWO is LOW, too, with the value 2.
    let residual = json!({"factors": {"score": {"value": member(SCORE, "TWO"), "rationale": "r"}}});
    ir["assessment"] = json!([{"threat": TAMPERING, "triage": null, "rating": score_rating("ONE"),
        "treatment": {"kind": "mitigate", "assumptions": [], "rationale": "m",
                      "residual": residual, "controls": [], "references": []},
        "verification": null}]);
    let analysis = run(&ir);
    let findings: Vec<_> = analysis
        .lints
        .iter()
        .filter(|finding| finding.lint == "residual-above-rating")
        .collect();
    assert_eq!(findings.len(), 1, "{:?}", analysis.lints);
    // A residual with the same level and the same value is not above.
    ir["assessment"][0]["treatment"]["residual"]["factors"]["score"]["value"] =
        member(SCORE, "ONE");
    let analysis = run(&ir);
    assert!(
        analysis
            .lints
            .iter()
            .all(|finding| finding.lint != "residual-above-rating")
    );
}

#[test]
fn a_partial_sum_that_leaves_the_range_does_not_drop_the_rating() {
    // MAX + 1 + (-1): the whole sum fits, a partial sum doesn't.
    let mut ir = score_model();
    add_enum(&mut ir, "model.Big", &[("MAX", i64::MAX)]);
    add_enum(&mut ir, "model.One", &[("ONE", 1)]);
    add_enum(&mut ir, "model.Minus", &[("MINUS", -1)]);
    ir["rating_scheme"]["factors"] = json!([
        {"name": "big", "scale": "model.Big"},
        {"name": "one", "scale": "model.One"},
        {"name": "minus", "scale": "model.Minus"},
    ]);
    let total = json!({"op": "sum", "args": [factor("big"), factor("one"), factor("minus")]});
    ir["rating_scheme"]["level"] = json!({"op": "thresholds", "arg": total,
        "below": member(RISK_LEVEL, "NONE"), "bounds": [bound(1, "LOW")]});
    ir["rating_scheme"]["value"] = total;
    let factor_value =
        |scale: &str, variant: &str| json!({"value": member(scale, variant), "rationale": "r"});
    ir["assessment"] = json!([{"threat": TAMPERING, "triage": null,
        "rating": {"factors": {
            "big": factor_value("model.Big", "MAX"),
            "one": factor_value("model.One", "ONE"),
            "minus": factor_value("model.Minus", "MINUS"),
        }},
        "treatment": null, "verification": null}]);
    let analysis = run(&ir);
    let threat = analysis
        .threats
        .iter()
        .find(|threat| threat.id == TAMPERING)
        .expect("the threat exists");
    let rating = threat
        .assessment
        .rating
        .as_ref()
        .expect("the rating is kept");
    assert_eq!(rating.value.as_deref(), Some("9223372036854775807"));
}

// -- the level scale of a CVSS scheme -----------------------------------------

/// The golden model with a CVSS scheme and these risk levels.
fn cvss_model(version: &Version, levels: &[(&str, i64)]) -> Value {
    let mut ir = golden();
    ir["assessment"] = json!([]);
    let mut scales = BTreeSet::new();
    for metric in version.metrics {
        if scales.insert(metric.scale) {
            let variants: Vec<(&str, i64)> = metric
                .values
                .iter()
                .map(|value| (value.member, value.rank))
                .collect();
            add_enum(&mut ir, &version.scale_id(metric.scale), &variants);
        }
    }
    let factors: Vec<Value> = version
        .metrics
        .iter()
        .map(|metric| json!({"name": metric.field, "scale": version.scale_id(metric.scale)}))
        .collect();
    ir["rating_scheme"] = json!({"id": "test.cvss", "kind": version.kind, "levels": RISK_LEVEL,
                                 "factors": factors, "level": null, "value": null});
    ir["enums"]
        .as_array_mut()
        .unwrap()
        .retain(|scale| scale["id"] != RISK_LEVEL);
    add_enum(&mut ir, RISK_LEVEL, levels);
    ir
}

const LEVELS: [(&str, i64); 5] = [
    ("NONE", 0),
    ("LOW", 1),
    ("MEDIUM", 2),
    ("HIGH", 3),
    ("CRITICAL", 4),
];

#[test]
fn the_scales_of_a_cvss_scheme_have_fixed_weights() {
    for version in cvss::VERSIONS {
        let mut ir = cvss_model(version, &LEVELS);
        let scale = version.scale_id("AttackVector");
        item(&mut ir, "enums", &scale)["variants"][0]["value"] = json!(9);
        assert_eq!(
            problems(&ir),
            [format!(
                "rating scheme 'test.cvss': the scale '{scale}' differs from the table of '{}'",
                version.kind
            )]
        );
    }
}

#[test]
fn the_risk_levels_of_a_cvss_scheme_have_fixed_names_and_weights() {
    let levels = LEVELS;
    let mut reversed = levels;
    reversed.reverse();
    let turned_around = [
        ("NONE", 4),
        ("LOW", 3),
        ("MEDIUM", 2),
        ("HIGH", 1),
        ("CRITICAL", 0),
    ];
    let mut shifted = levels;
    shifted[4].1 = 5;
    let mut renamed = levels;
    renamed[4].0 = "SEVERE";
    let additional = [&levels[..], &[("EXTREME", 5)]].concat();
    for version in cvss::VERSIONS {
        // The order in the IR says nothing.
        run(&cvss_model(version, &levels));
        run(&cvss_model(version, &reversed));
        for wrong in [
            &turned_around[..],
            &shifted,
            &renamed,
            &additional,
            &levels[..4],
        ] {
            assert_eq!(
                problems(&cvss_model(version, wrong)),
                [format!(
                    "rating scheme 'test.cvss': the level scale '{RISK_LEVEL}' differs from \
                     the table of '{}'",
                    version.kind
                )],
                "{wrong:?}"
            );
        }
    }
}
