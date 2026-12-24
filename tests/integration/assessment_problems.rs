//! What validation reports about the assessment in the golden IR of the web shop.

use serde_json::{Value, json};

use crate::common::{
    DISCLOSURE, SPOOFING, TAMPERING, add_entry, bare, entry, golden, problems, push, rating, run,
};

#[test]
fn the_golden_assessment_is_valid() {
    run(&golden());
}

#[test]
fn not_a_threat_id() {
    for text in [
        "STRIDE.T.flow-tampering",
        "@f-order",
        "r@",
        "-r@f",
        "r@F",
        "r@a//b",
    ] {
        let mut ir = golden();
        add_entry(&mut ir, bare(text));
        ir["assessment"].as_array_mut().unwrap().last_mut().unwrap()["rating"] =
            rating("LOW", None);
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{text}': not a threat ID, expected \
                 '<rule-id>@<element-id>'"
            )],
            "{text}"
        );
    }
}

#[test]
fn two_entries_for_one_threat_are_reported_once() {
    let mut ir = golden();
    let copy = entry(&mut ir, SPOOFING).clone();
    add_entry(&mut ir, copy.clone());
    add_entry(&mut ir, copy);
    assert_eq!(
        problems(&ir),
        [format!("duplicate assessment entry '{SPOOFING}'")]
    );
}

#[test]
fn an_entry_that_records_nothing() {
    let mut ir = golden();
    add_entry(&mut ir, bare("STRIDE.R.no-audit-logging@orders/api"));
    assert_eq!(
        problems(&ir),
        ["assessment entry 'STRIDE.R.no-audit-logging@orders/api': records nothing"]
    );
}

#[test]
fn triage_cannot_be_combined() {
    let mut ir = golden();
    entry(&mut ir, SPOOFING)["rating"] = rating("LOW", None);
    assert_eq!(
        problems(&ir),
        [format!(
            "assessment entry '{SPOOFING}': triaged, so it can't also have a rating, \
             treatment or verification"
        )]
    );
}

#[test]
fn a_treatment_other_than_elimination_needs_a_rating() {
    for treatment in [
        json!({"kind": "accept", "assumptions": [], "rationale": "r", "references": []}),
        json!({"kind": "mitigate", "assumptions": [], "rationale": "r", "controls": [], "references": [],
               "residual": {"factors": {}}}),
        json!({"kind": "transfer", "assumptions": [], "rationale": "r", "residual": null, "references": []}),
    ] {
        let kind = treatment["kind"].as_str().unwrap().to_owned();
        let mut ir = golden();
        let target = entry(&mut ir, TAMPERING);
        target["rating"] = Value::Null;
        target["treatment"] = treatment;
        target["verification"] = Value::Null;
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{TAMPERING}': '{kind}' needs a rating"
            )]
        );
    }
}

#[test]
fn an_unknown_kind_of_treatment_is_rejected_with_the_known_ones() {
    let mut ir = golden();
    entry(&mut ir, TAMPERING)["treatment"]["kind"] = json!("ignore");
    assert_eq!(
        problems(&ir),
        [
            "invalid IR: unknown variant `ignore`, expected one of `accept`, `mitigate`, \
          `transfer`, `eliminate`"
        ]
    );
}

#[test]
fn an_elimination_may_come_without_a_rating_but_not_with_a_residual() {
    let eliminate = |residual: Value| {
        json!({"kind": "eliminate", "assumptions": [], "rationale": "r", "change_reference": "ADR-12",
               "residual": residual, "references": []})
    };
    let mut ir = golden();
    let target = entry(&mut ir, DISCLOSURE);
    target["rating"] = Value::Null;
    target["treatment"] = eliminate(Value::Null);
    run(&ir);
    entry(&mut ir, DISCLOSURE)["treatment"] = eliminate(rating("LOW", None));
    assert_eq!(
        problems(&ir),
        [format!(
            "assessment entry '{DISCLOSURE}': a residual needs a rating"
        )]
    );
}

#[test]
fn verification_needs_a_treatment_that_can_be_verified() {
    let mut ir = golden();
    entry(&mut ir, TAMPERING)["treatment"] = Value::Null;
    assert_eq!(
        problems(&ir),
        [format!(
            "assessment entry '{TAMPERING}': verified, but not treated"
        )]
    );
    let mut ir = golden();
    entry(&mut ir, TAMPERING)["treatment"] =
        json!({"kind": "accept", "assumptions": [], "rationale": "r", "references": []});
    assert_eq!(
        problems(&ir),
        [format!(
            "assessment entry '{TAMPERING}': 'accept' can't be verified, there is nothing \
             to implement"
        )]
    );
}

#[test]
fn verification_needs_evidence_and_a_valid_date() {
    let mut ir = golden();
    entry(&mut ir, TAMPERING)["verification"] =
        json!({"evidence": [], "date": "2027-13-01", "by": null});
    assert_eq!(
        problems(&ir),
        [
            format!("assessment entry '{TAMPERING}': the verification has no evidence"),
            format!("assessment entry '{TAMPERING}': '2027-13-01' is not a date (YYYY-MM-DD)"),
        ]
    );
    entry(&mut ir, TAMPERING)["verification"] =
        json!({"evidence": ["TEST-1", " "], "date": null, "by": null});
    assert_eq!(
        problems(&ir),
        [format!(
            "assessment entry '{TAMPERING}': an evidence entry is empty"
        )]
    );
}

#[test]
fn empty_text_is_a_problem() {
    let mut ir = golden();
    entry(&mut ir, SPOOFING)["triage"]["justification"] = json!("");
    let target = entry(&mut ir, TAMPERING);
    target["treatment"]["rationale"] = json!("  ");
    target["rating"]["factors"]["level"]["rationale"] = json!("");
    let target = entry(&mut ir, DISCLOSURE);
    target["treatment"] = json!({"kind": "eliminate", "assumptions": [], "rationale": "r",
        "change_reference": "", "residual": null, "references": []});
    // The entries come in the order of the IR, sorted by threat ID.
    assert_eq!(
        problems(&ir),
        [
            format!("assessment entry '{DISCLOSURE}': the change reference is empty"),
            format!("assessment entry '{SPOOFING}': the justification is empty"),
            format!("assessment entry '{TAMPERING}': the rationale of factor 'level' is empty"),
            format!("assessment entry '{TAMPERING}': the rationale is empty"),
        ]
    );
}

#[test]
fn the_factors_must_fit_the_scheme() {
    let mut ir = golden();
    let factors = &mut entry(&mut ir, DISCLOSURE)["rating"]["factors"];
    factors["impact"] = factors["level"].clone();
    factors.as_object_mut().unwrap().remove("level");
    assert_eq!(
        problems(&ir),
        [
            format!(
                "assessment entry '{DISCLOSURE}', rating: unknown factor 'impact' of scheme \
                 'threatweaver.rating.simple'"
            ),
            format!("assessment entry '{DISCLOSURE}', rating: factor 'level' is missing"),
        ]
    );
}

#[test]
fn a_residual_needs_no_factor_but_only_known_ones() {
    let mut ir = golden();
    entry(&mut ir, TAMPERING)["treatment"]["residual"] = json!({"factors": {}});
    run(&ir);
    entry(&mut ir, TAMPERING)["treatment"]["residual"] = json!({"factors": {
        "impact": {"value": {"type": "enum", "id": "x", "variant": "Y"}, "rationale": null}}});
    assert_eq!(
        problems(&ir),
        [format!(
            "assessment entry '{TAMPERING}', residual: unknown factor 'impact' of scheme \
             'threatweaver.rating.simple'"
        )]
    );
}

#[test]
fn a_factor_value_must_be_a_variant_of_the_scale() {
    let wrong_scale = json!({"type": "enum", "id": "threatweaver.props.Level",
                             "variant": "HIGH"});
    let unknown_variant = json!({"type": "enum", "id": "threatweaver.rating.RiskLevel",
                                 "variant": "HUGE"});
    let not_an_enum = json!({"type": "str", "value": "HIGH"});
    for (value, expected) in [
        (
            wrong_scale,
            "expected enum 'threatweaver.rating.RiskLevel', got 'threatweaver.props.Level'",
        ),
        (unknown_variant, "unknown variant 'HUGE'"),
        (
            not_an_enum,
            "expected enum 'threatweaver.rating.RiskLevel', got str",
        ),
    ] {
        let mut ir = golden();
        entry(&mut ir, DISCLOSURE)["rating"]["factors"]["level"]["value"] = value;
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{DISCLOSURE}', rating, factor 'level': {expected}"
            )]
        );
    }
    // The same check applies to the factors of a residual.
    let mut ir = golden();
    entry(&mut ir, TAMPERING)["treatment"]["residual"]["factors"]["level"]["value"] =
        json!({"type": "enum", "id": "threatweaver.rating.RiskLevel", "variant": "HUGE"});
    assert_eq!(
        problems(&ir),
        [format!(
            "assessment entry '{TAMPERING}', residual, factor 'level': unknown variant 'HUGE'"
        )]
    );
}

#[test]
fn a_mitigation_needs_known_controls() {
    let mut ir = golden();
    entry(&mut ir, TAMPERING)["treatment"]["controls"] = json!(["order-signing", "tls"]);
    assert_eq!(
        problems(&ir),
        [format!(
            "assessment entry '{TAMPERING}': unknown control 'tls'"
        )]
    );
}

#[test]
fn a_threat_is_not_a_duplicate_of_itself() {
    let mut ir = golden();
    entry(&mut ir, SPOOFING)["triage"] =
        json!({"kind": "duplicate", "of": SPOOFING, "justification": "j"});
    assert_eq!(
        problems(&ir),
        [format!(
            "assessment entry '{SPOOFING}': is a duplicate of itself"
        )]
    );
    // The target must have the syntax of a threat ID, too.
    entry(&mut ir, SPOOFING)["triage"] =
        json!({"kind": "duplicate", "of": "nope", "justification": "j"});
    assert_eq!(
        problems(&ir),
        [format!(
            "assessment entry '{SPOOFING}': duplicate of 'nope', which is not a threat \
             ID, expected '<rule-id>@<element-id>'"
        )]
    );
}

#[test]
fn the_scheme_must_be_known() {
    let mut ir = golden();
    ir["rating_scheme"]["kind"] = json!("matrix");
    ir["rating_scheme"]["levels"] = json!("nowhere.Levels");
    // The entries are not checked against a scheme that doesn't exist.
    assert_eq!(
        problems(&ir),
        [
            "rating scheme 'threatweaver.rating.simple': unknown kind 'matrix'",
            "rating scheme 'threatweaver.rating.simple': unknown level scale \
             'nowhere.Levels'"
        ]
    );
}

#[test]
fn controls_are_checked_like_other_model_elements() {
    let mut ir = golden();
    ir["controls"][0]["id"] = json!("Order_Signing");
    let duplicate = ir["controls"][0].clone();
    push(&mut ir, "controls", duplicate);
    ir["elements"][0]["controls"] = json!(["ghost"]);
    assert_eq!(
        problems(&ir),
        [
            "duplicate control ID 'Order_Signing'".to_owned(),
            "control 'Order_Signing': IDs consist of lowercase letters, digits and '-', and start with a letter or a digit".to_owned(),
            "control 'Order_Signing': IDs consist of lowercase letters, digits and '-', and start with a letter or a digit".to_owned(),
            "element 'customer': unknown control 'ghost'".to_owned(),
            "element 'f-order': unknown control 'order-signing'".to_owned(),
            format!("assessment entry '{TAMPERING}': unknown control 'order-signing'"),
        ]
    );
}

#[test]
fn triage_plus_verification_is_one_problem() {
    let mut ir = golden();
    entry(&mut ir, SPOOFING)["verification"] =
        json!({"evidence": ["TEST-1"], "date": null, "by": null});
    assert_eq!(
        problems(&ir),
        [format!(
            "assessment entry '{SPOOFING}': triaged, so it can't also have a rating, \
             treatment or verification"
        )]
    );
}

#[test]
fn the_same_empty_rationale_in_rating_and_residual_is_told_apart() {
    let mut ir = golden();
    let target = entry(&mut ir, TAMPERING);
    target["rating"]["factors"]["level"]["rationale"] = json!("");
    target["treatment"]["residual"]["factors"]["level"]["rationale"] = json!("");
    assert_eq!(
        problems(&ir),
        [
            format!("assessment entry '{TAMPERING}': the rationale of factor 'level' is empty"),
            format!(
                "assessment entry '{TAMPERING}', residual: the rationale of factor 'level' is empty"
            ),
        ]
    );
}

#[test]
fn assessment_problems_come_with_the_model_problems() {
    let mut ir = golden();
    ir["elements"][0]["boundary"] = json!("nowhere");
    entry(&mut ir, SPOOFING)["triage"]["justification"] = json!("");
    assert_eq!(
        problems(&ir),
        [
            "element 'customer': unknown boundary 'nowhere'".to_owned(),
            format!("assessment entry '{SPOOFING}': the justification is empty"),
        ]
    );
}
