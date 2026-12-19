//! The checks on the rating scheme and on the assessment entries (chapter 8.5).
//!
//! They only need the IR, not the generated threats, so they run before the
//! rules are evaluated. What needs the threats is checked by the merge.

use std::collections::HashSet;

use super::Checker;
use crate::ids::parse_threat_id;
use crate::ir::{
    EntryDefinition, RatingDefinition, TreatmentDefinition, TriageDefinition,
    VerificationDefinition,
};
use crate::rating::Scheme;
use crate::schema::kind;

/// Whether the text is a date in the form `YYYY-MM-DD` that exists.
pub(crate) fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    let well_formed = bytes.len() == 10
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            4 | 7 => *byte == b'-',
            _ => byte.is_ascii_digit(),
        });
    if !well_formed {
        return false;
    }
    let number = |range: std::ops::Range<usize>| text[range].parse::<u32>().unwrap_or(0);
    let (year, month, day) = (number(0..4), number(5..7), number(8..10));
    // Python's `date` starts at year 1, and the front end reads the result.
    if year == 0 {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day)
}

/// Text that must say something.
fn is_blank(text: &str) -> bool {
    text.trim().is_empty()
}

/// The residual of a treatment, if it has one.
fn residual_of(treatment: &TreatmentDefinition) -> Option<&RatingDefinition> {
    match treatment {
        TreatmentDefinition::Accept { .. } => None,
        TreatmentDefinition::Mitigate { residual, .. } => Some(residual),
        TreatmentDefinition::Transfer { residual, .. }
        | TreatmentDefinition::Eliminate { residual, .. } => residual.as_ref(),
    }
}

impl Checker<'_> {
    /// The kind and the level scale of the rating scheme.
    pub(super) fn rating_scheme(&mut self) {
        let model = self.model;
        if let Some(definition) = &model.ir.rating_scheme
            && let Err(found) = Scheme::resolve(definition, &model.schemas)
        {
            self.problems.extend(found);
        }
    }

    pub(super) fn assessment(&mut self) {
        let model = self.model;
        let mut seen = HashSet::new();
        let mut reported = HashSet::new();
        for entry in &model.ir.assessment {
            if !seen.insert(entry.threat.as_str()) && reported.insert(entry.threat.as_str()) {
                self.problems
                    .push(format!("duplicate assessment entry '{}'", entry.threat));
            }
        }
        for entry in &model.ir.assessment {
            self.entry(entry);
        }
    }

    fn entry(&mut self, entry: &EntryDefinition) {
        let subject = format!("assessment entry '{}'", entry.threat);
        if parse_threat_id(&entry.threat).is_none() {
            self.problems.push(format!(
                "{subject}: not a threat ID, expected '<rule-id>@<element-id>'"
            ));
        }
        if entry.triage.is_none()
            && entry.rating.is_none()
            && entry.treatment.is_none()
            && entry.verification.is_none()
        {
            self.problems.push(format!("{subject}: records nothing"));
        }
        if let Some(triage) = &entry.triage {
            self.triage(&subject, &entry.threat, triage);
            if entry.rating.is_some() || entry.treatment.is_some() || entry.verification.is_some() {
                self.problems.push(format!(
                    "{subject}: triaged, so it can't also have a rating, treatment or \
                     verification"
                ));
            }
        }
        let residual = entry.treatment.as_ref().and_then(residual_of);
        self.scheme_present(&subject, entry.rating.is_some(), residual.is_some());
        if let Some(rating) = &entry.rating {
            self.rating(&subject, "rating", rating);
        }
        if let Some(treatment) = &entry.treatment {
            self.treatment(&subject, entry.rating.is_some(), treatment);
        }
        if let Some(verification) = &entry.verification {
            self.verification(
                &subject,
                entry.treatment.as_ref(),
                entry.triage.is_some(),
                verification,
            );
        }
    }

    fn triage(&mut self, subject: &str, threat: &str, triage: &TriageDefinition) {
        let justification = match triage {
            TriageDefinition::NotApplicable { justification } => justification,
            TriageDefinition::Duplicate { of, justification } => {
                if parse_threat_id(of).is_none() {
                    self.problems.push(format!(
                        "{subject}: duplicate of '{of}', which is not a threat ID, expected \
                         '<rule-id>@<element-id>'"
                    ));
                }
                if of == threat {
                    self.problems
                        .push(format!("{subject}: is a duplicate of itself"));
                }
                justification
            }
        };
        if is_blank(justification) {
            self.problems
                .push(format!("{subject}: the justification is empty"));
        }
    }

    /// A rating or a residual needs a scheme. Reported once per entry.
    fn scheme_present(&mut self, subject: &str, has_rating: bool, has_residual: bool) {
        if self.model.ir.rating_scheme.is_some() {
            return;
        }
        if has_rating {
            self.problems.push(format!(
                "{subject}: has a rating, but the model has no rating scheme"
            ));
        } else if has_residual {
            self.problems.push(format!(
                "{subject}: has a residual, but the model has no rating scheme"
            ));
        }
    }

    /// The factors of a rating, or of a residual. A rating has all factors of
    /// the scheme, a residual only the ones it changes.
    fn rating(&mut self, subject: &str, role: &str, rating: &RatingDefinition) {
        let model = self.model;
        // Without a valid scheme, there is nothing to check against. That is
        // reported on its own.
        let Some(scheme) = &model.scheme else {
            return;
        };
        for (name, factor) in &rating.factors {
            let Some(scale) = scheme.factor_scale(name) else {
                self.problems.push(format!(
                    "{subject}, {role}: unknown factor '{name}' of scheme '{}'",
                    scheme.id
                ));
                continue;
            };
            let location = format!("{subject}, {role}, factor '{name}'");
            match &factor.value {
                crate::ir::Value::Enum { id, variant } if id == scale => {
                    if model.schemas.enum_number(id, variant).is_none() {
                        self.problems
                            .push(format!("{location}: unknown variant '{variant}'"));
                    }
                }
                crate::ir::Value::Enum { id, .. } => self
                    .problems
                    .push(format!("{location}: expected enum '{scale}', got '{id}'")),
                other => self.problems.push(format!(
                    "{location}: expected enum '{scale}', got {}",
                    kind(other)
                )),
            }
            if factor.rationale.as_deref().is_some_and(is_blank) {
                // A rating and a residual of one entry are told apart.
                let place = if role == "rating" { "" } else { ", residual" };
                self.problems.push(format!(
                    "{subject}{place}: the rationale of factor '{name}' is empty"
                ));
            }
        }
        if role == "rating" {
            for name in scheme.factors() {
                if !rating.factors.contains_key(*name) {
                    self.problems
                        .push(format!("{subject}, {role}: factor '{name}' is missing"));
                }
            }
        }
    }

    fn treatment(&mut self, subject: &str, has_rating: bool, treatment: &TreatmentDefinition) {
        let (TreatmentDefinition::Accept { rationale, .. }
        | TreatmentDefinition::Mitigate { rationale, .. }
        | TreatmentDefinition::Transfer { rationale, .. }
        | TreatmentDefinition::Eliminate { rationale, .. }) = treatment;
        if is_blank(rationale) {
            self.problems
                .push(format!("{subject}: the rationale is empty"));
        }
        let residual = residual_of(treatment);
        match treatment {
            TreatmentDefinition::Eliminate {
                change_reference, ..
            } => {
                if is_blank(change_reference) {
                    self.problems
                        .push(format!("{subject}: the change reference is empty"));
                }
                // Without a rating, an elimination has no residual to change.
                if residual.is_some() && !has_rating {
                    self.problems
                        .push(format!("{subject}: a residual needs a rating"));
                }
            }
            _ if !has_rating => self
                .problems
                .push(format!("{subject}: '{}' needs a rating", treatment.kind())),
            _ => {}
        }
        if let TreatmentDefinition::Mitigate { controls, .. } = treatment {
            for control in controls {
                if self.model.control(control).is_none() {
                    self.problems
                        .push(format!("{subject}: unknown control '{control}'"));
                }
            }
        }
        // Each problem is reported once, however often the ID is repeated.
        let mut seen: Vec<&str> = Vec::new();
        let mut repeated: Vec<&str> = Vec::new();
        for assumption in treatment.assumptions() {
            let id = assumption.as_str();
            if !seen.contains(&id) {
                seen.push(id);
                if self.model.assumption(id).is_none() {
                    self.problems
                        .push(format!("{subject}: unknown assumption '{id}'"));
                }
            } else if !repeated.contains(&id) && self.model.assumption(id).is_some() {
                // An unknown one is reported as unknown only.
                repeated.push(id);
                self.problems
                    .push(format!("{subject}: assumption '{id}' is listed twice"));
            }
        }
        if let Some(residual) = residual {
            self.rating(subject, "residual", residual);
        }
    }

    fn verification(
        &mut self,
        subject: &str,
        treatment: Option<&TreatmentDefinition>,
        triaged: bool,
        verification: &VerificationDefinition,
    ) {
        match treatment {
            // A triaged entry is reported as such already.
            None if triaged => {}
            None => self
                .problems
                .push(format!("{subject}: verified, but not treated")),
            Some(TreatmentDefinition::Accept { .. }) => self.problems.push(format!(
                "{subject}: 'accept' can't be verified, there is nothing to implement"
            )),
            Some(_) => {}
        }
        if verification.evidence.is_empty() {
            self.problems
                .push(format!("{subject}: the verification has no evidence"));
        }
        if verification.evidence.iter().any(|text| is_blank(text)) {
            self.problems
                .push(format!("{subject}: an evidence entry is empty"));
        }
        if let Some(date) = &verification.date
            && !is_date(date)
        {
            self.problems
                .push(format!("{subject}: '{date}' is not a date (YYYY-MM-DD)"));
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::analysis::analyze;

    const T_ORDER: &str = "STRIDE.T.flow-tampering@f-order";
    const I_ORDER: &str = "STRIDE.I.unencrypted-confidential-flow@f-order";
    const S_CUSTOMER: &str = "STRIDE.S.external-entity@customer";

    fn golden() -> Value {
        serde_json::from_str(include_str!("../../tests/data/m0_web_shop.ir.json")).unwrap()
    }

    fn entry<'a>(ir: &'a mut Value, threat: &str) -> &'a mut Value {
        ir["assessment"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry["threat"] == threat)
            .unwrap_or_else(|| panic!("no entry {threat}"))
    }

    fn add(ir: &mut Value, entry: Value) {
        ir["assessment"].as_array_mut().unwrap().push(entry);
    }

    fn rating(variant: &str) -> Value {
        json!({"factors": {"level": {
            "value": {"type": "enum", "id": "threatweaver.rating.RiskLevel", "variant": variant},
            "rationale": null}}})
    }

    fn bare(threat: &str) -> Value {
        json!({"threat": threat, "triage": null, "rating": null, "treatment": null,
               "verification": null})
    }

    fn problems(ir: &Value) -> Vec<String> {
        analyze(&ir.to_string()).expect_err("the IR should be invalid")
    }

    #[test]
    fn the_golden_assessment_is_valid() {
        analyze(&golden().to_string()).unwrap();
    }

    #[test]
    fn dates_must_exist() {
        for valid in ["2027-01-15", "2024-02-29", "2000-02-29", "0001-12-31"] {
            assert!(is_date(valid), "{valid}");
        }
        for invalid in [
            "0000-01-01",
            "2027-13-01",
            "2027-00-10",
            "2027-02-29",
            "1900-02-29",
            "2027-04-31",
            "2027-01-00",
            "2027-1-15",
            "27-01-15",
            "2027/01/15",
            "2027-01-15T10:00",
            "",
            "tomorrow",
            "+027-01-15",
        ] {
            assert!(!is_date(invalid), "{invalid}");
        }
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
            add(&mut ir, bare(text));
            ir["assessment"].as_array_mut().unwrap().last_mut().unwrap()["rating"] = rating("LOW");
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
        let copy = entry(&mut ir, S_CUSTOMER).clone();
        add(&mut ir, copy.clone());
        add(&mut ir, copy);
        assert_eq!(
            problems(&ir),
            [format!("duplicate assessment entry '{S_CUSTOMER}'")]
        );
    }

    #[test]
    fn an_entry_that_records_nothing() {
        let mut ir = golden();
        add(&mut ir, bare("STRIDE.R.no-audit-logging@orders/api"));
        assert_eq!(
            problems(&ir),
            ["assessment entry 'STRIDE.R.no-audit-logging@orders/api': records nothing"]
        );
    }

    #[test]
    fn triage_cannot_be_combined() {
        let mut ir = golden();
        entry(&mut ir, S_CUSTOMER)["rating"] = rating("LOW");
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{S_CUSTOMER}': triaged, so it can't also have a rating, \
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
            let target = entry(&mut ir, T_ORDER);
            target["rating"] = Value::Null;
            target["treatment"] = treatment;
            target["verification"] = Value::Null;
            assert_eq!(
                problems(&ir),
                [format!(
                    "assessment entry '{T_ORDER}': '{kind}' needs a rating"
                )]
            );
        }
    }

    #[test]
    fn an_elimination_may_come_without_a_rating_but_not_with_a_residual() {
        let eliminate = |residual: Value| {
            json!({"kind": "eliminate", "assumptions": [], "rationale": "r", "change_reference": "ADR-12",
                   "residual": residual, "references": []})
        };
        let mut ir = golden();
        let target = entry(&mut ir, I_ORDER);
        target["rating"] = Value::Null;
        target["treatment"] = eliminate(Value::Null);
        analyze(&ir.to_string()).unwrap();
        entry(&mut ir, I_ORDER)["treatment"] = eliminate(rating("LOW"));
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{I_ORDER}': a residual needs a rating"
            )]
        );
    }

    #[test]
    fn verification_needs_a_treatment_that_can_be_verified() {
        let mut ir = golden();
        entry(&mut ir, T_ORDER)["treatment"] = Value::Null;
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{T_ORDER}': verified, but not treated"
            )]
        );
        let mut ir = golden();
        entry(&mut ir, T_ORDER)["treatment"] =
            json!({"kind": "accept", "assumptions": [], "rationale": "r", "references": []});
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{T_ORDER}': 'accept' can't be verified, there is nothing \
                 to implement"
            )]
        );
    }

    #[test]
    fn verification_needs_evidence_and_a_valid_date() {
        let mut ir = golden();
        entry(&mut ir, T_ORDER)["verification"] =
            json!({"evidence": [], "date": "2027-13-01", "by": null});
        assert_eq!(
            problems(&ir),
            [
                format!("assessment entry '{T_ORDER}': the verification has no evidence"),
                format!("assessment entry '{T_ORDER}': '2027-13-01' is not a date (YYYY-MM-DD)"),
            ]
        );
        entry(&mut ir, T_ORDER)["verification"] =
            json!({"evidence": ["TEST-1", " "], "date": null, "by": null});
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{T_ORDER}': an evidence entry is empty"
            )]
        );
    }

    #[test]
    fn empty_text_is_a_problem() {
        let mut ir = golden();
        entry(&mut ir, S_CUSTOMER)["triage"]["justification"] = json!("");
        let target = entry(&mut ir, T_ORDER);
        target["treatment"]["rationale"] = json!("  ");
        target["rating"]["factors"]["level"]["rationale"] = json!("");
        let target = entry(&mut ir, I_ORDER);
        target["treatment"] = json!({"kind": "eliminate", "assumptions": [], "rationale": "r",
            "change_reference": "", "residual": null, "references": []});
        // The entries come in the order of the IR, sorted by threat ID.
        assert_eq!(
            problems(&ir),
            [
                format!("assessment entry '{I_ORDER}': the change reference is empty"),
                format!("assessment entry '{S_CUSTOMER}': the justification is empty"),
                format!("assessment entry '{T_ORDER}': the rationale of factor 'level' is empty"),
                format!("assessment entry '{T_ORDER}': the rationale is empty"),
            ]
        );
    }

    #[test]
    fn a_rating_needs_a_scheme() {
        let mut ir = golden();
        ir["rating_scheme"] = Value::Null;
        // Once per entry, although the mitigation has a residual as well.
        assert_eq!(
            problems(&ir),
            [
                format!(
                    "assessment entry '{I_ORDER}': has a rating, but the model has no rating scheme"
                ),
                format!(
                    "assessment entry '{T_ORDER}': has a rating, but the model has no rating scheme"
                ),
                "assessment entry 'STRIDE.T.flow-tampering@orders/f-store': has a rating, but \
                 the model has no rating scheme"
                    .to_owned(),
            ]
        );
    }

    #[test]
    fn the_factors_must_fit_the_scheme() {
        let mut ir = golden();
        let factors = &mut entry(&mut ir, I_ORDER)["rating"]["factors"];
        factors["impact"] = factors["level"].clone();
        factors.as_object_mut().unwrap().remove("level");
        assert_eq!(
            problems(&ir),
            [
                format!(
                    "assessment entry '{I_ORDER}', rating: unknown factor 'impact' of scheme \
                     'threatweaver.rating.simple'"
                ),
                format!("assessment entry '{I_ORDER}', rating: factor 'level' is missing"),
            ]
        );
    }

    #[test]
    fn a_residual_needs_no_factor_but_only_known_ones() {
        let mut ir = golden();
        entry(&mut ir, T_ORDER)["treatment"]["residual"] = json!({"factors": {}});
        analyze(&ir.to_string()).unwrap();
        entry(&mut ir, T_ORDER)["treatment"]["residual"] = json!({"factors": {
            "impact": {"value": {"type": "enum", "id": "x", "variant": "Y"}, "rationale": null}}});
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{T_ORDER}', residual: unknown factor 'impact' of scheme \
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
            entry(&mut ir, I_ORDER)["rating"]["factors"]["level"]["value"] = value;
            assert_eq!(
                problems(&ir),
                [format!(
                    "assessment entry '{I_ORDER}', rating, factor 'level': {expected}"
                )]
            );
        }
        // The same check applies to the factors of a residual.
        let mut ir = golden();
        entry(&mut ir, T_ORDER)["treatment"]["residual"]["factors"]["level"]["value"] =
            json!({"type": "enum", "id": "threatweaver.rating.RiskLevel", "variant": "HUGE"});
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{T_ORDER}', residual, factor 'level': unknown variant 'HUGE'"
            )]
        );
    }

    #[test]
    fn a_mitigation_needs_known_controls() {
        let mut ir = golden();
        entry(&mut ir, T_ORDER)["treatment"]["controls"] = json!(["order-signing", "tls"]);
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{T_ORDER}': unknown control 'tls'"
            )]
        );
    }

    #[test]
    fn a_threat_is_not_a_duplicate_of_itself() {
        let mut ir = golden();
        entry(&mut ir, S_CUSTOMER)["triage"] =
            json!({"kind": "duplicate", "of": S_CUSTOMER, "justification": "j"});
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{S_CUSTOMER}': is a duplicate of itself"
            )]
        );
        // The target must have the syntax of a threat ID, too.
        entry(&mut ir, S_CUSTOMER)["triage"] =
            json!({"kind": "duplicate", "of": "nope", "justification": "j"});
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{S_CUSTOMER}': duplicate of 'nope', which is not a threat \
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
        ir["controls"].as_array_mut().unwrap().push(duplicate);
        ir["elements"][0]["controls"] = json!(["ghost"]);
        assert_eq!(
            problems(&ir),
            [
                "duplicate control ID 'Order_Signing'".to_owned(),
                "control 'Order_Signing': IDs consist of lowercase letters, digits and '-'"
                    .to_owned(),
                "control 'Order_Signing': IDs consist of lowercase letters, digits and '-'"
                    .to_owned(),
                "element 'customer': unknown control 'ghost'".to_owned(),
                "element 'f-order': unknown control 'order-signing'".to_owned(),
                format!("assessment entry '{T_ORDER}': unknown control 'order-signing'"),
            ]
        );
    }

    #[test]
    fn a_residual_needs_a_scheme_too() {
        let mut ir = golden();
        ir["rating_scheme"] = Value::Null;
        // Only the residual is there: a mitigation without a rating.
        let target = entry(&mut ir, T_ORDER);
        target["rating"] = Value::Null;
        target["verification"] = Value::Null;
        ir["assessment"]
            .as_array_mut()
            .unwrap()
            .retain(|entry| entry["threat"] == T_ORDER || entry["threat"] == S_CUSTOMER);
        assert_eq!(
            problems(&ir),
            [
                format!(
                    "assessment entry '{T_ORDER}': has a residual, but the model has no rating scheme"
                ),
                format!("assessment entry '{T_ORDER}': 'mitigate' needs a rating"),
            ]
        );
    }

    #[test]
    fn triage_plus_verification_is_one_problem() {
        let mut ir = golden();
        entry(&mut ir, S_CUSTOMER)["verification"] =
            json!({"evidence": ["TEST-1"], "date": null, "by": null});
        assert_eq!(
            problems(&ir),
            [format!(
                "assessment entry '{S_CUSTOMER}': triaged, so it can't also have a rating, \
                 treatment or verification"
            )]
        );
    }

    #[test]
    fn the_same_empty_rationale_in_rating_and_residual_is_told_apart() {
        let mut ir = golden();
        let target = entry(&mut ir, T_ORDER);
        target["rating"]["factors"]["level"]["rationale"] = json!("");
        target["treatment"]["residual"]["factors"]["level"]["rationale"] = json!("");
        assert_eq!(
            problems(&ir),
            [
                format!("assessment entry '{T_ORDER}': the rationale of factor 'level' is empty"),
                format!(
                    "assessment entry '{T_ORDER}', residual: the rationale of factor 'level' is empty"
                ),
            ]
        );
    }

    #[test]
    fn assessment_problems_come_with_the_model_problems() {
        let mut ir = golden();
        ir["elements"][0]["boundary"] = json!("nowhere");
        entry(&mut ir, S_CUSTOMER)["triage"]["justification"] = json!("");
        assert_eq!(
            problems(&ir),
            [
                "element 'customer': unknown boundary 'nowhere'".to_owned(),
                format!("assessment entry '{S_CUSTOMER}': the justification is empty"),
            ]
        );
    }
}
