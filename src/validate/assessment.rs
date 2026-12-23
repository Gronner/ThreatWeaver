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
        if let Err(found) = Scheme::resolve(&model.ir.rating_scheme, &model.schemas) {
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
            for name in scheme.factor_names() {
                if !rating.factors.contains_key(name) {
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
    use super::*;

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
}
