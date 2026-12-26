//! The merge of the assessment with the generated threats (chapter 8.5).
//!
//! Validation has checked the entries already, so the merge only derives:
//! the status of each threat, its residual risk, the state of the controls,
//! the assumptions treatments rely on, eliminated threats and orphaned
//! entries. The one problem it can still find
//! needs the generated threats: a duplicate of a duplicate.

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::ids::{parse_threat_id, sorted_ids};
use crate::ir::{
    ElementDefinition, EntryDefinition, ManualThreatDefinition, RuleDefinition,
    TreatmentDefinition, TreatmentKind, TriageDefinition, Value, VerificationDefinition,
};
use crate::model::{AssumptionStatus, Model, is_relevant};
use crate::rating::{RatingResult, Scheme};
use crate::threat::{Category, Threat};

/// How far a threat has come, derived from its entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The threat is generated and has no valid entry (an orphaned duplicate
    /// is none).
    #[default]
    Identified,
    Triaged,
    Rated,
    Treated,
    Verified,
    /// An `Eliminate` entry whose threat isn't generated.
    Eliminated,
}

/// Whether a control exists or is only planned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlState {
    /// A `Mitigate` that references it isn't verified yet.
    Planned,
    Implemented,
}

/// A control with its state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ControlView {
    pub id: String,
    pub name: String,
    pub description: String,
    /// The security properties it provides, in the order of the IR.
    pub kinds: Vec<Category>,
    /// In the order of the user.
    pub evidence: Vec<String>,
    pub state: ControlState,
}

/// An assumption with the threats whose treatment relies on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssumptionView {
    pub id: String,
    pub name: String,
    pub description: String,
    pub status: AssumptionStatus,
    /// The elements and components it relates to, sorted.
    pub elements: Vec<String>,
    pub boundaries: Vec<String>,
    pub assets: Vec<String>,
    pub controls: Vec<String>,
    pub evidence: Vec<String>,
    /// The threats and eliminated threats whose surviving entry has a
    /// treatment that relies on it, sorted like threats.
    pub threats: Vec<String>,
}

/// Why a threat needs no rating or treatment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriageResult {
    NotApplicable { justification: String },
    Duplicate { of: String, justification: String },
}

/// The treatment of a threat. Its residual is a part of [`Assessed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TreatmentResult {
    pub kind: TreatmentKind,
    pub rationale: String,
    pub references: Vec<String>,
    /// The controls a `Mitigate` references, wherever they are attached.
    pub controls: Vec<ControlView>,
    /// The IDs of the assumptions it relies on, sorted. Only the IDs, since each
    /// [`AssumptionView`] lists all threats that rely on it.
    pub assumptions: Vec<String>,
    /// Only an `Eliminate` has one: the change that removed the threat.
    pub change_reference: Option<String>,
}

impl TreatmentResult {
    /// The IDs of its assumptions that are invalid, sorted.
    pub fn invalid_assumptions(&self, model: &Model) -> impl Iterator<Item = &String> {
        self.assumptions
            .iter()
            .filter(|id| model.assumption_status(id) == Some(AssumptionStatus::Invalid))
    }
}

/// How a treatment was verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerificationResult {
    pub evidence: Vec<String>,
    pub date: Option<String>,
    pub by: Option<String>,
}

/// What the assessment says about a threat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct Assessed {
    pub status: Status,
    /// The controls of the element of the threat.
    pub controls: Vec<ControlView>,
    /// The ones among them that address the rule or the manual threat.
    pub relevant_controls: Vec<ControlView>,
    /// The treatment relies on an invalid assumption. A flag, independent of
    /// the status.
    pub relies_on_invalid_assumption: bool,
    pub triage: Option<TriageResult>,
    pub rating: Option<RatingResult>,
    pub treatment: Option<TreatmentResult>,
    /// Computed by the core from the treatment.
    pub residual: Option<RatingResult>,
    pub verification: Option<VerificationResult>,
}

/// An `Eliminate` entry whose threat isn't generated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EliminatedThreat {
    pub id: String,
    pub rule_id: String,
    pub element_id: String,
    pub rating: Option<RatingResult>,
    pub treatment: TreatmentResult,
    pub residual: Option<RatingResult>,
    pub verification: Option<VerificationResult>,
    pub relies_on_invalid_assumption: bool,
}

/// Why an entry is orphaned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OrphanReason {
    UnknownElement,
    UnknownRule,
    /// The element and the rule or manual threat exist, but give no threat
    /// together.
    NoMatch,
    /// The threat exists, but not the one it is a duplicate of.
    UnknownDuplicateTarget,
}

/// An entry whose threat isn't generated, or whose duplicate target isn't.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Orphan {
    pub threat_id: String,
    pub reason: OrphanReason,
    pub message: String,
    /// Up to three current threats the entry may have meant.
    pub suggestions: Vec<String>,
}

/// The result of the merge.
#[derive(Debug)]
pub struct Merged {
    pub threats: Vec<Threat>,
    /// The state of every control some entry references, also an orphaned one.
    /// A control that isn't in the map is implemented.
    pub control_states: HashMap<String, ControlState>,
    pub eliminated: Vec<EliminatedThreat>,
    pub orphans: Vec<Orphan>,
    /// Every assumption of the model, sorted by ID.
    pub assumptions: Vec<AssumptionView>,
}

/// The most suggestions an orphan carries.
const MAX_SUGGESTIONS: usize = 3;

/// Merge the assessment of the model into the threats, which are sorted.
pub fn merge(model: &Model, mut threats: Vec<Threat>) -> Result<Merged, Vec<String>> {
    let entries: HashMap<&str, &EntryDefinition> = model
        .ir
        .assessment
        .iter()
        .map(|entry| (entry.threat.as_str(), entry))
        .collect();
    let generated: HashSet<String> = threats.iter().map(|threat| threat.id.clone()).collect();

    let problems = duplicates_of_duplicates(model, &entries, &generated);
    if !problems.is_empty() {
        return Err(problems);
    }

    let problems = unevaluated(model);
    if !problems.is_empty() {
        return Err(problems);
    }

    // An entry counts if its threat is generated. A duplicate also needs its
    // target, else the entry is orphaned and the threat has no valid entry.
    let counts = |entry: &EntryDefinition| {
        generated.contains(&entry.threat)
            && match &entry.triage {
                Some(TriageDefinition::Duplicate { of, .. }) => generated.contains(of),
                _ => true,
            }
    };
    // The state is about the control, so orphaned entries count, too. A rename
    // would turn a planned control into an implemented one otherwise.
    let states = control_states(model);
    // Eliminations survive their threat, so they count as well.
    let assumptions = assumption_views(
        model,
        model.ir.assessment.iter().filter(|entry| {
            counts(entry)
                || (!generated.contains(&entry.threat)
                    && matches!(entry.treatment, Some(TreatmentDefinition::Eliminate { .. })))
        }),
    );

    let addressed = Addressed::new(model);
    for threat in &mut threats {
        let Some(entry) = entries
            .get(threat.id.as_str())
            .filter(|entry| counts(entry))
        else {
            set_controls(model, threat, &states, &addressed);
            continue;
        };
        threat.assessment = assess(model, entry, &states);
        set_controls(model, threat, &states, &addressed);
    }

    let mut eliminated = Vec::new();
    let mut orphans = Vec::new();
    for entry in &model.ir.assessment {
        let Some((rule_id, element_id)) = parse_threat_id(&entry.threat) else {
            continue;
        };
        if !generated.contains(&entry.threat) {
            if let Some(TreatmentDefinition::Eliminate { .. }) = &entry.treatment {
                eliminated.push(eliminate(model, entry, rule_id, element_id, &states));
            } else {
                orphans.push(orphan(model, &threats, &entry.threat, rule_id, element_id));
            }
        } else if let Some(TriageDefinition::Duplicate { of, .. }) = &entry.triage
            && !generated.contains(of)
        {
            orphans.push(duplicate_orphan(model, &threats, entry, of));
        }
    }
    eliminated.sort_by_key(|threat| threat_order(&threat.id));
    orphans.sort_by_key(|orphan| threat_order(&orphan.threat_id));
    Ok(Merged {
        threats,
        control_states: states,
        eliminated,
        orphans,
        assumptions,
    })
}

/// `X` is a duplicate of `Y`, and `Y` is a duplicate of `Z`. Only entries
/// whose threat and target are generated are checked, since the others are
/// orphaned.
fn duplicates_of_duplicates(
    model: &Model,
    entries: &HashMap<&str, &EntryDefinition>,
    generated: &HashSet<String>,
) -> Vec<String> {
    let mut problems = Vec::new();
    for entry in &model.ir.assessment {
        let Some(TriageDefinition::Duplicate { of, .. }) = &entry.triage else {
            continue;
        };
        if !(generated.contains(&entry.threat) && generated.contains(of)) {
            continue;
        }
        if let Some(target) = entries.get(of.as_str())
            && let Some(TriageDefinition::Duplicate { of: next, .. }) = &target.triage
            && generated.contains(next)
        {
            problems.push(format!(
                "assessment entry '{}': duplicate of '{of}', which is itself a duplicate of \
                 '{next}'",
                entry.threat
            ));
        }
    }
    problems
}

/// Whether each referenced control is planned or implemented. A control no
/// entry references isn't in the map, and is implemented.
fn control_states(model: &Model) -> HashMap<String, ControlState> {
    let mut states: HashMap<String, ControlState> = HashMap::new();
    for entry in &model.ir.assessment {
        let Some(TreatmentDefinition::Mitigate { controls, .. }) = &entry.treatment else {
            continue;
        };
        let state = if entry.verification.is_some() {
            ControlState::Implemented
        } else {
            ControlState::Planned
        };
        for control in controls {
            // One verified mitigation is enough.
            let slot = states.entry(control.clone()).or_insert(state);
            if state == ControlState::Implemented {
                *slot = ControlState::Implemented;
            }
        }
    }
    debug_assert!(states.keys().all(|id| model.control(id).is_some()));
    states
}

/// Every assumption, sorted by ID, with the threats of the given entries whose
/// treatment relies on it.
fn assumption_views<'a>(
    model: &Model,
    entries: impl Iterator<Item = &'a EntryDefinition>,
) -> Vec<AssumptionView> {
    let mut relying: HashMap<&str, Vec<&str>> = HashMap::new();
    for entry in entries {
        let Some(treatment) = &entry.treatment else {
            continue;
        };
        for id in treatment.assumptions() {
            relying.entry(id).or_default().push(&entry.threat);
        }
    }
    let mut views: Vec<AssumptionView> = model
        .ir
        .assumptions
        .iter()
        .map(|assumption| {
            let mut threats: Vec<&str> = relying
                .get(assumption.id.as_str())
                .cloned()
                .unwrap_or_default();
            threats.sort_by_key(|id| threat_order(id));
            threats.dedup();
            AssumptionView {
                id: assumption.id.clone(),
                name: assumption.name.clone(),
                description: assumption.description.clone(),
                status: AssumptionStatus::parse(&assumption.status)
                    .expect("validation checked the status"),
                elements: sorted_ids(assumption.elements.clone()),
                boundaries: sorted_ids(assumption.boundaries.clone()),
                assets: sorted_ids(assumption.assets.clone()),
                controls: sorted_ids(assumption.controls.clone()),
                evidence: assumption.evidence.clone(),
                threats: threats.into_iter().map(str::to_owned).collect(),
            }
        })
        .collect();
    views.sort_by(|left, right| left.id.cmp(&right.id));
    views
}

/// Threats are sorted by element ID, then rule ID.
fn threat_order(id: &str) -> (String, String) {
    let (rule_id, element_id) = parse_threat_id(id).unwrap_or((id, ""));
    (element_id.to_owned(), rule_id.to_owned())
}

/// A control with its state, `None` for an unknown ID.
fn control_view(
    model: &Model,
    id: &str,
    states: &HashMap<String, ControlState>,
) -> Option<ControlView> {
    let control = model.control(id)?;
    Some(ControlView {
        id: control.id.clone(),
        name: control.name.clone(),
        description: control.description.clone(),
        kinds: Category::sorted(&control.kinds),
        evidence: control.evidence.clone(),
        state: states.get(id).copied().unwrap_or(ControlState::Implemented),
    })
}

/// The controls attached to an element, sorted by ID.
fn element_controls(
    model: &Model,
    element_id: &str,
    states: &HashMap<String, ControlState>,
) -> Vec<ControlView> {
    let Some(element) = model.element(element_id) else {
        return Vec::new();
    };
    sorted_ids(&element.controls)
        .into_iter()
        .filter_map(|id| control_view(model, id, states))
        .collect()
}

/// The `addressed_by` of every rule and manual threat, by ID.
struct Addressed<'a> {
    rules: HashMap<&'a str, &'a [Value]>,
    manual: HashMap<&'a str, &'a [Value]>,
}

impl<'a> Addressed<'a> {
    fn new(model: &'a Model) -> Self {
        Self {
            rules: model
                .ir
                .rules
                .iter()
                .map(|rule| (rule.id.as_str(), rule.addressed_by.as_slice()))
                .collect(),
            manual: model
                .ir
                .manual_threats
                .iter()
                .map(|threat| (threat.id.as_str(), threat.addressed_by.as_slice()))
                .collect(),
        }
    }

    /// The kinds the rule or the manual threat of `threat` addresses.
    fn of(&self, threat: &Threat) -> &'a [Value] {
        let source = if threat.manual {
            &self.manual
        } else {
            &self.rules
        };
        source.get(threat.rule_id.as_str()).copied().unwrap_or(&[])
    }
}

/// The controls of the element of a threat, and the ones that are relevant.
fn set_controls(
    model: &Model,
    threat: &mut Threat,
    states: &HashMap<String, ControlState>,
    addressed: &Addressed,
) {
    let addressed_by = addressed.of(threat);
    let controls = element_controls(model, &threat.element_id, states);
    threat.assessment.relevant_controls = controls
        .iter()
        .filter(|view| {
            model
                .control(&view.id)
                .is_some_and(|control| is_relevant(control, addressed_by))
        })
        .cloned()
        .collect();
    threat.assessment.controls = controls;
}

/// A treatment with the controls it references.
fn treatment_result(
    model: &Model,
    treatment: &TreatmentDefinition,
    states: &HashMap<String, ControlState>,
) -> TreatmentResult {
    let (rationale, references, controls, change_reference) = match treatment {
        TreatmentDefinition::Accept {
            rationale,
            references,
            ..
        }
        | TreatmentDefinition::Transfer {
            rationale,
            references,
            ..
        } => (rationale, references, Vec::new(), None),
        TreatmentDefinition::Mitigate {
            rationale,
            controls,
            references,
            ..
        } => {
            let views = sorted_ids(controls)
                .into_iter()
                .filter_map(|id| control_view(model, id, states))
                .collect();
            (rationale, references, views, None)
        }
        TreatmentDefinition::Eliminate {
            rationale,
            change_reference,
            references,
            ..
        } => (
            rationale,
            references,
            Vec::new(),
            Some(change_reference.clone()),
        ),
    };
    TreatmentResult {
        kind: treatment.kind(),
        rationale: rationale.clone(),
        references: references.clone(),
        controls,
        assumptions: sorted_ids(treatment.assumptions().iter().cloned()),
        change_reference,
    }
}

fn verification_result(verification: &VerificationDefinition) -> VerificationResult {
    VerificationResult {
        evidence: verification.evidence.clone(),
        date: verification.date.clone(),
        by: verification.by.clone(),
    }
}

/// A validated rating or residual always evaluates. If one doesn't, that is an
/// engine error, reported instead of treating the entry as unrated.
fn unevaluated(model: &Model) -> Vec<String> {
    let Some(scheme) = model.scheme.as_ref() else {
        return Vec::new();
    };
    let mut problems = Vec::new();
    for entry in &model.ir.assessment {
        let Some(definition) = &entry.rating else {
            continue;
        };
        let Some(rating) = scheme.rating(&model.schemas, definition) else {
            problems.push(format!(
                "engine error: the rating of entry '{}' could not be evaluated",
                entry.threat
            ));
            continue;
        };
        let residual = entry
            .treatment
            .as_ref()
            .and_then(TreatmentDefinition::residual);
        if let Some(residual) = residual
            && scheme.residual(&model.schemas, &rating, residual).is_none()
        {
            problems.push(format!(
                "engine error: the residual of entry '{}' could not be evaluated",
                entry.threat
            ));
        }
    }
    problems
}

/// The residual risk a treatment gives, from the rating.
fn residual(
    scheme: Option<&Scheme>,
    model: &Model,
    rating: Option<&RatingResult>,
    treatment: &TreatmentDefinition,
) -> Option<RatingResult> {
    let scheme = scheme?;
    let schemas = &model.schemas;
    if let Some(changed) = treatment.residual() {
        return scheme.residual(schemas, rating?, changed);
    }
    match treatment.kind() {
        // The risk stays as rated. A `Mitigate` always gives a residual.
        TreatmentKind::Accept | TreatmentKind::Transfer | TreatmentKind::Mitigate => {
            rating.cloned()
        }
        TreatmentKind::Eliminate => scheme.eliminated(schemas),
    }
}

/// What an entry says about a generated threat.
fn assess(
    model: &Model,
    entry: &EntryDefinition,
    states: &HashMap<String, ControlState>,
) -> Assessed {
    let rating = entry.rating.as_ref().and_then(|rating| {
        model
            .scheme
            .as_ref()
            .and_then(|scheme| scheme.rating(&model.schemas, rating))
    });
    let status = match (
        &entry.triage,
        &entry.treatment,
        &entry.verification,
        &rating,
    ) {
        (Some(_), ..) => Status::Triaged,
        (None, Some(_), Some(_), _) => Status::Verified,
        (None, Some(_), None, _) => Status::Treated,
        (None, None, _, Some(_)) => Status::Rated,
        (None, None, _, None) => Status::Identified,
    };
    let residual = entry
        .treatment
        .as_ref()
        .and_then(|treatment| residual(model.scheme.as_ref(), model, rating.as_ref(), treatment));
    let treatment = entry
        .treatment
        .as_ref()
        .map(|treatment| treatment_result(model, treatment, states));
    Assessed {
        status,
        controls: Vec::new(),
        relevant_controls: Vec::new(),
        relies_on_invalid_assumption: treatment
            .as_ref()
            .is_some_and(|treatment| treatment.invalid_assumptions(model).next().is_some()),
        triage: entry.triage.as_ref().map(|triage| match triage {
            TriageDefinition::NotApplicable { justification } => TriageResult::NotApplicable {
                justification: justification.clone(),
            },
            TriageDefinition::Duplicate { of, justification } => TriageResult::Duplicate {
                of: of.clone(),
                justification: justification.clone(),
            },
        }),
        rating,
        treatment,
        residual,
        verification: entry.verification.as_ref().map(verification_result),
    }
}

/// The result of an `Eliminate` entry whose threat isn't generated.
fn eliminate(
    model: &Model,
    entry: &EntryDefinition,
    rule_id: &str,
    element_id: &str,
    states: &HashMap<String, ControlState>,
) -> EliminatedThreat {
    let assessed = assess(model, entry, states);
    EliminatedThreat {
        id: entry.threat.clone(),
        rule_id: rule_id.to_owned(),
        element_id: element_id.to_owned(),
        rating: assessed.rating,
        treatment: assessed.treatment.expect("an elimination has a treatment"),
        residual: assessed.residual,
        verification: assessed.verification,
        relies_on_invalid_assumption: assessed.relies_on_invalid_assumption,
    }
}

// -- orphans -----------------------------------------------------------------

/// The short name of a type ID: `module.Name` is `Name`.
fn short_name(type_id: &str) -> &str {
    type_id.rsplit('.').next().unwrap_or(type_id)
}

/// Why a threat ID names no generated threat, and what the user may have
/// meant.
struct Explanation {
    reason: OrphanReason,
    message: String,
    suggestions: Vec<String>,
}

/// What a threat ID names besides the element. Rules and manual threats share
/// one namespace, so at most one of them has the ID.
enum Definition<'a> {
    Rule(&'a RuleDefinition),
    Manual(&'a ManualThreatDefinition),
}

/// `entry_threat` is the threat of the entry, which is never suggested: an entry
/// can't be a duplicate of itself.
fn explain(
    model: &Model,
    threats: &[Threat],
    entry_threat: &str,
    rule_id: &str,
    element_id: &str,
) -> Explanation {
    let others = threats.iter().filter(|threat| threat.id != entry_threat);
    let element = model.element(element_id);
    let definition = model
        .ir
        .rules
        .iter()
        .find(|rule| rule.id == rule_id)
        .map(Definition::Rule)
        .or_else(|| model.manual_threat(rule_id).map(Definition::Manual));
    match (element, definition) {
        (None, definition) => Explanation {
            reason: OrphanReason::UnknownElement,
            message: if definition.is_none() {
                format!(
                    "there is no element '{element_id}' and no rule or manual threat '{rule_id}'"
                )
            } else {
                format!("there is no element '{element_id}'")
            },
            suggestions: suggest(
                others
                    .filter(|threat| threat.rule_id == rule_id)
                    .map(|threat| (threat, threat.element_id.as_str())),
                element_id,
            ),
        },
        (Some(_), None) => Explanation {
            reason: OrphanReason::UnknownRule,
            message: format!("there is no rule or manual threat '{rule_id}'"),
            suggestions: suggest(
                others
                    .filter(|threat| threat.element_id == element_id)
                    .map(|threat| (threat, threat.rule_id.as_str())),
                rule_id,
            ),
        },
        (Some(element), Some(Definition::Rule(rule))) => Explanation {
            reason: OrphanReason::NoMatch,
            message: no_match(element, rule),
            suggestions: Vec::new(),
        },
        // The manual threat has another element, or the threat would exist.
        (Some(_), Some(Definition::Manual(manual))) => Explanation {
            reason: OrphanReason::NoMatch,
            message: format!(
                "manual threat '{}' targets '{}', not '{element_id}'",
                manual.id, manual.element
            ),
            suggestions: Vec::new(),
        },
    }
}

/// Why a rule gives no threat on an element.
fn no_match(element: &ElementDefinition, rule: &RuleDefinition) -> String {
    if element.types.contains(&rule.target) {
        format!(
            "the condition of rule '{}' is false for '{}'",
            rule.id, element.id
        )
    } else {
        format!(
            "rule '{}' targets {}, but '{}' is a {}",
            rule.id,
            short_name(&rule.target),
            element.id,
            short_name(element.types.last().map_or("", String::as_str))
        )
    }
}

/// Up to three threat IDs, nearest first. `candidates` are the threats in
/// threat order, each with the ID part to compare with `old`. The sort is
/// stable, so ties keep the threat order.
fn suggest<'a>(candidates: impl Iterator<Item = (&'a Threat, &'a str)>, old: &str) -> Vec<String> {
    let mut ranked: Vec<(usize, &Threat)> = candidates
        .map(|(threat, part)| (levenshtein(old, part), threat))
        .collect();
    ranked.sort_by_key(|(distance, _)| *distance);
    ranked
        .into_iter()
        .take(MAX_SUGGESTIONS)
        .map(|(_, threat)| threat.id.clone())
        .collect()
}

/// The result of an entry whose threat isn't generated.
fn orphan(
    model: &Model,
    threats: &[Threat],
    threat_id: &str,
    rule_id: &str,
    element_id: &str,
) -> Orphan {
    let explanation = explain(model, threats, threat_id, rule_id, element_id);
    Orphan {
        threat_id: threat_id.to_owned(),
        reason: explanation.reason,
        message: explanation.message,
        suggestions: explanation.suggestions,
    }
}

/// The entry's threat exists, but the target of its `duplicate_of` doesn't.
fn duplicate_orphan(
    model: &Model,
    threats: &[Threat],
    entry: &EntryDefinition,
    target: &str,
) -> Orphan {
    let (rule_id, element_id) = parse_threat_id(target).unwrap_or((target, ""));
    let explanation = explain(model, threats, &entry.threat, rule_id, element_id);
    Orphan {
        threat_id: entry.threat.clone(),
        reason: OrphanReason::UnknownDuplicateTarget,
        message: format!(
            "duplicate of '{target}', which is not a threat of the model: {}",
            explanation.message
        ),
        suggestions: explanation.suggestions,
    }
}

/// The edit distance between two IDs: the fewest insertions, deletions and
/// substitutions of single characters that turn one into the other.
pub fn levenshtein(left: &str, right: &str) -> usize {
    let right: Vec<char> = right.chars().collect();
    let mut previous: Vec<usize> = (0..=right.len()).collect();
    for (row, left_char) in left.chars().enumerate() {
        let mut current = vec![row + 1];
        for (column, right_char) in right.iter().enumerate() {
            let substitution = previous[column] + usize::from(left_char != *right_char);
            let deletion = previous[column + 1] + 1;
            let insertion = current[column] + 1;
            current.push(substitution.min(deletion).min(insertion));
        }
        previous = current;
    }
    previous[right.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_edit_distance() {
        assert_eq!(levenshtein("", ""), 0);
        assert_eq!(levenshtein("abc", "abc"), 0);
        assert_eq!(levenshtein("", "abc"), 3);
        assert_eq!(levenshtein("abc", ""), 3);
        assert_eq!(levenshtein("kitten", "sitting"), 3);
        assert_eq!(levenshtein("f-ordr", "f-order"), 1);
        assert_eq!(levenshtein("orders/api", "orders/web"), 3);
        // Both directions, and by characters, not bytes.
        assert_eq!(levenshtein("flaw", "lawn"), levenshtein("lawn", "flaw"));
        assert_eq!(levenshtein("café", "cafe"), 1);
    }

    fn threat(rule_id: &str, element_id: &str) -> Threat {
        Threat {
            id: format!("{rule_id}@{element_id}"),
            rule_id: rule_id.into(),
            manual: false,
            element_id: element_id.into(),
            category: None,
            title: String::new(),
            description: String::new(),
            affected_assets: Vec::new(),
            references: Vec::new(),
            undecided: false,
            assessment: Assessed::default(),
        }
    }

    fn element_suggestions(old: &str, elements: &[&str]) -> Vec<String> {
        let threats: Vec<Threat> = elements
            .iter()
            .map(|element| threat("r", element))
            .collect();
        suggest(
            threats
                .iter()
                .map(|threat| (threat, threat.element_id.as_str())),
            old,
        )
    }

    #[test]
    fn suggestions_are_ranked_by_distance() {
        assert_eq!(
            element_suggestions("web", &["wxyz", "webs", "wab", "xyz"]),
            ["r@webs", "r@wab", "r@wxyz"]
        );
    }

    #[test]
    fn suggestions_are_at_most_three_and_ties_keep_the_threat_order() {
        // All four are one edit away.
        assert_eq!(
            element_suggestions("a", &["b", "c", "d", "e"]),
            ["r@b", "r@c", "r@d"]
        );
        assert_eq!(element_suggestions("a", &["bb"]), ["r@bb"]);
        assert!(element_suggestions("a", &[]).is_empty());
    }
}
