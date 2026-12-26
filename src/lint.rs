//! Lints: named checks over the model and the assessment (chapter 8.8).
//!
//! Every lint has a stable ID and a default level. The IR can change levels,
//! and a lint at level `allow` isn't evaluated at all. The checks are
//! declarative over the validated model and the result of the merge. They
//! collect every finding. The findings are sorted, so they don't depend on the
//! order of the IR.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::assessment::{AssumptionView, EliminatedThreat, Orphan, Status, TreatmentResult};
use crate::ir::{EntryDefinition, RatingDefinition, TreatmentDefinition, TreatmentKind, Value};
use crate::model::{AssumptionStatus, ElementKind, Model};
use crate::rating::{RatingResult, Scheme};
use crate::threat::Threat;

/// How serious a finding of a lint is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// The lint isn't evaluated.
    Allow,
    Warn,
    /// Makes `analyze` raise in Python, unless the caller opts out.
    Deny,
}

impl Level {
    /// The level with this name in the IR.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "allow" => Some(Self::Allow),
            "warn" => Some(Self::Warn),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

/// Everything a check needs.
pub struct Input<'a> {
    pub model: &'a Model,
    pub threats: &'a [Threat],
    pub eliminated: &'a [EliminatedThreat],
    pub orphans: &'a [Orphan],
    pub assumptions: &'a [AssumptionView],
    /// The variant and the weight of the level `untreated-risk-above` starts
    /// at.
    pub threshold: Option<(&'a str, i64)>,
}

/// What a check found, before it gets its lint ID and level.
#[derive(Debug, Default)]
pub struct Draft {
    pub message: String,
    pub elements: Vec<String>,
    pub assets: Vec<String>,
    pub assumptions: Vec<String>,
    pub threats: Vec<String>,
}

/// Finds what a lint reports. `run` adds the ID and the level of the lint.
type Check = fn(&Input) -> Vec<Draft>;

/// A lint of the registry.
pub struct Lint {
    /// Stable, public.
    pub id: &'static str,
    pub default: Level,
    check: Check,
}

/// The lints, sorted by ID.
pub const LINTS: &[Lint] = &[
    Lint {
        id: "data-store-without-data",
        default: Level::Warn,
        check: data_store_without_data,
    },
    Lint {
        id: "disconnected-element",
        default: Level::Warn,
        check: disconnected_element,
    },
    Lint {
        id: "eliminated-threat-still-present",
        default: Level::Warn,
        check: eliminated_threat_still_present,
    },
    Lint {
        id: "factor-without-rationale",
        default: Level::Warn,
        check: factor_without_rationale,
    },
    Lint {
        id: "flow-without-data",
        default: Level::Warn,
        check: flow_without_data,
    },
    Lint {
        id: "lint-config-not-applicable",
        default: Level::Warn,
        check: lint_config_not_applicable,
    },
    Lint {
        id: "missing-required-property",
        default: Level::Deny,
        check: missing_required_property,
    },
    Lint {
        id: "mitigation-without-control",
        default: Level::Warn,
        check: mitigation_without_control,
    },
    Lint {
        id: "no-threat-sources",
        default: Level::Warn,
        check: no_threat_sources,
    },
    Lint {
        id: "orphaned-assessment",
        default: Level::Warn,
        check: orphaned_assessment,
    },
    Lint {
        id: "paired-flows-not-opposite",
        default: Level::Warn,
        check: paired_flows_not_opposite,
    },
    Lint {
        id: "residual-above-rating",
        default: Level::Warn,
        check: residual_above_rating,
    },
    Lint {
        id: "treatment-relies-on-invalid-assumption",
        default: Level::Deny,
        check: treatment_relies_on_invalid_assumption,
    },
    Lint {
        id: "unassessed-threat",
        default: Level::Warn,
        check: unassessed_threat,
    },
    Lint {
        id: "untreated-risk-above",
        default: Level::Allow,
        check: untreated_risk_above,
    },
    Lint {
        id: "unvalidated-assumption",
        default: Level::Warn,
        check: unvalidated_assumption,
    },
    Lint {
        id: "unverified-treatment",
        default: Level::Allow,
        check: unverified_treatment,
    },
];

/// The ID of the lint that needs a risk level.
pub const UNTREATED_RISK_ABOVE: &str = "untreated-risk-above";

/// The lint with this ID.
pub fn lint(id: &str) -> Option<&'static Lint> {
    LINTS.iter().find(|lint| lint.id == id)
}

/// A finding of a lint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub lint: &'static str,
    pub level: Level,
    /// Names the IDs involved.
    pub message: String,
    /// The IDs of the elements it concerns, sorted.
    pub elements: Vec<String>,
    /// The IDs of the assets it concerns, sorted.
    pub assets: Vec<String>,
    /// The IDs of the assumptions it concerns, sorted.
    pub assumptions: Vec<String>,
    /// The IDs of the threats it concerns, sorted.
    pub threats: Vec<String>,
}

/// The level of one lint in an analysis, and whether it ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Setting {
    pub id: &'static str,
    pub level: Level,
    pub default: Level,
    /// Not at `allow`, and nothing it needs is missing. Without it, no findings
    /// would look like a result.
    pub evaluated: bool,
}

/// The effective level of every lint, sorted by ID.
pub fn settings(model: &Model) -> Vec<Setting> {
    LINTS
        .iter()
        .map(|lint| Setting {
            id: lint.id,
            level: level_of(model, lint),
            default: lint.default,
            evaluated: is_evaluated(model, lint),
        })
        .collect()
}

/// Whether the lint runs: it isn't `allow`, and the threshold of
/// `untreated-risk-above` is on the level scale of the scheme.
fn is_evaluated(model: &Model, lint: &Lint) -> bool {
    let threshold_fits = || {
        let threshold = model.ir.lints.untreated_risk_above.as_ref();
        threshold.is_some_and(|value| value.id == model.ir.rating_scheme.levels)
    };
    level_of(model, lint) != Level::Allow && (lint.id != UNTREATED_RISK_ABOVE || threshold_fits())
}

/// The configured level of a lint, else its default.
fn level_of(model: &Model, lint: &Lint) -> Level {
    model
        .ir
        .lints
        .levels
        .get(lint.id)
        .and_then(|name| Level::parse(name))
        .unwrap_or(lint.default)
}

/// Problems of the lint configuration. It is part of validation.
pub fn check_configuration(model: &Model) -> Vec<String> {
    let mut problems = Vec::new();
    let configuration = &model.ir.lints;
    for (id, name) in &configuration.levels {
        if lint(id).is_none() {
            problems.push(format!("unknown lint '{id}'"));
        } else if Level::parse(name).is_none() {
            problems.push(format!(
                "lint '{id}': unknown level '{name}', expected allow, warn or deny"
            ));
        }
    }
    let scheme = &model.ir.rating_scheme;
    match &configuration.untreated_risk_above {
        Some(value) => {
            if !matches!(value.layer.as_str(), "profile" | "model" | "call") {
                problems.push(format!(
                    "lint '{UNTREATED_RISK_ABOVE}': unknown layer '{}', expected profile, \
                     model or call",
                    value.layer
                ));
            }
            if value.id != scheme.levels {
                // A threshold of the profile may not fit the scheme the model
                // chose instead. That isn't a problem, the lint doesn't run
                // (`lint-config-not-applicable`). The model and the call wrote
                // theirs for this model.
                if value.layer != "profile" {
                    problems.push(format!(
                        "lint '{UNTREATED_RISK_ABOVE}': expected a level of '{}', got '{}'",
                        scheme.levels, value.id
                    ));
                }
            } else if model
                .schemas
                .enum_number(&value.id, &value.variant)
                .is_none()
                && model.schemas.enum_variants(&value.id).is_some()
            {
                problems.push(format!(
                    "lint '{UNTREATED_RISK_ABOVE}': unknown variant '{}' of '{}'",
                    value.variant, value.id
                ));
            }
        }
        None => {
            let untreated = lint(UNTREATED_RISK_ABOVE).expect("the lint is registered");
            if level_of(model, untreated) != Level::Allow {
                problems.push(format!(
                    "lint '{UNTREATED_RISK_ABOVE}' is enabled, but no risk level is configured"
                ));
            }
        }
    }
    problems
}

/// Evaluate the lints that run (`is_evaluated`). The findings are sorted.
pub fn run(input: &Input) -> Vec<Finding> {
    let mut findings = Vec::new();
    for lint in LINTS {
        if !is_evaluated(input.model, lint) {
            continue;
        }
        let level = level_of(input.model, lint);
        for mut draft in (lint.check)(input) {
            draft.elements.sort();
            draft.assets.sort();
            draft.assumptions.sort();
            draft.threats.sort();
            findings.push(Finding {
                lint: lint.id,
                level,
                message: draft.message,
                elements: draft.elements,
                assets: draft.assets,
                assumptions: draft.assumptions,
                threats: draft.threats,
            });
        }
    }
    findings.sort_by(|left, right| {
        (
            left.lint,
            &left.threats,
            &left.assumptions,
            &left.assets,
            &left.elements,
            &left.message,
        )
            .cmp(&(
                right.lint,
                &right.threats,
                &right.assumptions,
                &right.assets,
                &right.elements,
                &right.message,
            ))
    });
    findings
}

// -- the checks ---------------------------------------------------------------

/// A finding about one threat and its element.
fn threat_draft(threat: &Threat, message: String) -> Draft {
    Draft {
        message,
        elements: vec![threat.element_id.clone()],
        threats: vec![threat.id.clone()],
        ..Draft::default()
    }
}

/// The entry of a threat or an eliminated threat, which has its text and
/// rationales as the user wrote them.
fn entries(model: &Model) -> HashMap<&str, &EntryDefinition> {
    model
        .ir
        .assessment
        .iter()
        .map(|entry| (entry.threat.as_str(), entry))
        .collect()
}

fn missing_required_property(input: &Input) -> Vec<Draft> {
    let model = input.model;
    let mut drafts = Vec::new();
    let mut check = |is_element: bool, id: &str, schema: &str, props: &BTreeMap<String, Value>| {
        for name in model.schemas.field_names(schema) {
            let required = model
                .schemas
                .field(schema, name)
                .is_some_and(|field| field.required);
            if !required || model.schemas.prop_value(schema, props, name).is_some() {
                continue;
            }
            let kind = if is_element { "element" } else { "asset" };
            let mut draft = Draft {
                message: format!("{kind} '{id}': the required property '{name}' has no value"),
                ..Draft::default()
            };
            if is_element {
                draft.elements.push(id.to_owned());
            } else {
                draft.assets.push(id.to_owned());
            }
            drafts.push(draft);
        }
    };
    for element in &model.ir.elements {
        check(true, &element.id, &element.schema, &element.props);
    }
    for asset in &model.ir.assets {
        check(false, &asset.id, &asset.schema, &asset.props);
    }
    drafts
}

/// One finding per threat, or a single one with their number if the assessment
/// is empty. Nothing is assessed on a first run, so a finding for each threat
/// would only hide the others. The single finding names no IDs, since it
/// concerns every threat.
fn unassessed_threat(input: &Input) -> Vec<Draft> {
    if input.model.ir.assessment.is_empty() {
        let message = match input.threats.len() {
            0 => return Vec::new(),
            1 => "1 threat is identified: there is no assessment yet".to_owned(),
            count => format!("{count} threats are identified: there is no assessment yet"),
        };
        return vec![Draft {
            message,
            ..Draft::default()
        }];
    }
    input
        .threats
        .iter()
        .filter(|threat| threat.assessment.status == Status::Identified)
        .map(|threat| {
            threat_draft(
                threat,
                format!(
                    "threat '{}' is identified: the assessment has no valid entry for it",
                    threat.id
                ),
            )
        })
        .collect()
}

fn orphaned_assessment(input: &Input) -> Vec<Draft> {
    input
        .orphans
        .iter()
        .map(|orphan| Draft {
            message: format!(
                "assessment entry '{}' is orphaned: {}",
                orphan.threat_id, orphan.message
            ),
            threats: vec![orphan.threat_id.clone()],
            ..Draft::default()
        })
        .collect()
}

fn eliminated_threat_still_present(input: &Input) -> Vec<Draft> {
    input
        .threats
        .iter()
        .filter_map(|threat| {
            let treatment = threat.assessment.treatment.as_ref()?;
            if treatment.kind != TreatmentKind::Eliminate {
                return None;
            }
            let reference = treatment
                .change_reference
                .as_deref()
                .map_or_else(String::new, |reference| format!(" ('{reference}')"));
            Some(threat_draft(
                threat,
                format!(
                    "threat '{}' is recorded as eliminated{reference}, but a rule still \
                     generates it",
                    threat.id
                ),
            ))
        })
        .collect()
}

fn disconnected_element(input: &Input) -> Vec<Draft> {
    let model = input.model;
    let mut connected: HashSet<&str> = HashSet::new();
    for element in &model.ir.elements {
        if let Some(flow) = &element.flow {
            connected.insert(flow.source.as_str());
            connected.insert(flow.destination.as_str());
        }
    }
    model
        .ir
        .elements
        .iter()
        .filter(|element| {
            ElementKind::of(element) != ElementKind::Flow
                && !connected.contains(element.id.as_str())
        })
        .map(|element| Draft {
            message: format!("element '{}' has no flow", element.id),
            elements: vec![element.id.clone()],
            ..Draft::default()
        })
        .collect()
}

/// A request/response pair whose flows don't run in opposite directions: the
/// source of one isn't the destination of the other. One finding per pair,
/// reported from the flow with the lower ID, listing both.
fn paired_flows_not_opposite(input: &Input) -> Vec<Draft> {
    let model = input.model;
    model
        .ir
        .elements
        .iter()
        .filter_map(|element| {
            let flow = element.flow.as_ref()?;
            let counterpart = model.counterpart(element)?;
            let other = counterpart.flow.as_ref()?;
            // Validation makes pairs mutual, so skipping the higher ID
            // reports each pair once.
            if element.id > counterpart.id
                || (flow.source == other.destination && flow.destination == other.source)
            {
                return None;
            }
            Some(Draft {
                message: format!(
                    "flows '{}' and '{}' are paired, but don't run in opposite directions",
                    element.id, counterpart.id
                ),
                elements: vec![element.id.clone(), counterpart.id.clone()],
                ..Draft::default()
            })
        })
        .collect()
}

fn flow_without_data(input: &Input) -> Vec<Draft> {
    input
        .model
        .ir
        .elements
        .iter()
        .filter(|element| {
            element
                .flow
                .as_ref()
                .is_some_and(|flow| flow.data.is_empty())
        })
        .map(|element| Draft {
            message: format!("flow '{}' carries no asset", element.id),
            elements: vec![element.id.clone()],
            ..Draft::default()
        })
        .collect()
}

/// A data store that lists nothing in `data`, since rules read what a store
/// holds from there. An asset it only names (`assets`) doesn't count.
fn data_store_without_data(input: &Input) -> Vec<Draft> {
    input
        .model
        .ir
        .elements
        .iter()
        .filter(|element| {
            element
                .store
                .as_ref()
                .is_some_and(|store| store.data.is_empty())
        })
        .map(|element| Draft {
            message: format!("data store '{}' stores no asset", element.id),
            elements: vec![element.id.clone()],
            ..Draft::default()
        })
        .collect()
}

/// The factors the user rated without a rationale: for the rating and for the
/// residual, the names in the order of the scheme. The residual an `Eliminate`
/// or a `Transfer` computes isn't written by the user and isn't checked.
fn unexplained_factors<'a>(
    entry: &EntryDefinition,
    scheme: &'a Scheme,
) -> Vec<(&'static str, Vec<&'a str>)> {
    let missing = |rating: &RatingDefinition| -> Vec<&'a str> {
        scheme
            .factor_names()
            .filter(|name| {
                rating
                    .factors
                    .get(*name)
                    .is_some_and(|factor| factor.rationale.is_none())
            })
            .collect()
    };
    let mut found = Vec::new();
    if let Some(rating) = &entry.rating {
        found.push(("rating", missing(rating)));
    }
    let residual = entry
        .treatment
        .as_ref()
        .and_then(TreatmentDefinition::residual);
    if let Some(residual) = residual {
        found.push(("residual", missing(residual)));
    }
    found.retain(|(_, names)| !names.is_empty());
    found
}

fn factor_without_rationale(input: &Input) -> Vec<Draft> {
    let Some(scheme) = &input.model.scheme else {
        return Vec::new();
    };
    let entries = entries(input.model);
    let mut drafts = Vec::new();
    let mut report = |threat_id: &str, element_id: Option<&str>| {
        let Some(entry) = entries.get(threat_id) else {
            return;
        };
        for (part, names) in unexplained_factors(entry, scheme) {
            let listed: Vec<String> = names.iter().map(|name| format!("'{name}'")).collect();
            let what = if let [only] = listed.as_slice() {
                format!("factor {only} has")
            } else {
                format!("factors {} have", listed.join(", "))
            };
            drafts.push(Draft {
                message: format!("threat '{threat_id}': the {part} {what} no rationale"),
                elements: element_id.map(str::to_owned).into_iter().collect(),
                threats: vec![threat_id.to_owned()],
                ..Draft::default()
            });
        }
    };
    for threat in input
        .threats
        .iter()
        .filter(|threat| threat.assessment.status != Status::Identified)
    {
        report(&threat.id, Some(&threat.element_id));
    }
    // The element of an eliminated threat may be gone from the model.
    for threat in input.eliminated {
        report(&threat.id, None);
    }
    drafts
}

fn lint_config_not_applicable(input: &Input) -> Vec<Draft> {
    let model = input.model;
    let Some(threshold) = &model.ir.lints.untreated_risk_above else {
        return Vec::new();
    };
    let scheme = &model.ir.rating_scheme;
    let untreated = lint(UNTREATED_RISK_ABOVE).expect("the lint is registered");
    // A threshold that doesn't fit is a problem unless the profile wrote it, so
    // only the profile's can get here. Without the lint nothing would run.
    if threshold.id == scheme.levels || level_of(model, untreated) == Level::Allow {
        return Vec::new();
    }
    let profile = model
        .ir
        .profile
        .as_ref()
        .map_or_else(String::new, |profile| {
            format!(" from the profile '{}'", profile.id)
        });
    vec![Draft {
        message: format!(
            "{UNTREATED_RISK_ABOVE} doesn't run: its threshold '{}.{}'{profile} isn't on the \
             level scale '{}' of the scheme '{}'",
            threshold.id, threshold.variant, scheme.levels, scheme.id
        ),
        ..Draft::default()
    }]
}

/// A model that can't have threats, e.g. since its profile was forgotten.
/// Without a finding it would look safe. Rules that match nothing are a
/// result, and so is a model without elements. The finding names no IDs, since
/// it concerns the whole model.
fn no_threat_sources(input: &Input) -> Vec<Draft> {
    let ir = &input.model.ir;
    if ir.elements.is_empty() || !ir.rules.is_empty() || !ir.manual_threats.is_empty() {
        return Vec::new();
    }
    vec![Draft {
        message: "no threats are possible: the model has no rules from a profile and no manual \
                  threats"
            .to_owned(),
        ..Draft::default()
    }]
}

fn unverified_treatment(input: &Input) -> Vec<Draft> {
    input
        .threats
        .iter()
        .filter(|threat| threat.assessment.status == Status::Treated)
        .filter_map(|threat| {
            let treatment = threat.assessment.treatment.as_ref()?;
            (treatment.kind != TreatmentKind::Accept).then(|| {
                threat_draft(
                    threat,
                    format!(
                        "threat '{}': the '{}' treatment isn't verified",
                        threat.id, treatment.kind
                    ),
                )
            })
        })
        .collect()
}

fn untreated_risk_above(input: &Input) -> Vec<Draft> {
    let Some((variant, weight)) = input.threshold else {
        return Vec::new();
    };
    input
        .threats
        .iter()
        .filter(|threat| threat.assessment.status == Status::Rated)
        .filter_map(|threat| {
            let level = &threat.assessment.rating.as_ref()?.level;
            (level.weight >= weight).then(|| {
                threat_draft(
                    threat,
                    format!(
                        "threat '{}' is rated {} and has no treatment (reported from {variant})",
                        threat.id, level.variant
                    ),
                )
            })
        })
        .collect()
}

fn residual_above_rating(input: &Input) -> Vec<Draft> {
    let mut drafts = Vec::new();
    let mut check = |id: &str,
                     element_id: Option<&str>,
                     rating: &Option<RatingResult>,
                     residual: &Option<RatingResult>| {
        if let (Some(rating), Some(residual)) = (rating, residual)
            && residual.is_above(rating)
        {
            drafts.push(Draft {
                message: format!(
                    "threat '{id}': the residual risk {} is above the rating {}",
                    describe(residual),
                    describe(rating)
                ),
                elements: element_id.map(str::to_owned).into_iter().collect(),
                threats: vec![id.to_owned()],
                ..Draft::default()
            });
        }
    };
    for threat in input.threats {
        let assessed = &threat.assessment;
        check(
            &threat.id,
            Some(&threat.element_id),
            &assessed.rating,
            &assessed.residual,
        );
    }
    for threat in input.eliminated {
        check(&threat.id, None, &threat.rating, &threat.residual);
    }
    drafts
}

/// The level, with the risk value in brackets if the scheme has one.
fn describe(rating: &RatingResult) -> String {
    match &rating.value {
        Some(value) => format!("{} ({value})", rating.level.variant),
        None => rating.level.variant.clone(),
    }
}

fn mitigation_without_control(input: &Input) -> Vec<Draft> {
    input
        .threats
        .iter()
        .filter_map(|threat| {
            let treatment = threat.assessment.treatment.as_ref()?;
            let mitigates = treatment.kind == TreatmentKind::Mitigate;
            (mitigates && treatment.controls.is_empty()).then(|| {
                threat_draft(
                    threat,
                    format!(
                        "threat '{}': the mitigation references no control",
                        threat.id
                    ),
                )
            })
        })
        .collect()
}

fn unvalidated_assumption(input: &Input) -> Vec<Draft> {
    input
        .assumptions
        .iter()
        .filter(|assumption| assumption.status == AssumptionStatus::Unvalidated)
        .map(|assumption| Draft {
            message: format!("assumption '{}' is unvalidated", assumption.id),
            assumptions: vec![assumption.id.clone()],
            ..Draft::default()
        })
        .collect()
}

fn treatment_relies_on_invalid_assumption(input: &Input) -> Vec<Draft> {
    let check = |id: &str, element_id: Option<&str>, treatment: &TreatmentResult| {
        let invalid: Vec<String> = treatment
            .invalid_assumptions(input.model)
            .cloned()
            .collect();
        if invalid.is_empty() {
            return None;
        }
        let names = invalid
            .iter()
            .map(|id| format!("'{id}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let noun = if invalid.len() == 1 {
            "assumption"
        } else {
            "assumptions"
        };
        Some(Draft {
            message: format!(
                "threat '{id}': the '{}' treatment relies on the invalid {noun} {names}",
                treatment.kind
            ),
            elements: element_id.map(str::to_owned).into_iter().collect(),
            assumptions: invalid,
            threats: vec![id.to_owned()],
            ..Draft::default()
        })
    };
    let threats = input.threats.iter().filter_map(|threat| {
        check(
            &threat.id,
            Some(&threat.element_id),
            threat.assessment.treatment.as_ref()?,
        )
    });
    // The element of an eliminated threat may be gone from the model.
    let eliminated = input
        .eliminated
        .iter()
        .filter_map(|threat| check(&threat.id, None, &threat.treatment));
    threats.chain(eliminated).collect()
}
