//! The result of an analysis.

use std::collections::HashMap;

use crate::assessment::{self, AssumptionView, ControlState, EliminatedThreat, Orphan};
use crate::lint::{self, Finding, Setting};
use crate::model::Model;
use crate::threat::Threat;
use crate::{engine, ir, validate};

/// The validated model, the threats found in it and what the assessment says
/// about them.
#[derive(Debug)]
pub struct Analysis {
    pub model: Model,
    /// Sorted by element ID, then rule ID.
    pub threats: Vec<Threat>,
    /// Whether the controls a surviving `Mitigate` references are planned. A
    /// control that isn't in the map is implemented, see
    /// [`Analysis::control_state`].
    control_states: HashMap<String, ControlState>,
    /// `Eliminate` entries whose threat isn't generated, sorted like threats.
    pub eliminated: Vec<EliminatedThreat>,
    /// Entries that name no threat, sorted like threats.
    pub orphans: Vec<Orphan>,
    /// Every assumption of the model, sorted by ID.
    pub assumptions: Vec<AssumptionView>,
    /// The level of every lint, sorted by lint ID.
    pub lint_settings: Vec<Setting>,
    /// What the lints found, sorted. Not every lint runs, see
    /// [`Setting::evaluated`].
    pub lints: Vec<Finding>,
}

/// Parse and validate the IR, evaluate the rules, merge the assessment, then
/// run every enabled and applicable lint (chapter 8.8).
///
/// All problems are collected and returned together. The merge only runs if
/// nothing was found before. Lint findings are no problems: they are part of
/// the result.
pub fn analyze(text: &str) -> Result<Analysis, Vec<String>> {
    let ir = ir::parse(text)?;
    let model = validate::validate(ir)?;
    let threats = engine::run(&model)?;
    let merged = assessment::merge(&model, threats)?;
    let lint_settings = lint::settings(&model);
    let lints = lint::run(&lint::Input {
        model: &model,
        threats: &merged.threats,
        eliminated: &merged.eliminated,
        orphans: &merged.orphans,
        assumptions: &merged.assumptions,
        threshold: model
            .ir
            .lints
            .untreated_risk_above
            .as_ref()
            .filter(|value| value.id == model.ir.rating_scheme.levels)
            .and_then(|value| {
                let weight = model.schemas.enum_number(&value.id, &value.variant)?;
                Some((value.variant.as_str(), weight))
            }),
    });
    Ok(Analysis {
        model,
        threats: merged.threats,
        control_states: merged.control_states,
        eliminated: merged.eliminated,
        orphans: merged.orphans,
        assumptions: merged.assumptions,
        lint_settings,
        lints,
    })
}

impl Analysis {
    /// Whether a control is planned or implemented. Without a surviving
    /// `Mitigate` entry that references it, it is implemented.
    pub fn control_state(&self, id: &str) -> ControlState {
        self.control_states
            .get(id)
            .copied()
            .unwrap_or(ControlState::Implemented)
    }

    /// The threats as JSON.
    pub fn threats_json(&self) -> String {
        serde_json::to_string(&self.threats).expect("threats are serializable")
    }

    /// The eliminated threats as JSON.
    pub fn eliminated_json(&self) -> String {
        serde_json::to_string(&self.eliminated).expect("eliminated threats are serializable")
    }

    /// The lint findings as JSON.
    pub fn lints_json(&self) -> String {
        serde_json::to_string(&self.lints).expect("findings are serializable")
    }

    /// The orphaned entries as JSON.
    pub fn orphans_json(&self) -> String {
        serde_json::to_string(&self.orphans).expect("orphans are serializable")
    }

    /// The assumptions as JSON.
    pub fn assumptions_json(&self) -> String {
        serde_json::to_string(&self.assumptions).expect("assumptions are serializable")
    }
}
