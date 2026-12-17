//! The result of an analysis.

use crate::assessment::{self, EliminatedThreat, Orphan};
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
    /// `Eliminate` entries whose threat isn't generated, sorted like threats.
    pub eliminated: Vec<EliminatedThreat>,
    /// Entries that name no threat, sorted like threats.
    pub orphans: Vec<Orphan>,
}

/// Parse and validate the IR, evaluate the rules, then merge the assessment.
///
/// All problems are collected and returned together. The merge only runs if
/// nothing was found before.
pub fn analyze(text: &str) -> Result<Analysis, Vec<String>> {
    let ir = ir::parse(text)?;
    let model = validate::validate(ir)?;
    let threats = engine::run(&model)?;
    let merged = assessment::merge(&model, threats)?;
    Ok(Analysis {
        model,
        threats: merged.threats,
        eliminated: merged.eliminated,
        orphans: merged.orphans,
    })
}

impl Analysis {
    /// The threats as JSON.
    pub fn threats_json(&self) -> String {
        serde_json::to_string(&self.threats).expect("threats are serializable")
    }

    /// The eliminated threats as JSON.
    pub fn eliminated_json(&self) -> String {
        serde_json::to_string(&self.eliminated).expect("eliminated threats are serializable")
    }

    /// The orphaned entries as JSON.
    pub fn orphans_json(&self) -> String {
        serde_json::to_string(&self.orphans).expect("orphans are serializable")
    }
}
