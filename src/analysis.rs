//! The result of an analysis.

use crate::model::Model;
use crate::threat::Threat;
use crate::{engine, ir, validate};

/// The validated model and the threats found in it.
#[derive(Debug)]
pub struct Analysis {
    pub model: Model,
    /// Sorted by element ID, then rule ID.
    pub threats: Vec<Threat>,
}

/// Parse and validate the IR, then evaluate the rules.
///
/// All problems are collected and returned together.
pub fn analyze(text: &str) -> Result<Analysis, Vec<String>> {
    let ir = ir::parse(text)?;
    let model = validate::validate(ir)?;
    let threats = engine::run(&model)?;
    Ok(Analysis { model, threats })
}

impl Analysis {
    /// The threats as JSON.
    pub fn threats_json(&self) -> String {
        serde_json::to_string(&self.threats).expect("threats are serializable")
    }
}
