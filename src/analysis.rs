//! The result of an analysis.

use serde::Serialize;

use crate::ir::Ir;
use crate::model::Model;
use crate::{engine, validate};

/// The enum value a rule put its threats in, e.g. a STRIDE category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Category {
    pub enum_id: String,
    pub variant: String,
}

/// A threat a rule produced on an element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Threat {
    /// `<rule-id>@<full-element-id>`
    pub id: String,
    pub rule_id: String,
    pub element_id: String,
    pub category: Option<Category>,
    /// The title template of the rule. Rendering is not implemented yet.
    pub title: String,
    /// The description template of the rule. Rendering is not implemented yet.
    pub description: String,
    /// The assets a flow carries or a data store holds, sorted.
    pub affected_assets: Vec<String>,
    pub references: Vec<String>,
    /// The condition depends on a property that is unset. The threat is
    /// produced because it can't be ruled out.
    pub undecided: bool,
}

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
pub fn analyze(ir: &str) -> Result<Analysis, Vec<String>> {
    let ir = parse(ir)?;
    let model = validate::validate(ir)?;
    let threats = engine::run(&model)?;
    Ok(Analysis { model, threats })
}

/// Parse the IR. The version is checked first, so IR of another version is
/// reported as such and not as a syntax error.
pub fn parse(text: &str) -> Result<Ir, Vec<String>> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| vec![format!("the IR is not valid JSON: {e}")])?;
    match value.get("ir_version").and_then(serde_json::Value::as_u64) {
        Some(v) if v == u64::from(crate::ir::IR_VERSION) => {}
        Some(v) => {
            return Err(vec![format!(
                "unsupported IR version {v}, this core understands version {}",
                crate::ir::IR_VERSION
            )]);
        }
        None => return Err(vec!["the IR has no 'ir_version'".into()]),
    }
    serde_json::from_value(value).map_err(|e| vec![format!("invalid IR: {e}")])
}

impl Analysis {
    /// The threats as JSON.
    pub fn threats_json(&self) -> String {
        serde_json::to_string(&self.threats).expect("threats are serializable")
    }
}
