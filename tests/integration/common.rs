//! What the test files share: the golden IR of the web shop, the analysis of an
//! IR document, and functions that read and edit IR and results.

use _core::analysis::{Analysis, analyze};
use _core::threat::Threat;
use serde_json::{Value, json};

pub const DISCLOSURE: &str = "STRIDE.I.unencrypted-confidential-flow@f-order";
pub const REPUDIATION: &str = "STRIDE.R.no-audit-logging@orders/api";
pub const SPOOFING: &str = "STRIDE.S.external-entity@customer";
pub const TAMPERING: &str = "STRIDE.T.flow-tampering@f-order";
/// The threat of an entry in the golden IR that no rule generates.
pub const STORE: &str = "STRIDE.T.flow-tampering@orders/f-store";

/// The level scale of the simple rating scheme.
pub const RISK_LEVEL: &str = "threatweaver.rating.RiskLevel";

// -- analysis -----------------------------------------------------------------

/// The IR of the web shop with its assessment, written by the Python front end.
pub fn golden() -> Value {
    serde_json::from_str(include_str!("../data/webshop.ir.json")).expect("the golden file is JSON")
}

/// A valid IR document with every required key and an empty model, for tests
/// that build their own. The enum `t.Level` (`LOW` and `HIGH`) is the scale of
/// the rating scheme.
pub fn minimal() -> Value {
    serde_json::from_str(include_str!("../data/minimal.ir.json"))
        .expect("the minimal document is JSON")
}

pub fn run(ir: &Value) -> Analysis {
    analyze(&ir.to_string()).unwrap_or_else(|problems| panic!("problems: {problems:#?}"))
}

pub fn problems(ir: &Value) -> Vec<String> {
    analyze(&ir.to_string()).expect_err("the IR should be invalid")
}

// -- the model in the IR ------------------------------------------------------

/// The object of a list in the IR whose `key` is `value`.
fn find<'a>(ir: &'a mut Value, list: &str, key: &str, value: &str) -> &'a mut Value {
    ir[list]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|item| item[key] == value)
        .unwrap_or_else(|| panic!("nothing in '{list}' has the {key} '{value}'"))
}

/// The object with this ID in a list of the IR, e.g. `"elements"`.
pub fn item<'a>(ir: &'a mut Value, list: &str, id: &str) -> &'a mut Value {
    find(ir, list, "id", id)
}

pub fn element<'a>(ir: &'a mut Value, id: &str) -> &'a mut Value {
    item(ir, "elements", id)
}

pub fn rule<'a>(ir: &'a mut Value, id: &str) -> &'a mut Value {
    item(ir, "rules", id)
}

/// Append an object to a list of the IR.
pub fn push(ir: &mut Value, list: &str, item: Value) {
    ir[list].as_array_mut().unwrap().push(item);
}

pub fn assumption(id: &str, status: &str) -> Value {
    json!({"id": id, "name": id.to_uppercase(), "description": "", "status": status,
           "elements": [], "boundaries": [], "assets": [], "controls": [],
           "evidence": []})
}

pub fn add_assumption(ir: &mut Value, assumption: Value) {
    push(ir, "assumptions", assumption);
}

pub fn manual(id: &str, element: &str) -> Value {
    json!({"id": id, "element": element, "title": format!("Title of {id}"),
           "description": "", "category": null, "addressed_by": [], "references": []})
}

pub fn add_manual(ir: &mut Value, threat: Value) {
    push(ir, "manual_threats", threat);
}

/// The IR with a single rule `r`, without a title and a description.
pub fn with_rule(mut ir: Value, target: &str, schema: &str, when: Value) -> Value {
    ir["rules"] = json!([{"id": "r", "category": null, "target": target, "schema": schema,
                          "when": when, "title": "", "description": "", "addressed_by": [],
                          "references": []}]);
    ir
}

// -- rating schemes in the IR -------------------------------------------------

pub fn add_enum(ir: &mut Value, id: &str, variants: &[(&str, i64)]) {
    let variants: Vec<Value> = variants
        .iter()
        .map(|(name, value)| json!({"name": name, "value": value}))
        .collect();
    push(ir, "enums", json!({"id": id, "variants": variants}));
}

/// An enum value.
pub fn member(id: &str, variant: &str) -> Value {
    json!({"type": "enum", "id": id, "variant": variant})
}

pub fn number(value: i64) -> Value {
    json!({"type": "int", "value": value})
}

/// The step that reads a factor.
pub fn factor(name: &str) -> Value {
    json!({"op": "factor", "name": name})
}

// -- the assessment in the IR -------------------------------------------------

pub fn entry<'a>(ir: &'a mut Value, threat: &str) -> &'a mut Value {
    find(ir, "assessment", "threat", threat)
}

pub fn add_entry(ir: &mut Value, entry: Value) {
    push(ir, "assessment", entry);
}

pub fn remove_entry(ir: &mut Value, threat: &str) {
    ir["assessment"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["threat"] != threat);
}

/// An entry that records nothing yet, which isn't valid.
pub fn bare(threat: &str) -> Value {
    json!({"threat": threat, "triage": null, "rating": null, "treatment": null,
           "verification": null})
}

/// A rating of the simple scheme.
pub fn rating(variant: &str, rationale: Option<&str>) -> Value {
    json!({"factors": {"level": {"value": member(RISK_LEVEL, variant),
                                 "rationale": rationale}}})
}

pub fn rated(threat: &str, variant: &str) -> Value {
    let mut entry = bare(threat);
    entry["rating"] = rating(variant, None);
    entry
}

/// The treatment `Eliminate`.
pub fn eliminate(residual: Value) -> Value {
    json!({"kind": "eliminate", "assumptions": [], "rationale": "Removed.",
           "change_reference": "ADR-12", "residual": residual, "references": []})
}

// -- results ------------------------------------------------------------------

pub fn threat<'a>(analysis: &'a Analysis, id: &str) -> &'a Threat {
    analysis
        .threats
        .iter()
        .find(|threat| threat.id == id)
        .unwrap_or_else(|| panic!("no threat {id}"))
}

/// The threats as the Python front end reads them.
pub fn threats_json(analysis: &Analysis) -> Vec<Value> {
    serde_json::from_str(&analysis.threats_json()).unwrap()
}

pub fn threat_json(analysis: &Analysis, id: &str) -> Value {
    threats_json(analysis)
        .into_iter()
        .find(|threat| threat["id"] == id)
        .unwrap_or_else(|| panic!("no threat {id}"))
}

pub fn status(analysis: &Analysis, id: &str) -> String {
    threat_json(analysis, id)["status"]
        .as_str()
        .unwrap()
        .to_owned()
}

pub fn orphans(analysis: &Analysis) -> Vec<Value> {
    serde_json::from_str(&analysis.orphans_json()).unwrap()
}

pub fn eliminated(analysis: &Analysis) -> Vec<Value> {
    serde_json::from_str(&analysis.eliminated_json()).unwrap()
}

pub fn assumptions(analysis: &Analysis) -> Vec<Value> {
    serde_json::from_str(&analysis.assumptions_json()).unwrap()
}

/// The elements with a threat, in the order of the analysis. Compare with
/// `decided` and `undecided`.
pub fn threatened(ir: &Value) -> Vec<(String, bool)> {
    run(ir)
        .threats
        .iter()
        .map(|threat| (threat.element_id.clone(), threat.undecided))
        .collect()
}

pub fn decided(id: &str) -> (String, bool) {
    (id.to_owned(), false)
}

pub fn undecided(id: &str) -> (String, bool) {
    (id.to_owned(), true)
}
