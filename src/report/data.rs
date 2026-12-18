//! The data model of the report (chapter 8.9).
//!
//! The core builds it from the analysis, and the Typst template reads it as a
//! JSON file. It is also meant as the basis of the structured export planned
//! after v1 (SR-RPT-07), so it holds the facts and no presentation. Only
//! [`Diagram`] is for the report: the DOT of the overview diagram and the texts
//! to put in it.
//!
//! Every list is sorted by ID, and the threats, eliminated threats and orphans
//! keep the order of the analysis (element ID, then rule ID). The data
//! therefore doesn't depend on the order of the IR.
//!
//! Unset properties are `null`, enum values are the name of their variant and
//! references are IDs, as in the templates of rules (chapter 8.4).

use std::collections::HashMap;

use serde::Serialize;
use serde_json::Value as Json;

use super::dot::{self, Diagram};
use crate::analysis::Analysis;
use crate::assessment::{ControlState, EliminatedThreat, Orphan, Status};
use crate::ir::{
    AssetDefinition, BoundaryDefinition, ComponentDefinition, ControlDefinition, ElementDefinition,
    RuleDefinition, Value,
};
use crate::model::{ElementKind, Model};
use crate::rating::RatingResult;
use crate::render::props;
use crate::threat::{Category, Threat};

/// The version of the shape of the data.
pub const FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct ReportData {
    pub format_version: u32,
    pub model: ModelData,
    /// The ID of the profile, if the model has one.
    pub profile: Option<String>,
    pub rating_scheme: Option<SchemeData>,
    pub boundaries: Vec<BoundaryData>,
    pub components: Vec<ComponentData>,
    pub assets: Vec<AssetData>,
    /// The DFD elements and the flows.
    pub elements: Vec<ElementData>,
    pub controls: Vec<ControlData>,
    pub threats: Vec<ThreatData>,
    pub eliminated: Vec<EliminatedThreat>,
    pub orphans: Vec<Orphan>,
    pub statistics: Statistics,
    pub rules: Vec<RuleData>,
    pub diagram: Diagram,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelData {
    pub id: String,
    pub name: String,
    pub description: String,
}

/// The rating scheme and the levels of its risk scale, lowest first.
#[derive(Debug, Clone, Serialize)]
pub struct SchemeData {
    pub id: String,
    pub kind: String,
    /// The ID of the enum of the risk levels.
    pub scale: String,
    pub levels: Vec<LevelData>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LevelData {
    pub variant: String,
    pub weight: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BoundaryData {
    pub id: String,
    pub name: String,
    pub description: String,
    pub parent: Option<String>,
    /// 0 for a boundary at the top.
    pub depth: usize,
    /// The elements whose innermost boundary this is, flows excluded.
    pub elements: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ComponentData {
    pub id: String,
    pub name: String,
    pub description: String,
    pub parent: Option<String>,
    /// The elements of the component, flows included.
    pub elements: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssetData {
    pub id: String,
    pub name: String,
    pub description: String,
    pub schema: String,
    pub props: Json,
    /// The flows that carry the asset and the data stores that hold it.
    pub elements: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ElementData {
    pub id: String,
    pub name: String,
    pub description: String,
    pub kind: ElementKind,
    pub types: Vec<String>,
    pub schema: String,
    pub props: Json,
    pub component: Option<String>,
    pub boundary: Option<String>,
    /// The IDs of the controls, sorted.
    pub controls: Vec<String>,
    pub flow: Option<FlowData>,
    /// The assets of a data store, sorted.
    pub store: Option<Vec<String>>,
    /// The IDs of the threats on the element.
    pub threats: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowData {
    pub source: String,
    pub destination: String,
    /// The IDs of the assets, sorted.
    pub data: Vec<String>,
    pub pair: Option<String>,
    pub crosses_boundary: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ControlData {
    pub id: String,
    pub name: String,
    pub description: String,
    pub state: ControlState,
    /// The elements the control is attached to.
    pub elements: Vec<String>,
    /// The threats a `Mitigate` references the control for, in the order of
    /// the analysis.
    pub mitigates: Vec<String>,
}

/// A threat and the name and kind of its element.
#[derive(Debug, Clone, Serialize)]
pub struct ThreatData {
    #[serde(flatten)]
    pub threat: Threat,
    pub element_name: String,
    pub element_kind: ElementKind,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleData {
    pub id: String,
    pub category: Option<Category>,
    /// The type ID of the elements the rule targets.
    pub target: String,
    /// The templates, not rendered.
    pub title: String,
    pub description: String,
    pub references: Vec<String>,
    /// How many threats the rule produced.
    pub threats: usize,
}

/// The overview of the mitigation status (chapter 8.9).
#[derive(Debug, Clone, Serialize)]
pub struct Statistics {
    pub threats: usize,
    pub by_status: StatusCounts,
    pub by_treatment: TreatmentCounts,
    /// Threats that need nothing more: verified ones, and accepted ones, which
    /// can't be verified.
    pub complete: usize,
    /// Threats marked not applicable or duplicate. Together with `complete`
    /// and `open` they add up to `threats`.
    pub closed_by_triage: usize,
    /// Threats that are neither complete nor closed by triage.
    pub open: usize,
    /// Threats that exist only because a value is missing.
    pub undecided: usize,
    /// `Eliminate` entries whose threat is gone.
    pub eliminated: usize,
    pub orphans: usize,
    /// Per level of the scale, lowest first. Empty without a rating scheme.
    pub risk: Vec<RiskCount>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct StatusCounts {
    pub identified: usize,
    pub triaged: usize,
    pub rated: usize,
    pub treated: usize,
    pub verified: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TreatmentCounts {
    pub accept: usize,
    pub mitigate: usize,
    pub transfer: usize,
    pub eliminate: usize,
}

/// How many threats have a risk level before and after treatment.
#[derive(Debug, Clone, Serialize)]
pub struct RiskCount {
    pub variant: String,
    pub weight: i64,
    /// Rated threats with this level in their rating.
    pub initial: usize,
    /// Rated threats with this level after treatment. A threat without a
    /// residual keeps its rating.
    pub residual: usize,
}

/// Build the data model of an analysis.
pub fn build(analysis: &Analysis) -> ReportData {
    let model = &analysis.model;
    let ir = &model.ir;

    let mut elements: Vec<&ElementDefinition> = ir.elements.iter().collect();
    elements.sort_by(|left, right| left.id.cmp(&right.id));
    let mut threats_of: HashMap<&str, Vec<String>> = HashMap::new();
    for threat in &analysis.threats {
        threats_of
            .entry(&threat.element_id)
            .or_default()
            .push(threat.id.clone());
    }

    ReportData {
        format_version: FORMAT_VERSION,
        model: ModelData {
            id: ir.model.id.clone(),
            name: ir.model.name.clone(),
            description: ir.model.description.clone(),
        },
        profile: ir.profile.as_ref().map(|profile| profile.id.clone()),
        rating_scheme: scheme(model),
        boundaries: boundaries(model, &elements),
        components: components(model, &elements),
        assets: assets(model, &elements),
        elements: elements
            .iter()
            .map(|element| element_data(model, element, &threats_of))
            .collect(),
        controls: controls(analysis, &elements),
        threats: threats(analysis),
        eliminated: analysis.eliminated.clone(),
        orphans: analysis.orphans.clone(),
        statistics: statistics(analysis),
        rules: rules(analysis),
        diagram: dot::diagram(model),
    }
}

fn sorted_ids(ids: &[String]) -> Vec<String> {
    let mut ids = ids.to_vec();
    ids.sort();
    ids.dedup();
    ids
}

fn scheme(model: &Model) -> Option<SchemeData> {
    let scheme = model.scheme.as_ref()?;
    let mut levels: Vec<LevelData> = model
        .schemas
        .enum_variants(&scheme.levels)?
        .iter()
        .map(|(variant, &weight)| LevelData {
            variant: variant.clone(),
            weight,
        })
        .collect();
    levels.sort_by(|left, right| (left.weight, &left.variant).cmp(&(right.weight, &right.variant)));
    let definition = model.ir.rating_scheme.as_ref()?;
    Some(SchemeData {
        id: definition.id.clone(),
        kind: definition.kind.clone(),
        scale: scheme.levels.clone(),
        levels,
    })
}

fn boundaries(model: &Model, elements: &[&ElementDefinition]) -> Vec<BoundaryData> {
    let mut boundaries: Vec<&BoundaryDefinition> = model.ir.boundaries.iter().collect();
    boundaries.sort_by(|left, right| left.id.cmp(&right.id));
    boundaries
        .into_iter()
        .map(|boundary| {
            let mut depth = 0;
            let mut current = boundary.parent.as_deref();
            // A cycle is a validation problem. The bound keeps this finite.
            while let Some(parent) = current
                && depth <= model.ir.boundaries.len()
            {
                depth += 1;
                current = model.boundary_parent(parent);
            }
            BoundaryData {
                id: boundary.id.clone(),
                name: boundary.name.clone(),
                description: boundary.description.clone(),
                parent: boundary.parent.clone(),
                depth,
                elements: elements
                    .iter()
                    .filter(|element| {
                        element.boundary.as_deref() == Some(boundary.id.as_str())
                            && ElementKind::of(element) != ElementKind::Flow
                    })
                    .map(|element| element.id.clone())
                    .collect(),
            }
        })
        .collect()
}

fn components(model: &Model, elements: &[&ElementDefinition]) -> Vec<ComponentData> {
    let mut components: Vec<&ComponentDefinition> = model.ir.components.iter().collect();
    components.sort_by(|left, right| left.id.cmp(&right.id));
    components
        .into_iter()
        .map(|component| ComponentData {
            id: component.id.clone(),
            name: component.name.clone(),
            description: component.description.clone(),
            parent: component.parent.clone(),
            elements: elements
                .iter()
                .filter(|element| element.component.as_deref() == Some(component.id.as_str()))
                .map(|element| element.id.clone())
                .collect(),
        })
        .collect()
}

fn assets(model: &Model, elements: &[&ElementDefinition]) -> Vec<AssetData> {
    let mut assets: Vec<&AssetDefinition> = model.ir.assets.iter().collect();
    assets.sort_by(|left, right| left.id.cmp(&right.id));
    assets
        .into_iter()
        .map(|asset| AssetData {
            id: asset.id.clone(),
            name: asset.name.clone(),
            description: asset.description.clone(),
            schema: asset.schema.clone(),
            props: props(model, &asset.schema, &asset.props),
            elements: elements
                .iter()
                .filter(|element| carried_assets(element).contains(&asset.id))
                .map(|element| element.id.clone())
                .collect(),
        })
        .collect()
}

/// The assets a flow carries or a data store holds, sorted.
fn carried_assets(element: &ElementDefinition) -> Vec<String> {
    match (&element.flow, &element.store) {
        (Some(flow), _) => sorted_ids(&flow.data),
        (None, Some(store)) => sorted_ids(&store.data),
        (None, None) => Vec::new(),
    }
}

fn element_data(
    model: &Model,
    element: &ElementDefinition,
    threats_of: &HashMap<&str, Vec<String>>,
) -> ElementData {
    ElementData {
        id: element.id.clone(),
        name: element.name.clone(),
        description: element.description.clone(),
        kind: ElementKind::of(element),
        types: element.types.clone(),
        schema: element.schema.clone(),
        props: props(model, &element.schema, &element.props),
        component: element.component.clone(),
        boundary: element.boundary.clone(),
        controls: sorted_ids(&element.controls),
        flow: element.flow.as_ref().map(|flow| FlowData {
            source: flow.source.clone(),
            destination: flow.destination.clone(),
            data: sorted_ids(&flow.data),
            pair: flow.pair.clone(),
            crosses_boundary: model.crosses_boundary(element).unwrap_or(false),
        }),
        store: element.store.as_ref().map(|store| sorted_ids(&store.data)),
        threats: threats_of
            .get(element.id.as_str())
            .cloned()
            .unwrap_or_default(),
    }
}

fn controls(analysis: &Analysis, elements: &[&ElementDefinition]) -> Vec<ControlData> {
    let mut controls: Vec<&ControlDefinition> = analysis.model.ir.controls.iter().collect();
    controls.sort_by(|left, right| left.id.cmp(&right.id));
    // Only `Mitigate` references controls, so eliminated threats have none.
    let mut mitigates: HashMap<&str, Vec<String>> = HashMap::new();
    for threat in &analysis.threats {
        let treatment = threat.assessment.treatment.as_ref();
        for control in treatment.iter().flat_map(|treatment| &treatment.controls) {
            mitigates
                .entry(&control.id)
                .or_default()
                .push(threat.id.clone());
        }
    }
    controls
        .into_iter()
        .map(|control| ControlData {
            id: control.id.clone(),
            name: control.name.clone(),
            description: control.description.clone(),
            state: analysis.control_state(&control.id),
            elements: elements
                .iter()
                .filter(|element| element.controls.contains(&control.id))
                .map(|element| element.id.clone())
                .collect(),
            mitigates: mitigates.remove(control.id.as_str()).unwrap_or_default(),
        })
        .collect()
}

fn threats(analysis: &Analysis) -> Vec<ThreatData> {
    analysis
        .threats
        .iter()
        .map(|threat| {
            let element = analysis.model.element(&threat.element_id);
            ThreatData {
                threat: threat.clone(),
                element_name: element
                    .map(|element| element.name.clone())
                    .unwrap_or_default(),
                element_kind: element.map_or(ElementKind::Other, ElementKind::of),
            }
        })
        .collect()
}

fn rules(analysis: &Analysis) -> Vec<RuleData> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for threat in &analysis.threats {
        *counts.entry(&threat.rule_id).or_default() += 1;
    }
    let mut rules: Vec<&RuleDefinition> = analysis.model.ir.rules.iter().collect();
    rules.sort_by(|left, right| left.id.cmp(&right.id));
    rules
        .into_iter()
        .map(|rule| RuleData {
            id: rule.id.clone(),
            category: match &rule.category {
                Some(Value::Enum { id, variant }) => Some(Category {
                    enum_id: id.clone(),
                    variant: variant.clone(),
                }),
                _ => None,
            },
            target: rule.target.clone(),
            title: rule.title.clone(),
            description: rule.description.clone(),
            references: rule.references.clone(),
            threats: counts.get(rule.id.as_str()).copied().unwrap_or_default(),
        })
        .collect()
}

fn statistics(analysis: &Analysis) -> Statistics {
    let mut by_status = StatusCounts::default();
    let mut by_treatment = TreatmentCounts::default();
    let mut complete = 0;
    let mut closed_by_triage = 0;
    for threat in &analysis.threats {
        let assessed = &threat.assessment;
        match assessed.status {
            Status::Identified => by_status.identified += 1,
            Status::Triaged => {
                by_status.triaged += 1;
                closed_by_triage += 1;
            }
            Status::Rated => by_status.rated += 1,
            Status::Treated => by_status.treated += 1,
            Status::Verified => by_status.verified += 1,
            // Only eliminated threats have it, and they aren't in the list.
            Status::Eliminated => {}
        }
        let kind = assessed.treatment.as_ref().map(|treatment| treatment.kind);
        match kind {
            Some("accept") => by_treatment.accept += 1,
            Some("mitigate") => by_treatment.mitigate += 1,
            Some("transfer") => by_treatment.transfer += 1,
            Some("eliminate") => by_treatment.eliminate += 1,
            _ => {}
        }
        if assessed.status == Status::Verified
            || (assessed.status == Status::Treated && kind == Some("accept"))
        {
            complete += 1;
        }
    }
    Statistics {
        threats: analysis.threats.len(),
        by_status,
        by_treatment,
        complete,
        closed_by_triage,
        open: analysis.threats.len() - complete - closed_by_triage,
        undecided: analysis
            .threats
            .iter()
            .filter(|threat| threat.undecided)
            .count(),
        eliminated: analysis.eliminated.len(),
        orphans: analysis.orphans.len(),
        risk: risk_counts(analysis),
    }
}

fn risk_counts(analysis: &Analysis) -> Vec<RiskCount> {
    let Some(scheme) = scheme(&analysis.model) else {
        return Vec::new();
    };
    let ratings: Vec<(&RatingResult, &RatingResult)> = analysis
        .threats
        .iter()
        .filter_map(|threat| {
            let rating = threat.assessment.rating.as_ref()?;
            Some((
                rating,
                threat.assessment.residual.as_ref().unwrap_or(rating),
            ))
        })
        .collect();
    scheme
        .levels
        .into_iter()
        .map(|level| RiskCount {
            initial: ratings
                .iter()
                .filter(|(rating, _)| rating.level.variant == level.variant)
                .count(),
            residual: ratings
                .iter()
                .filter(|(_, residual)| residual.level.variant == level.variant)
                .count(),
            variant: level.variant,
            weight: level.weight,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::report::testing::{analysis_of, golden};

    fn data_of(ir: &Value) -> Value {
        serde_json::to_value(build(&analysis_of(ir))).unwrap()
    }

    fn ids(list: &Value) -> Vec<&str> {
        list.as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn the_model_and_its_scheme() {
        let data = data_of(&golden());
        assert_eq!(data["format_version"], 1);
        assert_eq!(data["model"]["name"], "Web shop");
        assert_eq!(data["profile"], "shop");
        assert_eq!(data["rating_scheme"]["id"], "threatweaver.rating.simple");
        let levels: Vec<&str> = data["rating_scheme"]["levels"]
            .as_array()
            .unwrap()
            .iter()
            .map(|level| level["variant"].as_str().unwrap())
            .collect();
        assert_eq!(levels, ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]);
    }

    #[test]
    fn the_structure_of_the_model() {
        let data = data_of(&golden());
        assert_eq!(ids(&data["boundaries"]), ["cloud", "internet"]);
        assert_eq!(
            data["boundaries"][0]["elements"],
            json!(["orders/api", "orders/db"])
        );
        assert_eq!(data["boundaries"][0]["depth"], 0);
        assert_eq!(ids(&data["components"]), ["orders"]);
        assert_eq!(
            data["components"][0]["elements"],
            json!(["orders/api", "orders/db", "orders/f-store"])
        );
        assert_eq!(ids(&data["assets"]), ["card-data", "order-data"]);
        assert_eq!(
            data["assets"][0]["elements"],
            json!(["f-order"]),
            "card data travels in one flow"
        );
        assert_eq!(
            ids(&data["elements"]),
            [
                "customer",
                "f-confirm",
                "f-order",
                "orders/api",
                "orders/db",
                "orders/f-store"
            ]
        );
        let flow = &data["elements"][2];
        assert_eq!(flow["kind"], "flow");
        assert_eq!(flow["flow"]["source"], "customer");
        assert_eq!(flow["flow"]["data"], json!(["card-data", "order-data"]));
        assert_eq!(flow["flow"]["crosses_boundary"], true);
        assert_eq!(flow["flow"]["pair"], "f-confirm");
        assert_eq!(flow["props"]["encrypted"], false);
        assert_eq!(flow["controls"], json!(["order-signing"]));
        assert_eq!(flow["threats"].as_array().unwrap().len(), 2);
        assert_eq!(data["elements"][3]["kind"], "process");
        assert_eq!(data["elements"][4]["kind"], "data_store");
        assert_eq!(data["elements"][4]["store"], json!(["order-data"]));
        assert_eq!(data["elements"][5]["flow"]["crosses_boundary"], false);
    }

    #[test]
    fn threats_carry_their_assessment_and_element() {
        let data = data_of(&golden());
        let threats = data["threats"].as_array().unwrap();
        assert_eq!(threats.len(), 4);
        let tampering = threats
            .iter()
            .find(|threat| threat["id"] == "STRIDE.T.flow-tampering@f-order")
            .unwrap();
        assert_eq!(tampering["status"], "verified");
        assert_eq!(tampering["element_name"], "Place order");
        assert_eq!(tampering["element_kind"], "flow");
        assert_eq!(tampering["rating"]["level"]["variant"], "HIGH");
        assert_eq!(tampering["residual"]["level"]["variant"], "LOW");
        assert_eq!(tampering["treatment"]["kind"], "mitigate");
        assert_eq!(tampering["verification"]["evidence"], json!(["TEST-117"]));
        assert_eq!(data["orphans"].as_array().unwrap().len(), 1);
        assert_eq!(data["eliminated"], json!([]));
    }

    #[test]
    fn controls_know_their_elements_threats_and_state() {
        let data = data_of(&golden());
        let control = &data["controls"][0];
        assert_eq!(control["id"], "order-signing");
        assert_eq!(control["state"], "implemented");
        assert_eq!(control["elements"], json!(["f-order"]));
        assert_eq!(
            control["mitigates"],
            json!(["STRIDE.T.flow-tampering@f-order"])
        );

        // Without the verification, the control is only planned.
        let mut ir = golden();
        for entry in ir["assessment"].as_array_mut().unwrap() {
            if entry["threat"] == "STRIDE.T.flow-tampering@f-order" {
                entry["verification"] = Value::Null;
            }
        }
        assert_eq!(data_of(&ir)["controls"][0]["state"], "planned");
    }

    #[test]
    fn the_statistics_count_by_status_and_risk() {
        let data = data_of(&golden());
        let statistics = &data["statistics"];
        assert_eq!(statistics["threats"], 4);
        assert_eq!(
            statistics["by_status"],
            json!({"identified": 1, "triaged": 1, "rated": 1, "treated": 0, "verified": 1})
        );
        assert_eq!(
            statistics["by_treatment"],
            json!({"accept": 0, "mitigate": 1, "transfer": 0, "eliminate": 0})
        );
        assert_eq!(statistics["complete"], 1);
        assert_eq!(statistics["undecided"], 0);
        assert_eq!(statistics["orphans"], 1);
        let risk: Vec<(&str, u64, u64)> = statistics["risk"]
            .as_array()
            .unwrap()
            .iter()
            .map(|level| {
                (
                    level["variant"].as_str().unwrap(),
                    level["initial"].as_u64().unwrap(),
                    level["residual"].as_u64().unwrap(),
                )
            })
            .collect();
        // The mitigated threat drops from HIGH to LOW, the rated one stays.
        assert_eq!(
            risk,
            [
                ("NONE", 0, 0),
                ("LOW", 0, 1),
                ("MEDIUM", 0, 0),
                ("HIGH", 2, 1),
                ("CRITICAL", 0, 0)
            ]
        );
    }

    #[test]
    fn triaged_threats_are_closed_apart_from_the_complete_ones() {
        // The M0 example has one verified and one triaged (not applicable)
        // threat, a rated one and one without an entry.
        let statistics = &data_of(&golden())["statistics"];
        assert_eq!(statistics["by_status"]["triaged"], 1);
        assert_eq!(statistics["complete"], 1);
        assert_eq!(statistics["closed_by_triage"], 1);
        assert_eq!(statistics["open"], 2);
        assert_eq!(statistics["threats"], 4);
    }

    #[test]
    fn a_duplicate_is_closed_even_if_the_threat_it_duplicates_is_open() {
        let mut ir = golden();
        ir["assessment"].as_array_mut().unwrap().push(json!({
            "threat": "STRIDE.R.no-audit-logging@orders/api",
            "triage": {
                "kind": "duplicate",
                "of": "STRIDE.I.unencrypted-confidential-flow@f-order",
                "justification": "Same.",
            },
            "rating": null, "treatment": null, "verification": null,
        }));
        let statistics = &data_of(&ir)["statistics"];
        assert_eq!(statistics["by_status"]["triaged"], 2);
        assert_eq!(statistics["complete"], 1);
        assert_eq!(statistics["closed_by_triage"], 2);
        // Only the duplicated threat (rated) is left open.
        assert_eq!(statistics["open"], 1);
    }

    #[test]
    fn complete_closed_and_open_add_up_to_the_threats() {
        let mut ir = golden();
        for entry in ir["assessment"].as_array_mut().unwrap() {
            if entry["threat"] == "STRIDE.I.unencrypted-confidential-flow@f-order" {
                entry["treatment"] = json!({
                    "kind": "accept", "rationale": "Accepted.", "references": [],
                });
            }
        }
        for variant in [golden(), ir.clone()] {
            let statistics = &data_of(&variant)["statistics"];
            let sum = ["complete", "closed_by_triage", "open"]
                .iter()
                .map(|key| statistics[key].as_u64().unwrap())
                .sum::<u64>();
            assert_eq!(sum, statistics["threats"].as_u64().unwrap());
        }
        // With the acceptance, the accepted threat moves from open to complete.
        let statistics = &data_of(&ir)["statistics"];
        assert_eq!(
            (&statistics["complete"], &statistics["open"]),
            (&json!(2), &json!(1))
        );
    }

    #[test]
    fn accepted_threats_count_as_complete() {
        let mut ir = golden();
        for entry in ir["assessment"].as_array_mut().unwrap() {
            if entry["threat"] == "STRIDE.I.unencrypted-confidential-flow@f-order" {
                entry["treatment"] = json!({
                    "kind": "accept", "rationale": "Accepted.", "references": [],
                });
            }
        }
        let statistics = &data_of(&ir)["statistics"];
        assert_eq!(statistics["by_status"]["treated"], 1);
        assert_eq!(statistics["by_treatment"]["accept"], 1);
        assert_eq!(statistics["complete"], 2);
    }

    #[test]
    fn eliminated_threats_are_counted_apart_from_the_threats() {
        let mut ir = golden();
        let assessment = ir["assessment"].as_array_mut().unwrap();
        for entry in assessment.iter_mut() {
            if entry["threat"] == "STRIDE.I.unencrypted-confidential-flow@f-order" {
                entry["treatment"] = json!({
                    "kind": "transfer", "rationale": "Insured.", "residual": null,
                    "references": [],
                });
            }
        }
        // The element is gone, so the threat is eliminated.
        assessment.push(json!({
            "threat": "STRIDE.I.unencrypted-confidential-flow@f-debug-port",
            "triage": null, "rating": null, "verification": null,
            "treatment": {
                "kind": "eliminate", "rationale": "Removed the port.",
                "change_reference": "ADR-13", "residual": null, "references": [],
            },
        }));
        let data = data_of(&ir);
        assert_eq!(
            ids(&data["eliminated"]),
            ["STRIDE.I.unencrypted-confidential-flow@f-debug-port"]
        );
        let statistics = &data["statistics"];
        assert_eq!(statistics["threats"], 4);
        assert_eq!(statistics["eliminated"], 1);
        assert_eq!(statistics["orphans"], 1);
        assert_eq!(
            statistics["by_treatment"],
            json!({"accept": 0, "mitigate": 1, "transfer": 1, "eliminate": 0})
        );
        assert_eq!(statistics["by_status"]["treated"], 1);
        // A transfer without a residual keeps its rating: HIGH stays HIGH.
        let high = statistics["risk"]
            .as_array()
            .unwrap()
            .iter()
            .find(|level| level["variant"] == "HIGH")
            .unwrap();
        assert_eq!(
            (&high["initial"], &high["residual"]),
            (&json!(2), &json!(1))
        );
    }

    #[test]
    fn rules_count_their_threats() {
        let data = data_of(&golden());
        let rules: Vec<(&str, u64)> = data["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| {
                (
                    rule["id"].as_str().unwrap(),
                    rule["threats"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            rules,
            [
                ("STRIDE.I.unencrypted-confidential-flow", 1),
                ("STRIDE.R.no-audit-logging", 1),
                ("STRIDE.S.external-entity", 1),
                ("STRIDE.T.flow-tampering", 1),
            ]
        );
        assert_eq!(
            data["rules"][0]["category"]["variant"],
            "INFORMATION_DISCLOSURE"
        );
        // The templates stay unrendered.
        assert!(
            data["rules"][0]["title"]
                .as_str()
                .unwrap()
                .contains("{{ target.name }}")
        );
    }

    #[test]
    fn without_a_rating_scheme_there_are_no_risk_counts() {
        let mut ir = golden();
        ir["rating_scheme"] = Value::Null;
        ir["assessment"] = json!([]);
        let data = data_of(&ir);
        assert_eq!(data["rating_scheme"], Value::Null);
        assert_eq!(data["statistics"]["risk"], json!([]));
        assert_eq!(data["statistics"]["by_status"]["identified"], 4);
    }

    #[test]
    fn the_diagram_is_part_of_the_data() {
        let data = data_of(&golden());
        assert_eq!(data["diagram"]["status"], "drawn");
        assert_eq!(data["diagram"]["elements"], 3);
        assert_eq!(data["diagram"]["flows"], 3);
    }

    #[test]
    fn the_data_doesnt_depend_on_the_order_of_the_ir() {
        // A second control, so that the order of the controls matters.
        let mut base = golden();
        base["controls"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "a-extra", "name": "Extra", "description": ""}));
        base["elements"][0]["controls"] = json!(["a-extra"]);
        let expected = data_of(&base);
        assert_eq!(ids(&expected["controls"]), ["a-extra", "order-signing"]);
        let mut reversed = base.clone();
        for key in [
            "elements",
            "boundaries",
            "components",
            "assets",
            "controls",
            "rules",
            "assessment",
            "enums",
            "schemas",
        ] {
            reversed[key].as_array_mut().unwrap().reverse();
        }
        // The elements of a flow and the controls of an element too.
        for element in reversed["elements"].as_array_mut().unwrap() {
            element["controls"].as_array_mut().unwrap().reverse();
            if let Some(flow) = element.get_mut("flow") {
                flow["data"].as_array_mut().unwrap().reverse();
            }
        }
        assert_eq!(data_of(&reversed), expected);
    }
}
