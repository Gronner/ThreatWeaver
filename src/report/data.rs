//! The data model of the report (chapter 8.9).
//!
//! The core builds it from the analysis, and the Typst template reads it as a
//! JSON file. It is also meant as the basis of the structured export planned
//! after v1 (SR-RPT-07), so it holds the facts and no presentation. Only
//! [`Diagram`] is for the report: the DOT of the overview diagram and the texts
//! to put in it.
//!
//! Model objects and rules are sorted by ID. Threats, eliminated threats and
//! orphans keep the order of the analysis (element ID, then rule ID). Factors
//! follow the scheme, and evidence and references keep the user's order.
//!
//! Unset properties are `null`, enum values are the name of their variant and
//! references are IDs, as in the templates of rules (chapter 8.4).

use std::collections::HashMap;

use serde::Serialize;
use serde_json::Value as Json;

use super::dot::{self, Diagram};
use crate::analysis::Analysis;
use crate::assessment::{AssumptionView, ControlState, EliminatedThreat, Orphan, Status};
use crate::ids::sorted_ids;
use crate::ir::{
    AssetDefinition, BoundaryDefinition, ComponentDefinition, ControlDefinition, ElementDefinition,
    RuleDefinition, Step, StepResult, TreatmentKind,
};
use crate::lint::{Finding, Level};
use crate::model::{AssumptionStatus, ElementKind, Model};
use crate::rating::{LevelResult, RatingResult, Scheme, ordered_variants};
use crate::render::props;
use crate::threat::{Category, Threat};

/// The version of the shape of the data.
pub const FORMAT_VERSION: u32 = 10;

/// Everything a template can read, as `data.json`.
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
    /// Every assumption, with the threats that rely on it, sorted by ID.
    pub assumptions: Vec<AssumptionView>,
    pub threats: Vec<ThreatData>,
    pub eliminated: Vec<EliminatedThreat>,
    pub orphans: Vec<Orphan>,
    pub lints: LintsData,
    pub statistics: Statistics,
    pub rules: Vec<RuleData>,
    pub diagram: Diagram,
}

/// The texts of the model itself.
#[derive(Debug, Clone, Serialize)]
pub struct ModelData {
    pub id: String,
    pub name: String,
    pub description: String,
}

/// The rating scheme: its factors and the levels of its risk scale, lowest
/// first, and the matrix if the level is one.
#[derive(Debug, Clone, Serialize)]
pub struct SchemeData {
    pub id: String,
    pub kind: String,
    /// The ID of the enum of the risk levels.
    pub scale: String,
    pub levels: Vec<LevelData>,
    /// In the order of the scheme.
    pub factors: Vec<SchemeFactorData>,
    /// Whether ratings have a risk value.
    pub has_value: bool,
    /// Whether the level is a factor as it was rated, not computed from the
    /// factors.
    pub level_is_factor: bool,
    /// The level as a table, if it is a `matrix` step over two factors.
    pub matrix: Option<MatrixData>,
}

/// A factor of the rating scheme with its scale.
#[derive(Debug, Clone, Serialize)]
pub struct SchemeFactorData {
    pub name: String,
    /// The ID of the enum of the factor.
    pub scale: String,
    /// The variants of the scale, lowest first.
    pub variants: Vec<LevelData>,
}

/// A likelihood and impact matrix: a level variant per pair of variants of the
/// two factors, rows and columns lowest first.
#[derive(Debug, Clone, Serialize)]
pub struct MatrixData {
    /// The name of the factor of the rows.
    pub row: String,
    /// The name of the factor of the columns.
    pub column: String,
    /// One list per row, with one level variant per column.
    pub cells: Vec<Vec<String>>,
}

/// A variant of a scale.
#[derive(Debug, Clone, Serialize)]
pub struct LevelData {
    pub variant: String,
    pub weight: i64,
}

/// A trust boundary with the elements directly in it.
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

/// A component with what belongs to it.
#[derive(Debug, Clone, Serialize)]
pub struct ComponentData {
    pub id: String,
    pub name: String,
    pub description: String,
    pub parent: Option<String>,
    /// The elements of the component, flows included.
    pub elements: Vec<String>,
    /// The IDs of the controls it owns, sorted.
    pub controls: Vec<String>,
    /// The IDs of the assets it owns, sorted.
    pub assets: Vec<String>,
}

/// An asset with the elements that carry, hold or name it.
#[derive(Debug, Clone, Serialize)]
pub struct AssetData {
    pub id: String,
    pub name: String,
    pub description: String,
    pub schema: String,
    pub props: Json,
    /// The component that owns it.
    pub component: Option<String>,
    /// The flows that carry the asset, the data stores that hold it and the
    /// elements that name it, each once.
    pub elements: Vec<String>,
}

/// A DFD element or a flow with its threats.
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
    /// The IDs of the assets it names (`assets=`), sorted. The assets a flow
    /// carries are in `flow`, those of a data store in `store`.
    pub assets: Vec<String>,
    pub flow: Option<FlowData>,
    /// The assets of a data store, sorted.
    pub store: Option<Vec<String>>,
    /// The IDs of the threats on the element.
    pub threats: Vec<String>,
    /// The highest risk level of its rated threats after treatment. A threat
    /// without a residual keeps its rating. `None` if no threat is rated.
    pub highest_level: Option<String>,
}

/// What only a flow has.
#[derive(Debug, Clone, Serialize)]
pub struct FlowData {
    pub source: String,
    pub destination: String,
    /// The IDs of the assets, sorted.
    pub data: Vec<String>,
    /// The ID of its counterpart.
    pub pair: Option<String>,
    pub crosses_boundary: bool,
}

/// A control with its state, and where it is used.
#[derive(Debug, Clone, Serialize)]
pub struct ControlData {
    pub id: String,
    pub name: String,
    pub description: String,
    /// The security properties it provides, sorted by enum and variant.
    pub kinds: Vec<Category>,
    /// In the order of the user.
    pub evidence: Vec<String>,
    /// The component that owns it.
    pub component: Option<String>,
    pub state: ControlState,
    /// The elements the control is attached to.
    pub elements: Vec<String>,
    /// The threats a `Mitigate` references the control for, in the order of
    /// the analysis.
    pub mitigates: Vec<String>,
}

/// A threat, whether it is open, and the name and kind of its element.
#[derive(Debug, Clone, Serialize)]
pub struct ThreatData {
    #[serde(flatten)]
    pub threat: Threat,
    /// Neither complete nor closed by triage, as [`Statistics::open`] counts.
    pub open: bool,
    pub element_name: String,
    pub element_kind: ElementKind,
}

/// A rule of the profile.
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

/// The lint summary (chapters 8.8 and 8.9).
#[derive(Debug, Clone, Serialize)]
pub struct LintsData {
    pub counts: LintCounts,
    /// Every lint of the core, sorted by ID, also those that are `allow` and
    /// weren't evaluated.
    pub by_lint: Vec<LintSummary>,
    /// All findings, sorted as in the analysis.
    pub findings: Vec<Finding>,
}

/// How many findings there are per level. `allow` has none, since those lints
/// aren't evaluated.
#[derive(Debug, Clone, Serialize)]
pub struct LintCounts {
    pub deny: usize,
    pub warn: usize,
    pub total: usize,
}

/// A lint with its level and the number of its findings.
#[derive(Debug, Clone, Serialize)]
pub struct LintSummary {
    pub id: &'static str,
    pub level: Level,
    /// The level the core gives the lint without configuration.
    pub default: Level,
    /// Whether the lint ran. If not, no findings say nothing.
    pub evaluated: bool,
    pub findings: usize,
}

/// The overview of the mitigation status (chapter 8.9).
#[derive(Debug, Clone, Serialize)]
pub struct Statistics {
    pub threats: usize,
    /// How many of the threats the user added by hand.
    pub manual: usize,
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
    /// Threats whose condition is unknown, so they can't be ruled out.
    pub undecided: usize,
    /// `Eliminate` entries whose threat is gone.
    pub eliminated: usize,
    pub orphans: usize,
    /// Per level of the scale, lowest first. Empty without a rating scheme.
    pub risk: Vec<RiskCount>,
    pub assumptions: AssumptionCounts,
}

/// How many assumptions have each status.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AssumptionCounts {
    pub unvalidated: usize,
    pub validated: usize,
    pub invalid: usize,
}

/// How many threats have each status.
#[derive(Debug, Clone, Default, Serialize)]
pub struct StatusCounts {
    pub identified: usize,
    pub triaged: usize,
    pub rated: usize,
    pub treated: usize,
    pub verified: usize,
}

/// How many threats have each kind of treatment.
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
    let levels = highest_levels(analysis);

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
            .map(|element| element_data(model, element, &threats_of, &levels))
            .collect(),
        controls: controls(analysis, &elements),
        assumptions: analysis.assumptions.clone(),
        threats: threats(analysis),
        eliminated: analysis.eliminated.clone(),
        orphans: analysis.orphans.clone(),
        lints: lints(analysis),
        statistics: statistics(analysis),
        rules: rules(analysis),
        diagram: dot::diagram(model, &levels),
    }
}

/// The rating of a threat after treatment. A threat without a residual keeps
/// its rating.
fn current_rating(threat: &Threat) -> Option<&RatingResult> {
    let rating = threat.assessment.rating.as_ref()?;
    Some(threat.assessment.residual.as_ref().unwrap_or(rating))
}

/// The highest level after treatment of each element with a rated threat.
fn highest_levels(analysis: &Analysis) -> HashMap<&str, &str> {
    let mut highest: HashMap<&str, &LevelResult> = HashMap::new();
    for threat in &analysis.threats {
        if let Some(rating) = current_rating(threat) {
            let known = highest.entry(&threat.element_id).or_insert(&rating.level);
            if rating.level.weight > known.weight {
                *known = &rating.level;
            }
        }
    }
    highest
        .into_iter()
        .map(|(element, level)| (element, level.variant.as_str()))
        .collect()
}

fn lints(analysis: &Analysis) -> LintsData {
    let count_of = |level: Level| {
        analysis
            .lints
            .iter()
            .filter(|finding| finding.level == level)
            .count()
    };
    LintsData {
        counts: LintCounts {
            deny: count_of(Level::Deny),
            warn: count_of(Level::Warn),
            total: analysis.lints.len(),
        },
        by_lint: analysis
            .lint_settings
            .iter()
            .map(|setting| LintSummary {
                id: setting.id,
                level: setting.level,
                default: setting.default,
                evaluated: setting.evaluated,
                findings: analysis
                    .lints
                    .iter()
                    .filter(|finding| finding.lint == setting.id)
                    .count(),
            })
            .collect(),
        findings: analysis.lints.clone(),
    }
}

/// The variants of a scale, lowest first.
fn variants(model: &Model, scale: &str) -> Vec<LevelData> {
    ordered_variants(&model.schemas, scale)
        .into_iter()
        .map(|(variant, weight)| LevelData { variant, weight })
        .collect()
}

fn scheme(model: &Model) -> Option<SchemeData> {
    let scheme = model.scheme.as_ref()?;
    let definition = &model.ir.rating_scheme;
    Some(SchemeData {
        id: definition.id.clone(),
        kind: definition.kind.clone(),
        scale: scheme.levels.clone(),
        levels: variants(model, &scheme.levels),
        factors: scheme
            .factors
            .iter()
            .map(|factor| SchemeFactorData {
                name: factor.name.clone(),
                scale: factor.scale.clone(),
                variants: variants(model, &factor.scale),
            })
            .collect(),
        has_value: scheme.has_value(),
        level_is_factor: matches!(definition.level, Some(Step::Factor { .. })),
        matrix: matrix(model, scheme),
    })
}

/// The level of the scheme as a table, if it is a `matrix` of two factors.
fn matrix(model: &Model, scheme: &Scheme) -> Option<MatrixData> {
    let Some(Step::Matrix { row, column, cells }) = &model.ir.rating_scheme.level else {
        return None;
    };
    let (Step::Factor { name: row_name }, Step::Factor { name: column_name }) =
        (row.as_ref(), column.as_ref())
    else {
        return None;
    };
    let row_scale = scheme.factor_scale(row_name)?;
    ordered_variants(&model.schemas, row_scale)
        .iter()
        .map(|(variant, _)| {
            let found = cells.iter().find(|cell_row| cell_row.variant == *variant)?;
            found
                .results
                .iter()
                .map(|result| match result {
                    StepResult::Enum { id, variant } if *id == scheme.levels => {
                        Some(variant.clone())
                    }
                    _ => None,
                })
                .collect::<Option<Vec<String>>>()
        })
        .collect::<Option<Vec<_>>>()
        .map(|cells| MatrixData {
            row: row_name.clone(),
            column: column_name.clone(),
            cells,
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
            controls: owned_by(
                model.ir.controls.iter().map(|c| (&c.id, &c.component)),
                component,
            ),
            assets: owned_by(
                model.ir.assets.iter().map(|a| (&a.id, &a.component)),
                component,
            ),
        })
        .collect()
}

/// The IDs of the objects a component owns, sorted.
fn owned_by<'a>(
    objects: impl Iterator<Item = (&'a String, &'a Option<String>)>,
    component: &ComponentDefinition,
) -> Vec<String> {
    let mut ids: Vec<String> = objects
        .filter(|(_, owner)| owner.as_deref() == Some(component.id.as_str()))
        .map(|(id, _)| id.clone())
        .collect();
    ids.sort();
    ids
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
            component: asset.component.clone(),
            elements: elements
                .iter()
                .filter(|element| {
                    carried_assets(element).contains(&asset.id)
                        || element.assets.contains(&asset.id)
                })
                .map(|element| element.id.clone())
                .collect(),
        })
        .collect()
}

/// The assets a flow carries or a data store holds, sorted.
fn carried_assets(element: &ElementDefinition) -> Vec<String> {
    match (&element.flow, &element.store) {
        (Some(flow), _) => sorted_ids(flow.data.clone()),
        (None, Some(store)) => sorted_ids(store.data.clone()),
        (None, None) => Vec::new(),
    }
}

fn element_data(
    model: &Model,
    element: &ElementDefinition,
    threats_of: &HashMap<&str, Vec<String>>,
    levels: &HashMap<&str, &str>,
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
        controls: sorted_ids(element.controls.clone()),
        assets: sorted_ids(element.assets.clone()),
        flow: element.flow.as_ref().map(|flow| FlowData {
            source: flow.source.clone(),
            destination: flow.destination.clone(),
            data: sorted_ids(flow.data.clone()),
            pair: flow.pair.clone(),
            crosses_boundary: model.crosses_boundary(element).unwrap_or(false),
        }),
        store: element
            .store
            .as_ref()
            .map(|store| sorted_ids(store.data.clone())),
        threats: threats_of
            .get(element.id.as_str())
            .cloned()
            .unwrap_or_default(),
        highest_level: levels
            .get(element.id.as_str())
            .map(|level| level.to_string()),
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
            kinds: Category::sorted(&control.kinds),
            evidence: control.evidence.clone(),
            component: control.component.clone(),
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

/// How far a threat has come. The three parts of the progress bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    /// Verified, or accepted, since an acceptance can't be verified.
    Complete,
    /// Not applicable or duplicate.
    ClosedByTriage,
    Open,
}

impl Progress {
    fn of(threat: &Threat) -> Self {
        let assessed = &threat.assessment;
        let accepted = assessed
            .treatment
            .as_ref()
            .is_some_and(|treatment| treatment.kind == TreatmentKind::Accept);
        match assessed.status {
            Status::Verified => Self::Complete,
            Status::Treated if accepted => Self::Complete,
            Status::Triaged => Self::ClosedByTriage,
            _ => Self::Open,
        }
    }
}

fn threats(analysis: &Analysis) -> Vec<ThreatData> {
    analysis
        .threats
        .iter()
        .map(|threat| {
            let element = analysis.model.element(&threat.element_id);
            ThreatData {
                threat: threat.clone(),
                open: Progress::of(threat) == Progress::Open,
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
            category: rule.category.as_ref().and_then(Category::of),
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
    let mut open = 0;
    for threat in &analysis.threats {
        let assessed = &threat.assessment;
        match assessed.status {
            Status::Identified => by_status.identified += 1,
            Status::Triaged => by_status.triaged += 1,
            Status::Rated => by_status.rated += 1,
            Status::Treated => by_status.treated += 1,
            Status::Verified => by_status.verified += 1,
            // Only eliminated threats have it, and they aren't in the list.
            Status::Eliminated => {}
        }
        if let Some(treatment) = &assessed.treatment {
            match treatment.kind {
                TreatmentKind::Accept => by_treatment.accept += 1,
                TreatmentKind::Mitigate => by_treatment.mitigate += 1,
                TreatmentKind::Transfer => by_treatment.transfer += 1,
                TreatmentKind::Eliminate => by_treatment.eliminate += 1,
            }
        }
        match Progress::of(threat) {
            Progress::Complete => complete += 1,
            Progress::ClosedByTriage => closed_by_triage += 1,
            Progress::Open => open += 1,
        }
    }
    Statistics {
        threats: analysis.threats.len(),
        manual: analysis
            .threats
            .iter()
            .filter(|threat| threat.manual)
            .count(),
        by_status,
        by_treatment,
        complete,
        closed_by_triage,
        open,
        undecided: analysis
            .threats
            .iter()
            .filter(|threat| threat.undecided)
            .count(),
        eliminated: analysis.eliminated.len(),
        orphans: analysis.orphans.len(),
        risk: risk_counts(analysis),
        assumptions: assumption_counts(analysis),
    }
}

fn assumption_counts(analysis: &Analysis) -> AssumptionCounts {
    let mut counts = AssumptionCounts::default();
    for assumption in &analysis.assumptions {
        match assumption.status {
            AssumptionStatus::Unvalidated => counts.unvalidated += 1,
            AssumptionStatus::Validated => counts.validated += 1,
            AssumptionStatus::Invalid => counts.invalid += 1,
        }
    }
    counts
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
            Some((rating, current_rating(threat)?))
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
    use crate::report::testing::{
        analysis_of, generated, locker_shop, with_assumptions, with_manual_threats,
        with_ownership_and_kinds,
    };
    use crate::testing::golden;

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
        assert_eq!(data["format_version"], 10);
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
    fn report_data_preserves_schema_ids_scale_ids_and_weights() {
        let data = data_of(&locker_shop());
        assert_eq!(
            find(&data["assets"], "locker-berlin/injury")["schema"],
            "locker_shop.SafetyAsset"
        );
        assert_eq!(
            find(&data["elements"], "orders/api")["schema"],
            "locker_shop.WebAppProps"
        );
        let scheme = &data["rating_scheme"];
        assert_eq!(scheme["scale"], "locker_shop.AcmeLevel");
        assert_eq!(
            scheme["levels"],
            json!([
                {"variant": "LOW", "weight": 1},
                {"variant": "MEDIUM", "weight": 2},
                {"variant": "HIGH", "weight": 3},
                {"variant": "CRITICAL", "weight": 4}
            ])
        );
        let factors = &scheme["factors"];
        assert_eq!(factors[0]["scale"], "locker_shop.Likelihood");
        assert_eq!(factors[1]["scale"], "locker_shop.Impact");
        assert_eq!(
            factors[0]["variants"][2],
            json!({"variant": "POSSIBLE", "weight": 3})
        );
    }

    #[test]
    fn manual_threats_are_flagged_and_counted() {
        let data = data_of(&with_manual_threats());
        let flags: Vec<(&str, bool)> = data["threats"]
            .as_array()
            .unwrap()
            .iter()
            .map(|threat| {
                (
                    threat["id"].as_str().unwrap(),
                    threat["manual"].as_bool().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            flags,
            [
                ("STRIDE.S.external-entity@customer", false),
                ("STRIDE.I.unencrypted-confidential-flow@f-order", false),
                ("STRIDE.T.flow-tampering@f-order", false),
                ("supply-chain@f-order", true),
                ("STRIDE.R.no-audit-logging@orders/api", false),
                ("orders/audit-trail@orders/db", true),
            ]
        );
        assert_eq!(data["statistics"]["threats"], 6);
        assert_eq!(data["statistics"]["manual"], 2);
        // The manual threats are listed with their element, and are no rules.
        let element = data["elements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|element| element["id"] == "f-order")
            .unwrap();
        assert!(
            element["threats"]
                .as_array()
                .unwrap()
                .contains(&json!("supply-chain@f-order"))
        );
        assert_eq!(data["rules"].as_array().unwrap().len(), 4);
        assert!(
            ids(&data["rules"])
                .iter()
                .all(|id| id.starts_with("STRIDE."))
        );
        let rule_threats: u64 = data["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| rule["threats"].as_u64().unwrap())
            .sum();
        assert_eq!(rule_threats, 4);
    }

    fn find<'a>(list: &'a Value, id: &str) -> &'a Value {
        list.as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == id)
            .unwrap_or_else(|| panic!("no item {id}"))
    }

    #[test]
    fn a_control_has_kinds_evidence_and_its_component() {
        let data = data_of(&with_ownership_and_kinds());
        let control = find(&data["controls"], "orders/order-signing");
        assert_eq!(control["component"], "orders");
        let kinds: Vec<&str> = control["kinds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|kind| kind["variant"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["AUTHENTICATION", "INTEGRITY"]);
        assert_eq!(
            control["kinds"][0]["enum_id"],
            "threatweaver.model.ControlKind"
        );
        // In the order of the user, not sorted.
        assert_eq!(control["evidence"], json!(["DOC-31", "AUDIT-2"]));
        assert_eq!(control["elements"], json!(["f-order"]));
    }

    #[test]
    fn a_control_without_an_owner_or_kinds_has_none() {
        let data = data_of(&golden());
        let control = find(&data["controls"], "order-signing");
        assert_eq!(control["component"], Value::Null);
        assert_eq!(control["kinds"], json!([]));
        assert_eq!(control["evidence"], json!([]));
    }

    #[test]
    fn a_component_lists_the_controls_and_assets_it_owns() {
        let data = data_of(&with_ownership_and_kinds());
        let component = find(&data["components"], "orders");
        assert_eq!(component["controls"], json!(["orders/order-signing"]));
        assert_eq!(component["assets"], json!(["orders/order-data"]));
        let plain = data_of(&golden());
        let component = find(&plain["components"], "orders");
        assert_eq!(component["controls"], json!([]));
        assert_eq!(component["assets"], json!([]));
    }

    #[test]
    fn components_list_only_their_own_controls_and_assets_sorted() {
        let mut ir = with_ownership_and_kinds();
        ir["components"].as_array_mut().unwrap().push(json!({
            "id": "shipping", "name": "Shipping", "description": "",
            "parent": null, "ports": {}
        }));
        ir["controls"].as_array_mut().unwrap().extend([
            json!({"id": "orders/audit", "name": "Audit", "description": "",
                   "kinds": [], "evidence": [], "component": "orders"}),
            json!({"id": "shipping/seal", "name": "Seal", "description": "",
                   "kinds": [], "evidence": [], "component": "shipping"}),
            json!({"id": "loose", "name": "Loose", "description": "",
                   "kinds": [], "evidence": [], "component": null}),
        ]);
        ir["assets"].as_array_mut().unwrap().extend([
            json!({"id": "orders/address", "name": "Address", "description": "",
                   "component": "orders", "types": ["threatweaver.model.Asset"],
                   "schema": "threatweaver.model.Asset", "props": {}}),
            json!({"id": "shipping/parcel", "name": "Parcel", "description": "",
                   "component": "shipping", "types": ["threatweaver.model.Asset"],
                   "schema": "threatweaver.model.Asset", "props": {}}),
        ]);
        let data = data_of(&ir);
        let orders = find(&data["components"], "orders");
        assert_eq!(
            orders["controls"],
            json!(["orders/audit", "orders/order-signing"])
        );
        assert_eq!(
            orders["assets"],
            json!(["orders/address", "orders/order-data"])
        );
        let shipping = find(&data["components"], "shipping");
        assert_eq!(shipping["controls"], json!(["shipping/seal"]));
        assert_eq!(shipping["assets"], json!(["shipping/parcel"]));
    }

    #[test]
    fn an_asset_has_its_owner_and_the_elements_that_carry_or_name_it() {
        let data = data_of(&with_ownership_and_kinds());
        let owned = find(&data["assets"], "orders/order-data");
        assert_eq!(owned["component"], "orders");
        let named = find(&data["assets"], "card-data");
        assert_eq!(named["component"], Value::Null);
        // `f-order` carries it and the customer names it, each once, sorted.
        assert_eq!(named["elements"], json!(["customer", "f-order"]));
    }

    #[test]
    fn an_asset_that_an_element_both_carries_and_names_is_listed_once() {
        let mut ir = golden();
        for element in ir["elements"].as_array_mut().unwrap() {
            if element["id"] == "f-order" {
                element["assets"] = json!(["card-data"]);
            }
        }
        let data = data_of(&ir);
        assert_eq!(
            find(&data["assets"], "card-data")["elements"],
            json!(["f-order"])
        );
    }

    #[test]
    fn an_element_lists_the_assets_it_names() {
        let data = data_of(&with_ownership_and_kinds());
        assert_eq!(
            find(&data["elements"], "customer")["assets"],
            json!(["card-data"])
        );
        assert_eq!(find(&data["elements"], "f-order")["assets"], json!([]));
    }

    #[test]
    fn a_threat_has_its_relevant_controls_and_affected_assets() {
        let data = data_of(&with_ownership_and_kinds());
        let tampering = find(&data["threats"], "STRIDE.T.flow-tampering@f-order");
        let relevant: Vec<&str> = tampering["relevant_controls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|control| control["id"].as_str().unwrap())
            .collect();
        assert_eq!(relevant, ["orders/order-signing"]);
        assert_eq!(tampering["relevant_controls"][0]["evidence"][0], "DOC-31");
        // The spoofing rule has the default of no rule here: nothing addressed.
        let spoofing = find(&data["threats"], "STRIDE.S.external-entity@customer");
        assert_eq!(spoofing["relevant_controls"], json!([]));
        // The customer names `card-data`.
        assert_eq!(spoofing["affected_assets"], json!(["card-data"]));
    }

    #[test]
    fn the_ownership_data_doesnt_depend_on_the_order_of_the_ir() {
        let ir = with_ownership_and_kinds();
        let expected = data_of(&ir);
        let mut reversed = ir.clone();
        for key in ["controls", "assets", "components", "elements", "rules"] {
            reversed[key].as_array_mut().unwrap().reverse();
        }
        reversed["controls"][0]["kinds"]
            .as_array_mut()
            .unwrap()
            .reverse();
        let actual = data_of(&reversed);
        for key in ["controls", "components", "assets", "elements"] {
            assert_eq!(actual[key], expected[key], "{key}");
        }
    }

    #[test]
    fn a_manual_threat_carries_its_text_as_written() {
        let data = data_of(&with_manual_threats());
        let threat = data["threats"]
            .as_array()
            .unwrap()
            .iter()
            .find(|threat| threat["id"] == "supply-chain@f-order")
            .unwrap();
        assert_eq!(threat["rule_id"], "supply-chain");
        assert_eq!(
            threat["title"],
            "Compromised {{ dependency }} in the order service"
        );
        assert_eq!(threat["category"]["variant"], "TAMPERING");
        assert_eq!(threat["references"], json!(["CAPEC-538", "CWE-1357"]));
        assert_eq!(
            threat["affected_assets"],
            json!(["card-data", "order-data"])
        );
        assert_eq!(threat["status"], "rated");
        assert_eq!(threat["undecided"], false);
        assert_eq!(threat["element_kind"], "flow");
    }

    #[test]
    fn a_manual_threat_has_the_controls_of_its_element_and_may_mitigate_with_them() {
        let mut ir = with_manual_threats();
        for entry in ir["assessment"].as_array_mut().unwrap() {
            if entry["threat"] == "supply-chain@f-order" {
                entry["treatment"] = json!({"kind": "mitigate", "rationale": "Signed.",
                    "residual": {"factors": {"level": {"value": {"type": "enum",
                        "id": "threatweaver.rating.RiskLevel", "variant": "LOW"},
                        "rationale": null}}},
                    "controls": ["order-signing"], "references": [],
                    "assumptions": []});
            }
        }
        let data = data_of(&ir);
        assert_eq!(
            data["controls"][0]["mitigates"],
            json!(["STRIDE.T.flow-tampering@f-order", "supply-chain@f-order"])
        );
        let threat = data["threats"]
            .as_array()
            .unwrap()
            .iter()
            .find(|threat| threat["id"] == "supply-chain@f-order")
            .unwrap();
        assert_eq!(threat["controls"][0]["id"], "order-signing");
        assert_eq!(threat["treatment"]["controls"][0]["id"], "order-signing");
    }

    #[test]
    fn without_manual_threats_the_count_is_zero() {
        let data = data_of(&golden());
        assert_eq!(data["statistics"]["manual"], 0);
        assert!(
            data["threats"]
                .as_array()
                .unwrap()
                .iter()
                .all(|threat| threat["manual"] == false)
        );
    }

    #[test]
    fn the_data_of_manual_threats_does_not_depend_on_the_order_of_the_ir() {
        let mut ir = with_manual_threats();
        let expected = data_of(&ir);
        for key in ["manual_threats", "assessment", "elements", "rules"] {
            ir[key].as_array_mut().unwrap().reverse();
        }
        assert_eq!(data_of(&ir), expected);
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
        // The triaged threat is closed, the rated one and the one without an
        // entry are open.
        assert_eq!(statistics["closed_by_triage"], 1);
        assert_eq!(statistics["open"], 2);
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

    /// The IDs of the threats that are open, after checking that there are as
    /// many as the statistics say.
    fn open_threats(data: &Value) -> Vec<&str> {
        let open: Vec<&str> = data["threats"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|threat| threat["open"].as_bool().unwrap())
            .map(|threat| threat["id"].as_str().unwrap())
            .collect();
        assert_eq!(data["statistics"]["open"], open.len());
        open
    }

    #[test]
    fn a_threat_says_whether_it_is_open() {
        const RATED: &str = "STRIDE.I.unencrypted-confidential-flow@f-order";
        const IDENTIFIED: &str = "STRIDE.R.no-audit-logging@orders/api";
        // The other two are verified and not applicable.
        assert_eq!(open_threats(&data_of(&golden())), [RATED, IDENTIFIED]);

        let mut ir = golden();
        ir["assessment"].as_array_mut().unwrap().push(json!({
            "threat": IDENTIFIED,
            "triage": {"kind": "duplicate", "of": RATED, "justification": "Same."},
            "rating": null, "treatment": null, "verification": null,
        }));
        assert_eq!(open_threats(&data_of(&ir)), [RATED]);

        let treated = |treatment: Value| {
            let mut ir = golden();
            for entry in ir["assessment"].as_array_mut().unwrap() {
                if entry["threat"] == RATED {
                    entry["treatment"] = treatment.clone();
                }
            }
            ir
        };
        let accepted = treated(json!({
            "kind": "accept", "assumptions": [], "rationale": "Accepted.", "references": [],
        }));
        assert_eq!(open_threats(&data_of(&accepted)), [IDENTIFIED]);
        // Every other treatment has to be verified first.
        let transferred = treated(json!({
            "kind": "transfer", "assumptions": [], "rationale": "Insured.", "residual": null,
            "references": [],
        }));
        let data = data_of(&transferred);
        assert_eq!(data["statistics"]["by_status"]["treated"], 1);
        assert_eq!(open_threats(&data), [RATED, IDENTIFIED]);

        // The locker shop: 38 threats, 2 complete and 1 closed.
        assert_eq!(open_threats(&data_of(&locker_shop())).len(), 35);
    }

    #[test]
    fn complete_closed_and_open_add_up_to_the_threats() {
        let mut ir = golden();
        for entry in ir["assessment"].as_array_mut().unwrap() {
            if entry["threat"] == "STRIDE.I.unencrypted-confidential-flow@f-order" {
                entry["treatment"] = json!({
                    "kind": "accept", "assumptions": [], "rationale": "Accepted.", "references": [],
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
                    "kind": "accept", "assumptions": [], "rationale": "Accepted.", "references": [],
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
                    "kind": "transfer", "assumptions": [], "rationale": "Insured.", "residual": null,
                    "references": [],
                });
            }
        }
        // The element is gone, so the threat is eliminated.
        assessment.push(json!({
            "threat": "STRIDE.I.unencrypted-confidential-flow@f-debug-port",
            "triage": null, "rating": null, "verification": null,
            "treatment": {
                "kind": "eliminate", "assumptions": [], "rationale": "Removed the port.",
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
            .push(json!({"id": "a-extra", "name": "Extra", "description": "",
                         "kinds": [], "evidence": [], "component": null}));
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

    #[test]
    fn without_assumptions_the_list_is_empty_and_the_counts_are_zero() {
        let data = data_of(&golden());
        assert_eq!(data["assumptions"], json!([]));
        assert_eq!(
            data["statistics"]["assumptions"],
            json!({"unvalidated": 0, "validated": 0, "invalid": 0})
        );
        assert_eq!(data["threats"][0]["relies_on_invalid_assumption"], false);
    }

    #[test]
    fn the_assumptions_are_part_of_the_data() {
        let data = data_of(&with_assumptions());
        assert_eq!(
            ids(&data["assumptions"]),
            ["dns-secure", "pki-managed", "vpn-only"]
        );
        assert_eq!(
            data["assumptions"][2],
            json!({"id": "vpn-only", "name": "Orders only come through the VPN",
                   "description": "The shop isn't reachable from the internet.",
                   "status": "invalid", "elements": ["f-order", "orders/api"],
                   "boundaries": ["internet"], "assets": [], "controls": [],
                   "evidence": ["NET-12"],
                   "threats": ["STRIDE.I.unencrypted-flow@f-debug-port",
                               "STRIDE.T.flow-tampering@f-order"]})
        );
        assert_eq!(
            data["statistics"]["assumptions"],
            json!({"unvalidated": 1, "validated": 1, "invalid": 1})
        );
        let tampering = data["threats"]
            .as_array()
            .unwrap()
            .iter()
            .find(|threat| threat["id"] == "STRIDE.T.flow-tampering@f-order")
            .unwrap();
        assert_eq!(tampering["relies_on_invalid_assumption"], true);
        assert_eq!(
            tampering["treatment"]["assumptions"],
            json!(["pki-managed", "vpn-only"])
        );
        assert_eq!(
            data["eliminated"][0]["treatment"]["assumptions"],
            json!(["vpn-only"])
        );
        assert_eq!(data["eliminated"][0]["relies_on_invalid_assumption"], true);
        let finding = data["lints"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["lint"] == "unvalidated-assumption")
            .unwrap();
        assert_eq!(finding["assumptions"], json!(["dns-secure"]));
    }

    #[test]
    fn the_assumption_data_doesnt_depend_on_the_order_of_the_ir() {
        let base = with_assumptions();
        let mut reversed = base.clone();
        reversed["assumptions"].as_array_mut().unwrap().reverse();
        reversed["assessment"].as_array_mut().unwrap().reverse();
        for assumption in reversed["assumptions"].as_array_mut().unwrap() {
            assumption["elements"].as_array_mut().unwrap().reverse();
        }
        assert_eq!(data_of(&reversed), data_of(&base));
    }

    fn lint_levels(data: &Value) -> Vec<(&str, &str, u64)> {
        data["lints"]["by_lint"]
            .as_array()
            .unwrap()
            .iter()
            .map(|lint| {
                (
                    lint["id"].as_str().unwrap(),
                    lint["level"].as_str().unwrap(),
                    lint["findings"].as_u64().unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn the_lint_summary_counts_findings_per_level_and_lint() {
        let data = data_of(&golden());
        let lints = &data["lints"];
        assert_eq!(lints["counts"], json!({"deny": 0, "warn": 2, "total": 2}));
        assert_eq!(
            lint_levels(&data),
            [
                ("data-store-without-data", "warn", 0),
                ("disconnected-element", "warn", 0),
                ("eliminated-threat-still-present", "warn", 0),
                ("factor-without-rationale", "warn", 0),
                ("flow-without-data", "warn", 0),
                ("lint-config-not-applicable", "warn", 0),
                ("missing-required-property", "deny", 0),
                ("mitigation-without-control", "warn", 0),
                ("no-threat-sources", "warn", 0),
                ("orphaned-assessment", "warn", 1),
                ("paired-flows-not-opposite", "warn", 0),
                ("residual-above-rating", "warn", 0),
                ("treatment-relies-on-invalid-assumption", "deny", 0),
                ("unassessed-threat", "warn", 1),
                ("untreated-risk-above", "allow", 0),
                ("unvalidated-assumption", "warn", 0),
                ("unverified-treatment", "allow", 0),
            ]
        );
        assert_eq!(lints["by_lint"][0]["default"], "warn");
        assert_eq!(lints["by_lint"][0]["evaluated"], true);
        let findings = lints["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0]["lint"], "orphaned-assessment");
        assert_eq!(
            findings[0]["threats"],
            json!(["STRIDE.T.flow-tampering@orders/f-store"])
        );
        assert_eq!(findings[1]["lint"], "unassessed-threat");
        assert_eq!(findings[1]["level"], "warn");
        assert_eq!(findings[1]["elements"], json!(["orders/api"]));
    }

    #[test]
    fn the_lint_summary_follows_the_configured_levels() {
        let mut ir = golden();
        ir["lints"]["levels"] = json!({
            "unassessed-threat": "deny",
            "orphaned-assessment": "allow",
            "unverified-treatment": "warn",
        });
        let data = data_of(&ir);
        assert_eq!(
            data["lints"]["counts"],
            json!({"deny": 1, "warn": 0, "total": 1})
        );
        let levels = lint_levels(&data);
        assert!(levels.contains(&("unassessed-threat", "deny", 1)));
        // A lint that is off isn't evaluated, so it has no findings.
        assert!(levels.contains(&("orphaned-assessment", "allow", 0)));
        assert!(levels.contains(&("unverified-treatment", "warn", 0)));
    }

    #[test]
    fn the_lint_data_doesnt_depend_on_the_order_of_the_ir() {
        let mut base = golden();
        for id in ["lonely-a", "lonely-b"] {
            let mut lonely = base["elements"][0].clone();
            lonely["id"] = json!(id);
            base["elements"].as_array_mut().unwrap().push(lonely);
        }
        let expected = data_of(&base);
        let disconnected: Vec<&str> = expected["lints"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["lint"] == "disconnected-element")
            .map(|finding| finding["elements"][0].as_str().unwrap())
            .collect();
        assert_eq!(disconnected, ["lonely-a", "lonely-b"]);
        let mut reversed = base.clone();
        for key in ["elements", "assessment", "rules", "schemas"] {
            reversed[key].as_array_mut().unwrap().reverse();
        }
        assert_eq!(data_of(&reversed)["lints"], expected["lints"]);
    }

    fn highest_levels(data: &Value) -> Vec<(&str, &str)> {
        data["elements"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|element| !element["highest_level"].is_null())
            .map(|element| {
                (
                    element["id"].as_str().unwrap(),
                    element["highest_level"].as_str().unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn an_element_has_the_highest_level_after_treatment() {
        // f-order has HIGH without a treatment and CRITICAL that is MEDIUM after
        // treatment. The transferred threat on the lock keeps its CRITICAL. The
        // customer has only a triaged threat, the others none that is rated.
        let data = data_of(&locker_shop());
        assert_eq!(
            highest_levels(&data),
            [
                ("f-order", "HIGH"),
                ("locker-berlin/lock", "CRITICAL"),
                ("orders/api", "MEDIUM"),
            ]
        );
        // The key is there for every element.
        for element in data["elements"].as_array().unwrap() {
            assert!(element.as_object().unwrap().contains_key("highest_level"));
        }
    }

    #[test]
    fn a_lower_level_that_comes_first_doesnt_win() {
        // STRIDE.D.flow comes before STRIDE.I.flow, which is HIGH.
        let mut ir = locker_shop();
        let mut entry = ir["assessment"][0].clone();
        entry["threat"] = json!("STRIDE.D.flow@f-order");
        entry["rating"]["factors"]["likelihood"]["value"]["variant"] = json!("RARE");
        entry["rating"]["factors"]["impact"]["value"]["variant"] = json!("MINOR");
        ir["assessment"].as_array_mut().unwrap().push(entry);
        let data = data_of(&ir);
        assert_eq!(highest_levels(&data)[0], ("f-order", "HIGH"));
        assert_eq!(data["statistics"]["risk"][0]["residual"], 1);
    }

    #[test]
    fn the_treated_level_counts_even_if_it_is_the_only_one() {
        let mut ir = locker_shop();
        ir["assessment"]
            .as_array_mut()
            .unwrap()
            .retain(|entry| entry["threat"] == "STRIDE.T.flow@f-order");
        assert_eq!(highest_levels(&data_of(&ir)), [("f-order", "MEDIUM")]);
        // An elimination whose threat is still there has the lowest level.
        ir["assessment"][0]["treatment"] = json!({"kind": "eliminate",
            "rationale": "Removed.", "change_reference": "ADR-14", "residual": null,
            "references": [], "assumptions": []});
        assert_eq!(highest_levels(&data_of(&ir)), [("f-order", "LOW")]);
    }

    /// The DOT with the colors a template would fill in.
    fn colored(diagram: &Value) -> String {
        diagram["colored_dot"]
            .as_array()
            .unwrap()
            .iter()
            .map(|part| {
                if let Some(text) = part.as_str() {
                    text.to_owned()
                } else if let Some(level) = part["fill"].as_str() {
                    format!("<fill {level}>")
                } else {
                    format!("<line {}>", part["line"].as_str().unwrap())
                }
            })
            .collect()
    }

    #[test]
    fn the_colored_dot_leaves_the_colors_to_the_template() {
        let mut ir = golden();
        // The API gets a rated threat, too.
        let mut entry = ir["assessment"][0].clone();
        entry["threat"] = json!("STRIDE.R.no-audit-logging@orders/api");
        entry["rating"]["factors"]["level"]["value"]["variant"] = json!("LOW");
        ir["assessment"].as_array_mut().unwrap().push(entry);
        let diagram = &data_of(&ir)["diagram"];
        assert_eq!(
            colored(diagram),
            r#"digraph {
  newrank=true;
  rankdir=LR;
  subgraph "cluster_0" {
    style=dashed;
    "orders/api" [shape=ellipse, style=filled, fillcolor="<fill LOW>"];
    "orders/db" [shape=cylinder];
  }
  subgraph "cluster_1" {
    style=dashed;
    "customer" [shape=box];
  }
  "orders/api" -> "customer" [label="f-confirm"];
  "customer" -> "orders/api" [label="f-order", penwidth=1.6, color="<line HIGH>"];
  "orders/api" -> "orders/db" [label="orders/f-store"];
}
"#
        );
        // The plain DOT knows nothing of it.
        assert_eq!(diagram["dot"], data_of(&golden())["diagram"]["dot"]);
        assert!(!diagram["dot"].as_str().unwrap().contains("color"));
        assert_eq!(
            diagram["edge_levels"],
            json!({"orders/api": {"customer": [null], "orders/db": [null]},
                   "customer": {"orders/api": ["HIGH"]}})
        );
    }

    /// Two flows from `n-0` to `n-1`; only the second one has a rated threat.
    fn parallel_flows() -> Value {
        let mut ir = generated(2, &[(0, 1), (0, 1)], json!([]), |_| None);
        ir["manual_threats"] = json!([{"id": "manual", "element": "f-1", "title": "Manual",
            "description": "", "category": null, "addressed_by": [], "references": []}]);
        ir["assessment"] = json!([{"threat": "manual@f-1", "triage": null,
            "treatment": null, "verification": null,
            "rating": {"factors": {"level": {
                "value": {"type": "enum", "id": "threatweaver.rating.RiskLevel",
                          "variant": "CRITICAL"},
                "rationale": "Why not."}}}}]);
        ir
    }

    #[test]
    fn a_flow_next_to_another_one_has_its_own_level() {
        let diagram = &data_of(&parallel_flows())["diagram"];
        assert_eq!(
            diagram["edge_levels"],
            json!({"n-0": {"n-1": [null, "CRITICAL"]}})
        );
        assert_eq!(
            diagram["edge_labels"],
            json!({"n-0": {"n-1": ["Flow 0", "Flow 1"]}})
        );
        let dot = colored(diagram);
        assert!(dot.contains("[label=\"f-0\"];"), "{dot}");
        assert!(
            dot.contains("[label=\"f-1\", penwidth=1.6, color=\"<line CRITICAL>\"];"),
            "{dot}"
        );
    }

    #[test]
    fn without_ratings_the_colored_dot_is_the_plain_one() {
        let mut ir = locker_shop();
        ir["assessment"] = json!([]);
        let data = data_of(&ir);
        assert!(highest_levels(&data).is_empty());
        assert_eq!(colored(&data["diagram"]), data["diagram"]["dot"]);
    }

    #[test]
    fn a_diagram_that_is_too_large_has_no_colored_dot() {
        let diagram = &data_of(&generated(101, &[(0, 1)], json!([]), |_| None))["diagram"];
        assert_eq!(diagram["status"], "too_large");
        assert_eq!(diagram["colored_dot"], json!([]));
        assert_eq!(diagram["edge_levels"], json!({}));
    }

    #[test]
    fn the_levels_dont_depend_on_the_order_of_the_ir() {
        let ir = locker_shop();
        let mut reversed = ir.clone();
        for key in ["elements", "boundaries", "rules", "assessment"] {
            reversed[key].as_array_mut().unwrap().reverse();
        }
        let (data, other) = (data_of(&ir), data_of(&reversed));
        assert_eq!(data["diagram"], other["diagram"]);
        assert_eq!(data["elements"], other["elements"]);
    }
}
