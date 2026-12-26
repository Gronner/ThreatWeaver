//! The indexed model the validation and the engine work on.

use std::collections::HashMap;

use crate::ids::{index_by, sorted_ids};
use crate::ir::{
    AssetDefinition, AssumptionDefinition, ComponentDefinition, ControlDefinition,
    ElementDefinition, Ir, ManualThreatDefinition, Value,
};
use crate::rating::Scheme;
use crate::render::Templates;
use crate::schema::Schemas;

/// Type ID of the built-in flow element type.
pub const FLOW: &str = "threatweaver.model.Flow";
/// Type ID of the built-in data store element type.
pub const DATA_STORE: &str = "threatweaver.model.DataStore";
/// Type ID of the built-in process element type.
pub const PROCESS: &str = "threatweaver.model.Process";
/// Type ID of the built-in external entity element type.
pub const EXTERNAL_ENTITY: &str = "threatweaver.model.ExternalEntity";
/// Schema ID of the properties of flows, which the predicate of a pair is
/// checked against.
pub const FLOW_PROPS: &str = "threatweaver.props.FlowProps";
/// The name of the relation to the counterpart of a paired flow.
pub const PAIR: &str = "pair";
/// Type ID of the base class of the DFD elements.
pub const ELEMENT: &str = "threatweaver.model.Element";
/// Schema ID of assets, which every asset schema derives from.
pub const ASSET: &str = "threatweaver.model.Asset";

/// The kind of a DFD element: the built-in type its type chain contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ElementKind {
    ExternalEntity,
    Process,
    DataStore,
    Flow,
    /// A type that derives from none of the built-in ones.
    Other,
}

impl ElementKind {
    /// The kind of an element, from its type chain.
    pub fn of(element: &ElementDefinition) -> Self {
        let has = |id: &str| element.types.iter().any(|type_id| type_id == id);
        if has(FLOW) {
            Self::Flow
        } else if has(PROCESS) {
            Self::Process
        } else if has(DATA_STORE) {
            Self::DataStore
        } else if has(EXTERNAL_ENTITY) {
            Self::ExternalEntity
        } else {
            Self::Other
        }
    }
}

/// The status of an assumption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssumptionStatus {
    Unvalidated,
    Validated,
    Invalid,
}

impl AssumptionStatus {
    /// The status with this name in the IR.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "unvalidated" => Some(Self::Unvalidated),
            "validated" => Some(Self::Validated),
            "invalid" => Some(Self::Invalid),
            _ => None,
        }
    }
}

/// A relation of an element type that rules can navigate with `any` and
/// `all`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// `Flow.data`: the assets a flow carries.
    FlowData,
    /// `DataStore.data`: the assets a data store holds.
    StoreData,
    /// `Element.assets`: the assets an element names.
    ElementAssets,
    /// `Element.affected_assets`: the carried, held and named assets.
    AffectedAssets,
}

impl Relation {
    /// The relation `name` of the type `owner`.
    pub fn parse(owner: &str, name: &str) -> Option<Self> {
        match (owner, name) {
            (FLOW, "data") => Some(Self::FlowData),
            (DATA_STORE, "data") => Some(Self::StoreData),
            (ELEMENT, "assets") => Some(Self::ElementAssets),
            (ELEMENT, "affected_assets") => Some(Self::AffectedAssets),
            _ => None,
        }
    }

    /// The schema of the related objects, which the predicate's properties
    /// belong to.
    pub fn item_schema(self) -> &'static str {
        match self {
            Self::FlowData | Self::StoreData | Self::ElementAssets | Self::AffectedAssets => ASSET,
        }
    }

    /// The IDs of the related assets, if the element has the relation.
    pub fn assets(self, element: &ElementDefinition) -> Option<Vec<String>> {
        match self {
            Self::FlowData => element.flow.as_ref().map(|flow| flow.data.clone()),
            Self::StoreData => element.store.as_ref().map(|store| store.data.clone()),
            Self::ElementAssets => Some(element.assets.clone()),
            Self::AffectedAssets => Some(affected_assets(element)),
        }
    }
}

/// Whether a control is relevant to a threat whose rule or manual threat has
/// the given `addressed_by`: one of its kinds is addressed. Kinds match by enum
/// and member.
pub fn is_relevant(control: &ControlDefinition, addressed_by: &[Value]) -> bool {
    control
        .kinds
        .iter()
        .any(|kind| addressed_by.iter().any(|addressed| addressed == kind))
}

/// The assets that affect an element: the ones a flow carries or a data store
/// holds, and the ones the element names, each once and sorted by ID.
pub fn affected_assets(element: &ElementDefinition) -> Vec<String> {
    let held = match (&element.flow, &element.store) {
        (Some(flow), _) => flow.data.as_slice(),
        (None, Some(store)) => store.data.as_slice(),
        (None, None) => &[],
    };
    sorted_ids(held.iter().chain(&element.assets).cloned())
}

/// A value the core derives from the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Derived {
    /// `Flow.crosses_boundary`
    CrossesBoundary,
}

impl Derived {
    /// The derived value `name` of the type `owner`.
    pub fn parse(owner: &str, name: &str) -> Option<Self> {
        match (owner, name) {
            (FLOW, "crosses_boundary") => Some(Self::CrossesBoundary),
            _ => None,
        }
    }
}

/// The IR with lookup tables. It is only known to be consistent after
/// [`crate::validate::validate`] returned it.
#[derive(Debug)]
pub struct Model {
    pub ir: Ir,
    pub schemas: Schemas,
    /// The rating scheme, if it is valid.
    pub scheme: Option<Scheme>,
    /// The titles and descriptions of the rules, by rule index.
    pub templates: Templates,
    elements: HashMap<String, usize>,
    /// The positions of the elements of each type, in the order of the IR.
    elements_by_type: HashMap<String, Vec<usize>>,
    assets: HashMap<String, usize>,
    controls: HashMap<String, usize>,
    assumptions: HashMap<String, usize>,
    manual_threats: HashMap<String, usize>,
    components: HashMap<String, usize>,
    /// The parent of every boundary, `None` for one at the top.
    boundary_parents: HashMap<String, Option<String>>,
}

/// The positions of the elements by the types in their chain. An element is in
/// the list of a type once, even if hand-written IR repeats the type.
fn index_types(elements: &[ElementDefinition]) -> HashMap<String, Vec<usize>> {
    let mut by_type: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, element) in elements.iter().enumerate() {
        for type_id in &element.types {
            let positions = by_type.entry(type_id.clone()).or_default();
            if positions.last() != Some(&index) {
                positions.push(index);
            }
        }
    }
    by_type
}

impl Model {
    /// Index the IR. Duplicate IDs are pushed to `problems`, and the first
    /// definition wins, so later checks still have something to look at.
    pub fn index(ir: Ir, problems: &mut Vec<String>) -> Self {
        let schemas = Schemas::build(&ir, problems);
        let elements = index_by("element", &ir.elements, |element| &element.id, problems);
        let elements_by_type = index_types(&ir.elements);
        let assets = index_by("asset", &ir.assets, |asset| &asset.id, problems);
        let components = index_by(
            "component",
            &ir.components,
            |component| &component.id,
            problems,
        );
        index_by(
            "boundary",
            &ir.boundaries,
            |boundary| &boundary.id,
            problems,
        );
        index_by("rule", &ir.rules, |rule| &rule.id, problems);
        let controls = index_by("control", &ir.controls, |control| &control.id, problems);
        let assumptions = index_by(
            "assumption",
            &ir.assumptions,
            |assumption| &assumption.id,
            problems,
        );
        let manual_threats = index_by(
            "manual threat",
            &ir.manual_threats,
            |threat| &threat.id,
            problems,
        );
        // Problems of the scheme are reported by validation.
        let scheme = Scheme::resolve(&ir.rating_scheme, &schemas).ok();

        let templates = Templates::compile(&ir.rules, problems);

        let mut boundary_parents = HashMap::new();
        for boundary in &ir.boundaries {
            boundary_parents
                .entry(boundary.id.clone())
                .or_insert_with(|| boundary.parent.clone());
        }
        Self {
            ir,
            schemas,
            scheme,
            templates,
            elements,
            elements_by_type,
            assets,
            controls,
            assumptions,
            manual_threats,
            components,
            boundary_parents,
        }
    }

    /// The DFD element or flow with this ID.
    pub fn element(&self, id: &str) -> Option<&ElementDefinition> {
        self.elements.get(id).map(|&index| &self.ir.elements[index])
    }

    /// The elements whose type chain contains the type, in the order of the IR.
    /// These are the ones a rule with this target applies to.
    pub fn elements_of(&self, type_id: &str) -> impl Iterator<Item = &ElementDefinition> {
        self.positions_of(type_id)
            .iter()
            .map(|&index| &self.ir.elements[index])
    }

    /// The positions of these elements in the IR.
    pub fn positions_of(&self, type_id: &str) -> &[usize] {
        self.elements_by_type
            .get(type_id)
            .map_or(&[], Vec::as_slice)
    }

    /// The asset with this ID.
    pub fn asset(&self, id: &str) -> Option<&AssetDefinition> {
        self.assets.get(id).map(|&index| &self.ir.assets[index])
    }

    /// The control with this ID.
    pub fn control(&self, id: &str) -> Option<&ControlDefinition> {
        self.controls.get(id).map(|&index| &self.ir.controls[index])
    }

    /// The assumption with this ID.
    pub fn assumption(&self, id: &str) -> Option<&AssumptionDefinition> {
        self.assumptions
            .get(id)
            .map(|&index| &self.ir.assumptions[index])
    }

    /// The manual threat with this ID.
    pub fn manual_threat(&self, id: &str) -> Option<&ManualThreatDefinition> {
        self.manual_threats
            .get(id)
            .map(|&index| &self.ir.manual_threats[index])
    }

    /// The status of an assumption, if it is known and valid.
    pub fn assumption_status(&self, id: &str) -> Option<AssumptionStatus> {
        AssumptionStatus::parse(&self.assumption(id)?.status)
    }

    /// The component with this ID.
    pub fn component(&self, id: &str) -> Option<&ComponentDefinition> {
        self.components
            .get(id)
            .map(|&index| &self.ir.components[index])
    }

    /// Whether there is a boundary with this ID.
    pub fn has_boundary(&self, id: &str) -> bool {
        self.boundary_parents.contains_key(id)
    }

    /// The ID of the boundary around a boundary. `None` for one at the top, and
    /// for an unknown ID.
    pub fn boundary_parent(&self, id: &str) -> Option<&str> {
        self.boundary_parents.get(id)?.as_deref()
    }

    /// The counterpart of a paired flow.
    pub fn counterpart(&self, flow: &ElementDefinition) -> Option<&ElementDefinition> {
        self.element(flow.flow.as_ref()?.pair.as_deref()?)
    }

    /// Whether a flow leaves or enters a boundary: its endpoints don't share
    /// the same innermost boundary.
    pub fn crosses_boundary(&self, flow: &ElementDefinition) -> Option<bool> {
        let endpoints = flow.flow.as_ref()?;
        let source = self.element(&endpoints.source)?;
        let destination = self.element(&endpoints.destination)?;
        Some(source.boundary != destination.boundary)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::testing::golden;

    /// The IDs of the elements of a type.
    fn ids<'a>(model: &'a Model, type_id: &str) -> Vec<&'a str> {
        model
            .elements_of(type_id)
            .map(|element| element.id.as_str())
            .collect()
    }

    #[test]
    fn the_elements_of_a_type_are_in_the_order_of_the_ir_and_listed_once() {
        let mut document = golden();
        let elements = document["elements"].as_array_mut().unwrap();
        elements.reverse();
        for element in elements.iter_mut() {
            // The whole chain twice, so a repeated type isn't next to itself.
            let types = element["types"].as_array_mut().unwrap();
            types.extend(types.clone());
        }
        let ir = crate::ir::parse(&document.to_string()).unwrap();
        let model = Model::index(ir, &mut Vec::new());
        for type_id in [ELEMENT, FLOW, PROCESS, DATA_STORE, EXTERNAL_ENTITY] {
            let expected: Vec<&str> = document["elements"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|element| {
                    let types = element["types"].as_array().unwrap();
                    types.contains(&json!(type_id))
                })
                .map(|element| element["id"].as_str().unwrap())
                .collect();
            assert!(!expected.is_empty(), "{type_id}");
            assert_eq!(ids(&model, type_id), expected, "{type_id}");
        }
        assert!(ids(&model, "t.Unknown").is_empty());
    }
}
