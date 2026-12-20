//! The indexed model the validation and the engine work on.

use std::collections::HashMap;

use crate::ids::index_by;
use crate::ir::{
    AssetDefinition, AssumptionDefinition, ComponentDefinition, ControlDefinition,
    ElementDefinition, Ir, ManualThreatDefinition,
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
/// Schema ID of data assets.
pub const DATA_ASSET: &str = "threatweaver.model.DataAsset";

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
}

impl Relation {
    /// The relation `name` of the type `owner`.
    pub fn parse(owner: &str, name: &str) -> Option<Self> {
        match (owner, name) {
            (FLOW, "data") => Some(Self::FlowData),
            (DATA_STORE, "data") => Some(Self::StoreData),
            _ => None,
        }
    }

    /// The schema of the related objects, which the predicate's properties
    /// belong to.
    pub fn item_schema(self) -> &'static str {
        match self {
            Self::FlowData | Self::StoreData => DATA_ASSET,
        }
    }

    /// The IDs of the related assets, if the element has the relation.
    pub fn assets(self, element: &ElementDefinition) -> Option<&[String]> {
        match self {
            Self::FlowData => element.flow.as_ref().map(|flow| flow.data.as_slice()),
            Self::StoreData => element.store.as_ref().map(|store| store.data.as_slice()),
        }
    }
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
    /// The rating scheme, if the model has one and it is valid.
    pub scheme: Option<Scheme>,
    /// The titles and descriptions of the rules, by rule index.
    pub templates: Templates,
    elements: HashMap<String, usize>,
    assets: HashMap<String, usize>,
    controls: HashMap<String, usize>,
    assumptions: HashMap<String, usize>,
    manual_threats: HashMap<String, usize>,
    components: HashMap<String, usize>,
    boundary_parents: HashMap<String, Option<String>>,
}

impl Model {
    /// Index the IR. Duplicate IDs are pushed to `problems`, and the first
    /// definition wins, so later checks still have something to look at.
    pub fn index(ir: Ir, problems: &mut Vec<String>) -> Self {
        let schemas = Schemas::build(&ir, problems);
        let elements = index_by("element", &ir.elements, |element| &element.id, problems);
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
            assets,
            controls,
            assumptions,
            manual_threats,
            components,
            boundary_parents,
        }
    }

    pub fn element(&self, id: &str) -> Option<&ElementDefinition> {
        self.elements.get(id).map(|&index| &self.ir.elements[index])
    }

    pub fn asset(&self, id: &str) -> Option<&AssetDefinition> {
        self.assets.get(id).map(|&index| &self.ir.assets[index])
    }

    pub fn control(&self, id: &str) -> Option<&ControlDefinition> {
        self.controls.get(id).map(|&index| &self.ir.controls[index])
    }

    pub fn assumption(&self, id: &str) -> Option<&AssumptionDefinition> {
        self.assumptions
            .get(id)
            .map(|&index| &self.ir.assumptions[index])
    }

    pub fn manual_threat(&self, id: &str) -> Option<&ManualThreatDefinition> {
        self.manual_threats
            .get(id)
            .map(|&index| &self.ir.manual_threats[index])
    }

    /// The status of an assumption, if it is known and valid.
    pub fn assumption_status(&self, id: &str) -> Option<AssumptionStatus> {
        AssumptionStatus::parse(&self.assumption(id)?.status)
    }

    pub fn component(&self, id: &str) -> Option<&ComponentDefinition> {
        self.components
            .get(id)
            .map(|&index| &self.ir.components[index])
    }

    pub fn has_boundary(&self, id: &str) -> bool {
        self.boundary_parents.contains_key(id)
    }

    pub fn boundary_parent(&self, id: &str) -> Option<&str> {
        self.boundary_parents.get(id)?.as_deref()
    }

    /// Whether a flow leaves or enters a boundary: its endpoints don't share
    /// the same innermost boundary.
    /// The counterpart of a paired flow.
    pub fn counterpart(&self, flow: &ElementDefinition) -> Option<&ElementDefinition> {
        self.element(flow.flow.as_ref()?.pair.as_deref()?)
    }

    pub fn crosses_boundary(&self, flow: &ElementDefinition) -> Option<bool> {
        let endpoints = flow.flow.as_ref()?;
        let source = self.element(&endpoints.source)?;
        let destination = self.element(&endpoints.destination)?;
        Some(source.boundary != destination.boundary)
    }
}
