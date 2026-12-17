//! The indexed model the engine works on.

use std::collections::HashMap;

use crate::ir::{ElementDef, Ir};
use crate::schema::Schemas;

/// Type ID of the built-in flow element type.
pub const FLOW: &str = "threatweaver.model.Flow";
/// Type ID of the built-in data store element type.
pub const DATA_STORE: &str = "threatweaver.model.DataStore";

/// Relations the core resolves: `(owner type, name)`.
pub const RELATIONS: [(&str, &str); 2] = [(FLOW, "data"), (DATA_STORE, "data")];
/// Values the core derives: `(owner type, name)`.
pub const DERIVED: [(&str, &str); 1] = [(FLOW, "crosses_boundary")];

/// Map IDs to positions. The first item with an ID wins, later ones are
/// reported as duplicates.
pub(crate) fn index_by<'a, T>(
    kind: &str,
    items: &'a [T],
    id: impl Fn(&'a T) -> &'a str,
    problems: &mut Vec<String>,
) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for (index, item) in items.iter().enumerate() {
        if map.contains_key(id(item)) {
            problems.push(format!("duplicate {kind} ID '{}'", id(item)));
        } else {
            map.insert(id(item).to_owned(), index);
        }
    }
    map
}

/// An IR that passed validation, with lookup tables.
#[derive(Debug)]
pub struct Model {
    pub ir: Ir,
    pub schemas: Schemas,
    elements: HashMap<String, usize>,
    assets: HashMap<String, usize>,
    boundary_parents: HashMap<String, Option<String>>,
}

impl Model {
    /// Index the IR. Duplicate IDs are pushed to `problems`, and the first
    /// definition wins, so later checks still have something to look at.
    pub fn index(ir: Ir, problems: &mut Vec<String>) -> Self {
        let schemas = Schemas::build(&ir, problems);
        let elements = index_by("element", &ir.elements, |e| &e.id, problems);
        let assets = index_by("asset", &ir.assets, |a| &a.id, problems);
        index_by("component", &ir.components, |c| &c.id, problems);
        index_by("boundary", &ir.boundaries, |b| &b.id, problems);
        index_by("rule", &ir.rules, |r| &r.id, problems);

        let mut boundary_parents = HashMap::new();
        for boundary in &ir.boundaries {
            boundary_parents
                .entry(boundary.id.clone())
                .or_insert_with(|| boundary.parent.clone());
        }
        Self {
            ir,
            schemas,
            elements,
            assets,
            boundary_parents,
        }
    }

    pub fn element(&self, id: &str) -> Option<&ElementDef> {
        self.elements.get(id).map(|&i| &self.ir.elements[i])
    }

    pub fn has_asset(&self, id: &str) -> bool {
        self.assets.contains_key(id)
    }

    pub fn asset(&self, id: &str) -> Option<&crate::ir::AssetDef> {
        self.assets.get(id).map(|&i| &self.ir.assets[i])
    }

    pub fn has_boundary(&self, id: &str) -> bool {
        self.boundary_parents.contains_key(id)
    }

    pub fn boundary_parent(&self, id: &str) -> Option<&str> {
        self.boundary_parents.get(id)?.as_deref()
    }

    /// Whether a flow leaves or enters a boundary: its endpoints don't share
    /// the same innermost boundary.
    pub fn crosses_boundary(&self, flow: &ElementDef) -> Option<bool> {
        let def = flow.flow.as_ref()?;
        let source = self.element(&def.source)?;
        let destination = self.element(&def.destination)?;
        Some(source.boundary != destination.boundary)
    }
}
