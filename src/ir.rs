//! The intermediate representation (IR) the Python front end produces.
//!
//! The types mirror the table in chapter 8.10 of the design documents. They
//! only describe the shape. Whether the content is consistent is up to
//! [`crate::validate`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The IR version this core understands.
pub const IR_VERSION: u32 = 1;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ir {
    pub ir_version: u32,
    pub model: ModelInfo,
    pub profile: Option<ProfileInfo>,
    pub enums: Vec<EnumDef>,
    pub schemas: Vec<SchemaDef>,
    pub components: Vec<ComponentDef>,
    pub boundaries: Vec<BoundaryDef>,
    pub assets: Vec<AssetDef>,
    pub elements: Vec<ElementDef>,
    pub rules: Vec<RuleDef>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelInfo {
    pub id: String,
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileInfo {
    pub id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnumDef {
    pub id: String,
    pub variants: Vec<VariantDef>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VariantDef {
    pub name: String,
    /// The number ordering comparisons use.
    pub value: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaDef {
    pub id: String,
    pub bases: Vec<String>,
    pub fields: Vec<FieldDef>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldDef {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: FieldType,
    pub required: bool,
    #[serde(default)]
    pub default: Option<Value>,
}

/// The declared type of a property.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FieldType {
    Bool,
    Int,
    Float,
    Str,
    Enum { id: String },
    List { item: Box<FieldType> },
    Optional { item: Box<FieldType> },
    Ref { target: String },
}

/// A property value or literal.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Value {
    Bool {
        value: bool,
    },
    Int {
        value: i64,
    },
    Float {
        value: f64,
    },
    Str {
        value: String,
    },
    None,
    /// The full ID of an element or an asset.
    Ref {
        value: String,
    },
    Enum {
        id: String,
        variant: String,
    },
    List {
        items: Vec<Value>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentDef {
    pub id: String,
    pub name: String,
    pub description: String,
    pub parent: Option<String>,
    pub ports: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundaryDef {
    pub id: String,
    pub name: String,
    pub description: String,
    pub parent: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetDef {
    pub id: String,
    pub name: String,
    pub description: String,
    pub types: Vec<String>,
    pub schema: String,
    pub props: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElementDef {
    pub id: String,
    pub name: String,
    pub description: String,
    pub types: Vec<String>,
    pub schema: String,
    pub props: BTreeMap<String, Value>,
    pub component: Option<String>,
    pub boundary: Option<String>,
    #[serde(default)]
    pub flow: Option<FlowDef>,
    #[serde(default)]
    pub store: Option<StoreDef>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowDef {
    pub source: String,
    pub destination: String,
    pub data: Vec<String>,
    pub pair: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreDef {
    pub data: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDef {
    pub id: String,
    pub category: Option<Value>,
    pub target: String,
    pub schema: String,
    pub when: Option<Expr>,
    pub title: String,
    pub description: String,
    pub references: Vec<String>,
}

/// A node of a rule condition.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Expr {
    Lit {
        value: Value,
    },
    /// A property of the current object (the target or, inside `any` and
    /// `all`, the related object).
    Prop {
        schema: String,
        name: String,
    },
    /// A relation of the target, e.g. `Flow.data`.
    Rel {
        owner: String,
        name: String,
    },
    /// A value the core derives, e.g. `Flow.crosses_boundary`.
    Derived {
        owner: String,
        name: String,
    },
    Any {
        relation: Box<Expr>,
        predicate: Box<Expr>,
    },
    All {
        relation: Box<Expr>,
        predicate: Box<Expr>,
    },
    Eq {
        args: Vec<Expr>,
    },
    Ne {
        args: Vec<Expr>,
    },
    Lt {
        args: Vec<Expr>,
    },
    Le {
        args: Vec<Expr>,
    },
    Gt {
        args: Vec<Expr>,
    },
    Ge {
        args: Vec<Expr>,
    },
    In {
        args: Vec<Expr>,
    },
    IsSet {
        args: Vec<Expr>,
    },
    Not {
        args: Vec<Expr>,
    },
    And {
        args: Vec<Expr>,
    },
    Or {
        args: Vec<Expr>,
    },
}
