//! The intermediate representation (IR) the Python front end produces.
//!
//! The types mirror the table in chapter 8.10 of the design documents. They
//! only describe the shape. Whether the content is consistent is up to
//! [`crate::validate`].

use std::collections::BTreeMap;

use serde::Deserialize;

/// The IR version this core understands.
pub const IR_VERSION: u32 = 1;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ir {
    pub ir_version: u32,
    pub model: ModelInfo,
    pub profile: Option<ProfileInfo>,
    pub enums: Vec<EnumDefinition>,
    pub schemas: Vec<SchemaDefinition>,
    pub components: Vec<ComponentDefinition>,
    pub boundaries: Vec<BoundaryDefinition>,
    pub assets: Vec<AssetDefinition>,
    pub elements: Vec<ElementDefinition>,
    pub rules: Vec<RuleDefinition>,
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
pub struct EnumDefinition {
    pub id: String,
    pub variants: Vec<VariantDefinition>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VariantDefinition {
    pub name: String,
    /// The number ordering comparisons use.
    pub value: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaDefinition {
    pub id: String,
    /// The schema and all its bases in method resolution order (Python's
    /// `__mro__`, without the root class), nearest first. Inherited fields
    /// are looked up in this order.
    pub mro: Vec<String>,
    pub fields: Vec<FieldDefinition>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldDefinition {
    pub name: String,
    #[serde(rename = "type")]
    pub field_type: FieldType,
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

/// What a reference points to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefKind {
    Element,
    Asset,
}

impl std::fmt::Display for RefKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Element => "element",
            Self::Asset => "asset",
        })
    }
}

/// A property value or literal.
#[derive(Debug, Clone, PartialEq, Deserialize)]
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
    /// The full ID of an element or an asset. Elements and assets have
    /// separate ID namespaces, so the kind says which one.
    Ref {
        kind: RefKind,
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
pub struct ComponentDefinition {
    pub id: String,
    pub name: String,
    pub description: String,
    pub parent: Option<String>,
    pub ports: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundaryDefinition {
    pub id: String,
    pub name: String,
    pub description: String,
    pub parent: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetDefinition {
    pub id: String,
    pub name: String,
    pub description: String,
    pub types: Vec<String>,
    pub schema: String,
    pub props: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElementDefinition {
    pub id: String,
    pub name: String,
    pub description: String,
    pub types: Vec<String>,
    pub schema: String,
    pub props: BTreeMap<String, Value>,
    pub component: Option<String>,
    pub boundary: Option<String>,
    #[serde(default)]
    pub flow: Option<FlowDefinition>,
    #[serde(default)]
    pub store: Option<StoreDefinition>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowDefinition {
    pub source: String,
    pub destination: String,
    pub data: Vec<String>,
    pub pair: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreDefinition {
    pub data: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDefinition {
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

impl Expr {
    /// The name of the operation, for messages.
    pub fn op_name(&self) -> &'static str {
        match self {
            Self::Lit { .. } => "lit",
            Self::Prop { .. } => "prop",
            Self::Rel { .. } => "rel",
            Self::Derived { .. } => "derived",
            Self::Any { .. } => "any",
            Self::All { .. } => "all",
            Self::Eq { .. } => "eq",
            Self::Ne { .. } => "ne",
            Self::Lt { .. } => "lt",
            Self::Le { .. } => "le",
            Self::Gt { .. } => "gt",
            Self::Ge { .. } => "ge",
            Self::In { .. } => "in",
            Self::IsSet { .. } => "is_set",
            Self::Not { .. } => "not",
            Self::And { .. } => "and",
            Self::Or { .. } => "or",
        }
    }
}

/// Parse the IR. The version is checked first, so IR of another version is
/// reported as such and not as a syntax error.
pub fn parse(text: &str) -> Result<Ir, Vec<String>> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|error| vec![format!("the IR is not valid JSON: {error}")])?;
    match value.get("ir_version").and_then(serde_json::Value::as_u64) {
        Some(v) if v == u64::from(IR_VERSION) => {}
        Some(v) => {
            return Err(vec![format!(
                "unsupported IR version {v}, this core understands version {IR_VERSION}"
            )]);
        }
        None => return Err(vec!["the IR has no 'ir_version'".into()]),
    }
    serde_json::from_value(value).map_err(|error| vec![format!("invalid IR: {error}")])
}
