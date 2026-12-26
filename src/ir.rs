//! The intermediate representation (IR) the Python front end produces.
//!
//! The types mirror the table in chapter 8.10 of the design documents. They
//! only describe the shape. Whether the content is consistent is up to
//! [`crate::validate`].

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// The IR version this core understands.
pub const IR_VERSION: u32 = 7;

/// The whole document: a model with its rules, rating scheme, assessment and
/// lint levels.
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
    pub controls: Vec<ControlDefinition>,
    pub assumptions: Vec<AssumptionDefinition>,
    pub elements: Vec<ElementDefinition>,
    pub rules: Vec<RuleDefinition>,
    pub manual_threats: Vec<ManualThreatDefinition>,
    pub rating_scheme: RatingSchemeDefinition,
    pub assessment: Vec<EntryDefinition>,
    pub lints: LintsDefinition,
}

/// The texts of the model itself.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelInfo {
    pub id: String,
    pub name: String,
    pub description: String,
}

/// The profile of the model. Its rules, its scheme and its lint levels have
/// their own places in the document.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileInfo {
    pub id: String,
}

/// An enum of the front end or of the user. Scales, categories and control
/// kinds are enums, too.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnumDefinition {
    pub id: String,
    pub variants: Vec<VariantDefinition>,
}

/// A member of an enum.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VariantDefinition {
    pub name: String,
    /// The number ordering comparisons use.
    pub value: i64,
}

/// A class with properties: a property schema or an asset type.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaDefinition {
    pub id: String,
    /// The schema and all its bases in method resolution order (Python's
    /// `__mro__`, without the root class), nearest first. Inherited fields
    /// are looked up in this order.
    pub mro: Vec<String>,
    /// Only the ones the class declares itself.
    pub fields: Vec<FieldDefinition>,
}

/// A property of a schema.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldDefinition {
    pub name: String,
    #[serde(rename = "type")]
    pub field_type: FieldType,
    /// Whether the lint `missing-required-property` reports an object without a
    /// value.
    pub required: bool,
    #[serde(default)]
    pub default: Option<Value>,
}

/// The declared type of a property. The target of a reference is the type ID that
/// the element or the asset has to have.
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

/// A component instance.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentDefinition {
    pub id: String,
    pub name: String,
    pub description: String,
    pub parent: Option<String>,
    /// The ID of the element each port exposes, by the name of the port.
    pub ports: BTreeMap<String, String>,
}

/// A trust boundary. The elements name the boundary they are in.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundaryDefinition {
    pub id: String,
    pub name: String,
    pub description: String,
    pub parent: Option<String>,
}

/// An asset.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetDefinition {
    pub id: String,
    pub name: String,
    pub description: String,
    /// The component that owns the asset. Its path is in front of the ID.
    pub component: Option<String>,
    pub types: Vec<String>,
    pub schema: String,
    pub props: BTreeMap<String, Value>,
}

/// A security control.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlDefinition {
    pub id: String,
    pub name: String,
    pub description: String,
    /// The component that owns the control. Its path is in front of the ID.
    pub component: Option<String>,
    /// The security properties it provides, enum values (`ControlKind` or an
    /// enum of a profile).
    pub kinds: Vec<Value>,
    /// Plain strings in the order of the user.
    pub evidence: Vec<String>,
}

/// A premise the model relies on.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssumptionDefinition {
    pub id: String,
    pub name: String,
    pub description: String,
    /// `unvalidated`, `validated` or `invalid`. Checked by validation, so an
    /// unknown status is collected with the other problems.
    pub status: String,
    /// The IDs of the elements and components it relates to.
    pub elements: Vec<String>,
    pub boundaries: Vec<String>,
    pub assets: Vec<String>,
    pub controls: Vec<String>,
    /// In the user's order.
    pub evidence: Vec<String>,
}

/// A DFD element or a flow.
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
    /// The innermost boundary it is in.
    pub boundary: Option<String>,
    /// The IDs of the controls attached to the element.
    pub controls: Vec<String>,
    /// The IDs of the assets the element names (`assets=`), not the ones it
    /// carries or holds.
    pub assets: Vec<String>,
    #[serde(default)]
    pub flow: Option<FlowDefinition>,
    #[serde(default)]
    pub store: Option<StoreDefinition>,
}

/// What only a flow has.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowDefinition {
    pub source: String,
    pub destination: String,
    pub data: Vec<String>,
    /// The ID of its counterpart, for a request and its response.
    pub pair: Option<String>,
}

/// What only a data store has.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreDefinition {
    pub data: Vec<String>,
}

/// A rule of the profile.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDefinition {
    pub id: String,
    pub category: Option<Value>,
    /// The type ID of the elements it applies to.
    pub target: String,
    pub schema: String,
    /// The condition. A rule without one matches every element of its target.
    pub when: Option<Expr>,
    pub title: String,
    pub description: String,
    /// The control kinds that address its threats, enum values. The front end
    /// fills in the default of the category.
    pub addressed_by: Vec<Value>,
    pub references: Vec<String>,
}

/// A threat the user identified by hand, on one element. Title and
/// description are plain text, not templates.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualThreatDefinition {
    pub id: String,
    /// The full ID of the target element.
    pub element: String,
    pub title: String,
    pub description: String,
    /// An enum value. Checked by validation, like the category of a rule.
    pub category: Option<Value>,
    /// As for rules.
    pub addressed_by: Vec<Value>,
    pub references: Vec<String>,
}

/// The rating scheme of the model. Never missing: a model without a scheme of
/// its own rates with the simple scheme.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RatingSchemeDefinition {
    pub id: String,
    /// `composed`, `cvss-3.1` or `cvss-4.0`. Checked by validation, so an
    /// unknown kind is collected with the other problems.
    pub kind: String,
    /// The ID of the enum of the risk levels.
    pub levels: String,
    /// The factors in the order of the rating class's fields.
    pub factors: Vec<SchemeFactorDefinition>,
    /// The step that gives the risk level. `null` for the CVSS kinds.
    pub level: Option<Step>,
    /// The step that gives the risk value, if the scheme has one.
    pub value: Option<Step>,
}

/// A factor of the rating scheme.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemeFactorDefinition {
    pub name: String,
    /// The ID of the enum of the factor.
    pub scale: String,
}

/// A step of the combination vocabulary (chapter 8.6).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// The member of the scale that a factor has.
    Factor { name: String },
    /// The sum of numbers and of the weights of members.
    Sum { args: Vec<Step> },
    /// The highest argument: a member if all are members of one scale, else a
    /// number.
    Max { args: Vec<Step> },
    /// The lowest argument, like `Max`.
    Min { args: Vec<Step> },
    /// The result that the table has for a member.
    Lookup {
        arg: Box<Step>,
        table: Vec<LookupEntry>,
    },
    /// The result in the row and the column of two members.
    Matrix {
        row: Box<Step>,
        column: Box<Step>,
        cells: Vec<MatrixRow>,
    },
    /// The result of the highest bound the argument reaches, or `below`.
    Thresholds {
        arg: Box<Step>,
        below: StepResult,
        bounds: Vec<Bound>,
    },
}

/// A number or a member of a scale, the result of a table cell or a bound.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum StepResult {
    Int { value: i64 },
    Enum { id: String, variant: String },
}

/// An entry of the table of a `lookup` step.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LookupEntry {
    /// A variant of the scale of the argument.
    pub variant: String,
    pub result: StepResult,
}

/// A row of a `matrix` step.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatrixRow {
    /// A variant of the scale of the row step.
    pub variant: String,
    /// One result per variant of the scale of the column step, by weight.
    pub results: Vec<StepResult>,
}

/// A bound of a `thresholds` step.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bound {
    /// Inclusive.
    pub at_least: i64,
    pub result: StepResult,
}

/// The lint configuration: what the model, its profile and the analysis call
/// changed from the defaults of the core.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LintsDefinition {
    /// The level of lints by lint ID: `allow`, `warn` or `deny`. Lints that
    /// aren't listed have the default level. Checked by validation.
    pub levels: BTreeMap<String, String>,
    /// The lowest risk level the lint `untreated-risk-above` reports.
    pub untreated_risk_above: Option<Threshold>,
}

/// A member of the level scale, and the layer that set it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Threshold {
    pub id: String,
    pub variant: String,
    /// `profile`, `model` or `call`. Checked by validation.
    pub layer: String,
}

/// What is decided about one threat. Which combinations are valid is up to
/// validation.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryDefinition {
    /// The threat ID, `<rule-id>@<element-id>`.
    pub threat: String,
    pub triage: Option<TriageDefinition>,
    pub rating: Option<RatingDefinition>,
    pub treatment: Option<TreatmentDefinition>,
    pub verification: Option<VerificationDefinition>,
}

/// Why a threat needs no rating or treatment.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TriageDefinition {
    NotApplicable {
        justification: String,
    },
    Duplicate {
        /// The threat ID of the other threat.
        of: String,
        justification: String,
    },
}

/// A rating, or a residual: the factors by name. A residual only has the
/// factors it changes.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RatingDefinition {
    pub factors: BTreeMap<String, FactorDefinition>,
}

/// The value the user gave a factor, and why.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactorDefinition {
    /// An enum value of the scale of the factor.
    pub value: Value,
    pub rationale: Option<String>,
}

/// What is done about a threat. `assumptions` and `controls` are IDs.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TreatmentDefinition {
    Accept {
        rationale: String,
        references: Vec<String>,
        assumptions: Vec<String>,
    },
    Mitigate {
        rationale: String,
        residual: RatingDefinition,
        controls: Vec<String>,
        references: Vec<String>,
        assumptions: Vec<String>,
    },
    Transfer {
        rationale: String,
        residual: Option<RatingDefinition>,
        references: Vec<String>,
        assumptions: Vec<String>,
    },
    Eliminate {
        rationale: String,
        change_reference: String,
        residual: Option<RatingDefinition>,
        references: Vec<String>,
        assumptions: Vec<String>,
    },
}

/// The kind of a treatment, without its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TreatmentKind {
    Accept,
    Mitigate,
    Transfer,
    Eliminate,
}

/// As written in the IR.
impl fmt::Display for TreatmentKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Accept => "accept",
            Self::Mitigate => "mitigate",
            Self::Transfer => "transfer",
            Self::Eliminate => "eliminate",
        })
    }
}

impl TreatmentDefinition {
    /// The kind, without the content.
    pub fn kind(&self) -> TreatmentKind {
        match self {
            Self::Accept { .. } => TreatmentKind::Accept,
            Self::Mitigate { .. } => TreatmentKind::Mitigate,
            Self::Transfer { .. } => TreatmentKind::Transfer,
            Self::Eliminate { .. } => TreatmentKind::Eliminate,
        }
    }

    /// The residual the user gave, if any. A `Mitigate` always has one.
    pub fn residual(&self) -> Option<&RatingDefinition> {
        match self {
            Self::Accept { .. } => None,
            Self::Mitigate { residual, .. } => Some(residual),
            Self::Transfer { residual, .. } | Self::Eliminate { residual, .. } => residual.as_ref(),
        }
    }

    /// The IDs of the assumptions it relies on.
    pub fn assumptions(&self) -> &[String] {
        match self {
            Self::Accept { assumptions, .. }
            | Self::Mitigate { assumptions, .. }
            | Self::Transfer { assumptions, .. }
            | Self::Eliminate { assumptions, .. } => assumptions,
        }
    }
}

/// How the user verified a treatment.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationDefinition {
    pub evidence: Vec<String>,
    /// `YYYY-MM-DD`, checked by validation.
    pub date: Option<String>,
    /// Who verified it.
    pub by: Option<String>,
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
    /// `Flow.pair.where(predicate)`: the predicate on the counterpart of a
    /// paired flow. Unknown for an unpaired flow.
    Pair {
        owner: String,
        predicate: Box<Expr>,
    },
    /// `relation.of_type(cls)`: the related assets whose type chain contains
    /// the schema. Only valid as the relation of `any` and `all`.
    OfType {
        relation: Box<Expr>,
        schema: String,
    },
    /// Whether the predicate is true for at least one of the related assets.
    Any {
        relation: Box<Expr>,
        predicate: Box<Expr>,
    },
    /// Whether the predicate is true for every one of the related assets.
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
    /// Whether the first argument is in the second one, a list.
    In {
        args: Vec<Expr>,
    },
    /// Whether a property has a value or a default, or a flow a counterpart.
    /// Never unknown.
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
            Self::Pair { .. } => "pair",
            Self::OfType { .. } => "of_type",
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

/// Parse the IR. The version is checked first, so an unsupported version is
/// reported as such, even when the structure differs.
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
