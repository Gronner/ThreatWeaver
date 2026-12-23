//! The threats rules produce.

use serde::Serialize;

use crate::assessment::Assessed;
use crate::ir::Value;

/// The enum value a rule put its threats in, e.g. a STRIDE category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Category {
    pub enum_id: String,
    pub variant: String,
}

impl Category {
    /// The category of an enum value, `None` for any other value.
    pub fn of(value: &Value) -> Option<Self> {
        match value {
            Value::Enum { id, variant } => Some(Self {
                enum_id: id.clone(),
                variant: variant.clone(),
            }),
            _ => None,
        }
    }
}

impl Category {
    /// The categories of the enum values among `values`, sorted by enum and
    /// variant, so a view doesn't depend on the order of the IR.
    pub fn sorted(values: &[Value]) -> Vec<Self> {
        let mut categories: Vec<Self> = values.iter().filter_map(Self::of).collect();
        categories.sort_by(|left, right| {
            (&left.enum_id, &left.variant).cmp(&(&right.enum_id, &right.variant))
        });
        categories
    }
}

/// A threat a rule produced on an element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Threat {
    /// `<rule-id>@<full-element-id>`
    pub id: String,
    /// The ID of the rule, or of the manual threat if `manual` is set.
    pub rule_id: String,
    /// The user added the threat by hand, no rule produced it.
    pub manual: bool,
    pub element_id: String,
    pub category: Option<Category>,
    /// The title of the rule, rendered for the element.
    pub title: String,
    /// The description of the rule, rendered for the element.
    pub description: String,
    /// The assets a flow carries or a data store holds and the ones the element
    /// names, each once and sorted by ID.
    pub affected_assets: Vec<String>,
    pub references: Vec<String>,
    /// The condition depends on a value that is missing: a property that is
    /// unset, or an optional one that is `none` and compared by order. The
    /// threat is produced because it can't be ruled out.
    pub undecided: bool,
    /// What the assessment says. Without an entry the threat is *identified*.
    #[serde(flatten)]
    pub assessment: Assessed,
}
