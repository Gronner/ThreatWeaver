//! The rule engine.
//!
//! A rule's condition is evaluated in three-valued logic
//! ([ADR-0005](https://github.com/Gronner/ThreatWeaver/blob/main/docs/adr/0005-declarative-rules-without-python-callables.md)).
//! Anything that depends on an unset property is *unknown*, and so is an
//! optional one that is `none` where a value is needed. A rule produces a threat
//! unless its condition is *false*, so a missing value never hides a threat.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use rayon::prelude::*;

use crate::assessment::Assessed;
use crate::ids::threat_id;
use crate::ir::{
    AssetDefinition, ElementDefinition, Expr, ManualThreatDefinition, RefKind, RuleDefinition,
    Value,
};
use crate::model::{Derived, FLOW, Model, PAIR, Relation, affected_assets};
use crate::threat::{Category, Threat};

/// A truth value that may be unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Truth {
    True,
    False,
    Unknown,
}

impl std::ops::Not for Truth {
    type Output = Self;

    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }
}

impl Truth {
    /// False if one side is false, even if the other one is unknown.
    pub fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    /// True if one side is true, even if the other one is unknown.
    pub fn or(self, other: Self) -> Self {
        !((!self).and(!other))
    }
}

impl From<bool> for Truth {
    fn from(value: bool) -> Self {
        if value { Self::True } else { Self::False }
    }
}

/// The result of evaluating a node.
#[derive(Debug, Clone, PartialEq)]
enum RuntimeValue {
    /// Depends on a missing value.
    Unknown,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    None,
    Ref(RefKind, String),
    /// The enum and the number of the variant.
    Enum(String, i64),
    List(Vec<RuntimeValue>),
}

impl RuntimeValue {
    /// The name of the type, for messages.
    fn kind(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Float(_) => "float",
            Self::Str(_) => "str",
            Self::None => "none",
            Self::Ref(..) => "ref",
            Self::Enum(..) => "enum",
            Self::List(_) => "list",
        }
    }
}

/// The object whose properties a `prop` reads.
#[derive(Clone, Copy)]
struct Object<'a> {
    schema: &'a str,
    props: &'a BTreeMap<String, Value>,
}

/// Evaluates conditions on one element, the target.
struct Evaluator<'a> {
    model: &'a Model,
    element: &'a ElementDefinition,
}

/// The error says what doesn't fit. `evaluate` adds the rule and the element.
type EvalResult<T> = Result<T, String>;

/// Evaluate all rules on all elements. Threats come out sorted by element ID
/// and rule ID, so the order doesn't depend on the order of the input or on
/// the number of threads.
pub fn run(model: &Model) -> Result<Vec<Threat>, Vec<String>> {
    let pairs: Vec<(usize, &RuleDefinition, &ElementDefinition)> = model
        .ir
        .rules
        .iter()
        .enumerate()
        .flat_map(|(rule_index, rule)| {
            model
                .elements_of(&rule.target)
                .map(move |element| (rule_index, rule, element))
        })
        .collect();

    let results: Vec<EvalResult<Option<Threat>>> = pairs
        .par_iter()
        .map(|&(rule_index, rule, element)| evaluate(model, rule_index, rule, element))
        .collect();

    let mut threats = Vec::new();
    let mut problems = Vec::new();
    for result in results {
        match result {
            Ok(Some(threat)) => threats.push(threat),
            Ok(None) => {}
            Err(problem) => problems.push(problem),
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    for manual in &model.ir.manual_threats {
        match model.element(&manual.element) {
            Some(element) => threats.push(manual_threat(manual, element)),
            // Validation found it, this is the safety net.
            None => problems.push(format!(
                "manual threat '{}': unknown element '{}'",
                manual.id, manual.element
            )),
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    threats.sort_by(|left, right| {
        (&left.element_id, &left.rule_id).cmp(&(&right.element_id, &right.rule_id))
    });
    Ok(threats)
}

/// The threat a manual threat produces on its element. Title and description
/// are plain text.
fn manual_threat(manual: &ManualThreatDefinition, element: &ElementDefinition) -> Threat {
    Threat {
        id: threat_id(&manual.id, &element.id),
        rule_id: manual.id.clone(),
        manual: true,
        element_id: element.id.clone(),
        category: manual.category.as_ref().and_then(Category::of),
        title: manual.title.clone(),
        description: manual.description.clone(),
        affected_assets: affected_assets(element),
        references: manual.references.clone(),
        undecided: false,
        assessment: Assessed::default(),
    }
}

/// The threat of a rule on an element, `None` if the condition is false.
fn evaluate(
    model: &Model,
    rule_index: usize,
    rule: &RuleDefinition,
    element: &ElementDefinition,
) -> EvalResult<Option<Threat>> {
    let context = |why: String| format!("rule '{}' on '{}': {why}", rule.id, element.id);
    if !model.schemas.is_schema(&element.schema, &rule.schema) {
        return Err(context(format!(
            "the schema '{}' of the element is not a '{}'",
            element.schema, rule.schema
        )));
    }
    let matches = match &rule.when {
        None => Truth::True,
        Some(when) => {
            let evaluator = Evaluator { model, element };
            let object = Object {
                schema: &element.schema,
                props: &element.props,
            };
            evaluator.truth(when, object).map_err(context)?
        }
    };
    if matches == Truth::False {
        return Ok(None);
    }
    // Validation rendered the templates for this element already. This is the
    // safety net.
    let rendered = model
        .templates
        .render(model, rule_index, element)
        .map_err(context)?;
    Ok(Some(Threat {
        id: threat_id(&rule.id, &element.id),
        rule_id: rule.id.clone(),
        manual: false,
        element_id: element.id.clone(),
        category: rule.category.as_ref().and_then(Category::of),
        title: rendered.title,
        description: rendered.description,
        affected_assets: affected_assets(element),
        references: rule.references.clone(),
        // Unknown means the data to decide is missing.
        undecided: matches == Truth::Unknown,
        assessment: Assessed::default(),
    }))
}

impl Evaluator<'_> {
    /// The truth value of a condition. An optional bool that is `none` says
    /// nothing, like an unset one. Validation rejects the literal `none`.
    fn truth(&self, expr: &Expr, object: Object<'_>) -> EvalResult<Truth> {
        match self.value(expr, object)? {
            RuntimeValue::Unknown | RuntimeValue::None => Ok(Truth::Unknown),
            RuntimeValue::Bool(b) => Ok(b.into()),
            other => Err(format!("expected a bool, got {}", other.kind())),
        }
    }

    /// The value of a node. `object` is the target or, inside `any` and `all`,
    /// the related asset.
    fn value(&self, expr: &Expr, object: Object<'_>) -> EvalResult<RuntimeValue> {
        match expr {
            Expr::Lit { value } => self.to_runtime_value(value),
            Expr::Prop { schema, name } => {
                if !self.model.schemas.is_schema(object.schema, schema) {
                    return Err(format!(
                        "property '{name}' of '{schema}' is not part of '{}'",
                        object.schema
                    ));
                }
                match self
                    .model
                    .schemas
                    .prop_value(object.schema, object.props, name)
                {
                    Some(value) => self.to_runtime_value(value),
                    None => Ok(RuntimeValue::Unknown),
                }
            }
            Expr::Derived { owner, name } => self.derived(owner, name),
            Expr::Pair { owner, predicate } => self.pair(owner, predicate),
            Expr::Rel { name, .. } => Err(format!("the relation '{name}' needs any or all")),
            Expr::OfType { .. } => Err("'of_type' needs any or all".into()),
            Expr::Any {
                relation,
                predicate,
            } => self.quantify(relation, predicate, true),
            Expr::All {
                relation,
                predicate,
            } => self.quantify(relation, predicate, false),
            Expr::Eq { args } => {
                let (left, right) = self.value_pair(args, object)?;
                Ok(truth_value(equals(&left, &right)?))
            }
            Expr::Ne { args } => {
                let (left, right) = self.value_pair(args, object)?;
                Ok(truth_value(!equals(&left, &right)?))
            }
            Expr::Lt { args } => self.ordering(args, object, |ordering| ordering.is_lt()),
            Expr::Le { args } => self.ordering(args, object, |ordering| ordering.is_le()),
            Expr::Gt { args } => self.ordering(args, object, |ordering| ordering.is_gt()),
            Expr::Ge { args } => self.ordering(args, object, |ordering| ordering.is_ge()),
            Expr::In { args } => {
                let (needle, haystack) = self.value_pair(args, object)?;
                if matches!(haystack, RuntimeValue::Unknown | RuntimeValue::None) {
                    return Ok(RuntimeValue::Unknown);
                }
                let RuntimeValue::List(items) = haystack else {
                    return Err(format!("'in' needs a list, got {}", haystack.kind()));
                };
                // Nothing is in an empty list, whatever the needle is.
                if items.is_empty() {
                    return Ok(RuntimeValue::Bool(false));
                }
                if needle == RuntimeValue::Unknown {
                    return Ok(RuntimeValue::Unknown);
                }
                let mut result = Truth::False;
                for item in &items {
                    result = result.or(equals(&needle, item)?);
                }
                Ok(truth_value(result))
            }
            Expr::IsSet { args } => match args.first() {
                Some(Expr::Prop { schema, name }) => Ok(RuntimeValue::Bool(
                    self.model.schemas.is_schema(object.schema, schema)
                        && self
                            .model
                            .schemas
                            .prop_value(object.schema, object.props, name)
                            .is_some(),
                )),
                Some(Expr::Rel { owner, name }) if owner == FLOW && name == PAIR => {
                    let flow = self
                        .element
                        .flow
                        .as_ref()
                        .ok_or_else(|| format!("'{}' is not a flow", self.element.id))?;
                    Ok(RuntimeValue::Bool(flow.pair.is_some()))
                }
                _ => Err("is_set needs a property or the pair of a flow".into()),
            },
            Expr::Not { args } => Ok(truth_value(!self.truth(first(args)?, object)?)),
            Expr::And { args } => self.connect(args, object, Truth::False, Truth::and),
            Expr::Or { args } => self.connect(args, object, Truth::True, Truth::or),
        }
    }

    /// The values of the two arguments of a comparison or of `in`.
    fn value_pair(
        &self,
        args: &[Expr],
        object: Object<'_>,
    ) -> EvalResult<(RuntimeValue, RuntimeValue)> {
        match args {
            [left, right] => Ok((self.value(left, object)?, self.value(right, object)?)),
            _ => Err(format!("expected 2 arguments, got {}", args.len())),
        }
    }

    /// `and` or `or`. The right side is only evaluated if the left one isn't
    /// `decisive`: false for `and`, true for `or`. An unknown left side never
    /// decides, since the right one still can.
    fn connect(
        &self,
        args: &[Expr],
        object: Object<'_>,
        decisive: Truth,
        combine: fn(Truth, Truth) -> Truth,
    ) -> EvalResult<RuntimeValue> {
        let [left, right] = args else {
            return Err(format!("expected 2 arguments, got {}", args.len()));
        };
        let left = self.truth(left, object)?;
        if left == decisive {
            return Ok(truth_value(left));
        }
        Ok(truth_value(combine(left, self.truth(right, object)?)))
    }

    /// `<`, `<=`, `>` or `>=`. Unknown if a side is unknown or `none`.
    fn ordering(
        &self,
        args: &[Expr],
        object: Object<'_>,
        test: impl Fn(Ordering) -> bool,
    ) -> EvalResult<RuntimeValue> {
        let (left, right) = self.value_pair(args, object)?;
        Ok(match compare(&left, &right)? {
            None => RuntimeValue::Unknown,
            Some(ordering) => RuntimeValue::Bool(test(ordering)),
        })
    }

    /// A value of the IR, with the number of an enum variant looked up.
    fn to_runtime_value(&self, value: &Value) -> EvalResult<RuntimeValue> {
        Ok(match value {
            Value::Bool { value } => RuntimeValue::Bool(*value),
            Value::Int { value } => RuntimeValue::Int(*value),
            Value::Float { value } => RuntimeValue::Float(*value),
            Value::Str { value } => RuntimeValue::Str(value.clone()),
            Value::None => RuntimeValue::None,
            Value::Ref { kind, value } => RuntimeValue::Ref(*kind, value.clone()),
            Value::Enum { id, variant } => {
                let number = self
                    .model
                    .schemas
                    .enum_number(id, variant)
                    .ok_or_else(|| format!("enum {id} has no variant '{variant}'"))?;
                RuntimeValue::Enum(id.clone(), number)
            }
            Value::List { items } => RuntimeValue::List(
                items
                    .iter()
                    .map(|item| self.to_runtime_value(item))
                    .collect::<EvalResult<_>>()?,
            ),
        })
    }

    /// A value that the core derives for the target.
    fn derived(&self, owner: &str, name: &str) -> EvalResult<RuntimeValue> {
        let element = self.element;
        if !element.types.iter().any(|type_id| type_id == owner) {
            return Err(format!(
                "'{name}' of {owner} is not available on '{}'",
                element.id
            ));
        }
        match Derived::parse(owner, name) {
            Some(Derived::CrossesBoundary) => self
                .model
                .crosses_boundary(element)
                .map(RuntimeValue::Bool)
                .ok_or_else(|| format!("'{}' has no endpoints", element.id)),
            None => Err(format!("unknown derived value '{name}' of {owner}")),
        }
    }

    /// The predicate of `Flow.pair.where(...)` on the counterpart of the
    /// target, which is the target of the predicate: its derived values and
    /// relations are the counterpart's. Unknown for an unpaired flow.
    fn pair(&self, owner: &str, predicate: &Expr) -> EvalResult<RuntimeValue> {
        let element = self.element;
        let flow = element
            .flow
            .as_ref()
            .filter(|_| element.types.iter().any(|type_id| type_id == owner))
            .ok_or_else(|| format!("'pair' of {owner} is not available on '{}'", element.id))?;
        let Some(counterpart_id) = &flow.pair else {
            return Ok(RuntimeValue::Unknown);
        };
        let counterpart = self
            .model
            .element(counterpart_id)
            .ok_or_else(|| format!("unknown counterpart '{counterpart_id}'"))?;
        let evaluator = Evaluator {
            model: self.model,
            element: counterpart,
        };
        let object = Object {
            schema: &counterpart.schema,
            props: &counterpart.props,
        };
        evaluator.truth(predicate, object).map(truth_value)
    }

    /// `any` (`true`) or `all` (`false`) over a relation of the target. Stops at
    /// the first item that decides: a true one for `any`, a false one for `all`.
    fn quantify(&self, relation: &Expr, predicate: &Expr, any: bool) -> EvalResult<RuntimeValue> {
        // `any` is an or over the items and `all` an and, so unknown items
        // only decide the result if nothing else does.
        let mut result = if any { Truth::False } else { Truth::True };
        let decisive = !result;
        for asset in self.related_assets(relation)? {
            let item = Object {
                schema: &asset.schema,
                props: &asset.props,
            };
            let value = self.truth(predicate, item)?;
            result = if any {
                result.or(value)
            } else {
                result.and(value)
            };
            if result == decisive {
                break;
            }
        }
        Ok(truth_value(result))
    }

    /// The assets of a relation of the target: `Flow.data` and the like, or
    /// those of another relation that `of_type` keeps.
    fn related_assets(&self, relation: &Expr) -> EvalResult<Vec<&AssetDefinition>> {
        match relation {
            Expr::Rel { owner, name } => {
                let element = self.element;
                if !element.types.iter().any(|type_id| type_id == owner) {
                    return Err(format!(
                        "'{name}' of {owner} is not available on '{}'",
                        element.id
                    ));
                }
                Relation::parse(owner, name)
                    .ok_or_else(|| format!("unknown relation '{name}' of {owner}"))?
                    .assets(element)
                    .ok_or_else(|| format!("'{}' has no '{name}'", element.id))?
                    .iter()
                    .map(|asset_id| {
                        self.model
                            .asset(asset_id)
                            .ok_or_else(|| format!("unknown asset '{asset_id}'"))
                    })
                    .collect()
            }
            Expr::OfType { relation, schema } => {
                let mut assets = self.related_assets(relation)?;
                assets.retain(|asset| asset.types.contains(schema));
                Ok(assets)
            }
            _ => Err("any and all need a relation".into()),
        }
    }
}

/// The argument of an operation that takes one.
fn first(args: &[Expr]) -> EvalResult<&Expr> {
    match args {
        [only] => Ok(only),
        _ => Err(format!("expected 1 argument, got {}", args.len())),
    }
}

fn truth_value(truth: Truth) -> RuntimeValue {
    match truth {
        Truth::True => RuntimeValue::Bool(true),
        Truth::False => RuntimeValue::Bool(false),
        Truth::Unknown => RuntimeValue::Unknown,
    }
}

/// The order of two numbers, by their exact values. `None` if one of them isn't
/// a number.
fn compare_numbers(left: &RuntimeValue, right: &RuntimeValue) -> Option<Ordering> {
    match (left, right) {
        (RuntimeValue::Int(left), RuntimeValue::Int(right)) => Some(left.cmp(right)),
        (RuntimeValue::Float(left), RuntimeValue::Float(right)) => left.partial_cmp(right),
        (RuntimeValue::Int(left), RuntimeValue::Float(right)) => {
            compare_integer_with_float(*left, *right)
        }
        (RuntimeValue::Float(left), RuntimeValue::Int(right)) => {
            compare_integer_with_float(*right, *left).map(Ordering::reverse)
        }
        _ => None,
    }
}

/// The integer isn't converted to a float, since that rounds it above 2^53.
fn compare_integer_with_float(integer: i64, float: f64) -> Option<Ordering> {
    // -2^63, the smallest i64. Its negation is the first float above the largest.
    const MINIMUM: f64 = i64::MIN as f64;
    if float >= -MINIMUM {
        return Some(Ordering::Less);
    }
    if float < MINIMUM {
        return Some(Ordering::Greater);
    }
    let whole = float.trunc();
    let by_fraction = 0.0.partial_cmp(&(float - whole))?;
    Some(integer.cmp(&(whole as i64)).then(by_fraction))
}

/// Equality. `none` is equal to `none` only.
fn equals(left: &RuntimeValue, right: &RuntimeValue) -> EvalResult<Truth> {
    Ok(match (left, right) {
        (RuntimeValue::Unknown, _) | (_, RuntimeValue::Unknown) => Truth::Unknown,
        (RuntimeValue::None, RuntimeValue::None) => Truth::True,
        (RuntimeValue::None, _) | (_, RuntimeValue::None) => Truth::False,
        (RuntimeValue::Bool(left), RuntimeValue::Bool(right)) => (left == right).into(),
        (RuntimeValue::Str(left), RuntimeValue::Str(right)) => (left == right).into(),
        (RuntimeValue::Ref(left_kind, left_id), RuntimeValue::Ref(right_kind, right_id)) => {
            (left_kind == right_kind && left_id == right_id).into()
        }
        (
            RuntimeValue::Enum(left_enum, left_number),
            RuntimeValue::Enum(right_enum, right_number),
        ) if left_enum == right_enum => (left_number == right_number).into(),
        (RuntimeValue::List(left_items), RuntimeValue::List(right_items)) => {
            if left_items.len() != right_items.len() {
                return Ok(Truth::False);
            }
            let mut result = Truth::True;
            for (left_item, right_item) in left_items.iter().zip(right_items) {
                result = result.and(equals(left_item, right_item)?);
            }
            result
        }
        (left, right) => match compare_numbers(left, right) {
            Some(ordering) => ordering.is_eq().into(),
            None => {
                return Err(format!(
                    "can't compare {} with {}",
                    left.kind(),
                    right.kind()
                ));
            }
        },
    })
}

/// Ordering. `None` if a side is unknown or `none`.
fn compare(left: &RuntimeValue, right: &RuntimeValue) -> EvalResult<Option<Ordering>> {
    Ok(match (left, right) {
        (RuntimeValue::Unknown | RuntimeValue::None, _)
        | (_, RuntimeValue::Unknown | RuntimeValue::None) => None,
        (RuntimeValue::Str(left), RuntimeValue::Str(right)) => Some(left.cmp(right)),
        (
            RuntimeValue::Enum(left_enum, left_number),
            RuntimeValue::Enum(right_enum, right_number),
        ) if left_enum == right_enum => Some(left_number.cmp(right_number)),
        (left, right) => match compare_numbers(left, right) {
            Some(ordering) => Some(ordering),
            None => return Err(format!("can't order {} and {}", left.kind(), right.kind())),
        },
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::ir::parse;
    use crate::model::{ASSET, ELEMENT, PROCESS};
    use crate::testing::minimal;
    use crate::validate::validate;

    #[test]
    fn three_valued_logic() {
        use Truth::{False, True, Unknown};
        assert_eq!(False.and(Unknown), False);
        assert_eq!(Unknown.and(False), False);
        assert_eq!(True.and(Unknown), Unknown);
        assert_eq!(True.or(Unknown), True);
        assert_eq!(False.or(Unknown), Unknown);
        assert_eq!(!Unknown, Unknown);
        assert_eq!(Unknown.or(Unknown), Unknown);
    }

    #[test]
    fn integers_and_floats_compare_exactly() {
        use Ordering::{Equal, Greater, Less};
        const LIMIT: i64 = 1 << 53;
        const TWO_TO_63: f64 = 9_223_372_036_854_775_808.0;
        for (integer, float, expected) in [
            (1, 1.0, Equal),
            (0, -0.0, Equal),
            (2, 2.5, Less),
            (3, 2.5, Greater),
            (-2, -2.5, Greater),
            (-3, -2.5, Less),
            (0, 5e-324, Less),
            (0, -5e-324, Greater),
            // Above 2^53, an f64 doesn't have every integer.
            (LIMIT, LIMIT as f64, Equal),
            (LIMIT + 1, LIMIT as f64, Greater),
            (LIMIT + 1, (LIMIT + 2) as f64, Less),
            (-LIMIT - 1, -LIMIT as f64, Less),
            (-LIMIT - 1, (-LIMIT - 2) as f64, Greater),
            // The edges of i64. The largest one rounds up to 2^63.
            (i64::MAX, TWO_TO_63, Less),
            (i64::MAX, TWO_TO_63.next_down(), Greater),
            (i64::MIN, -TWO_TO_63, Equal),
            (i64::MIN + 1, -TWO_TO_63, Greater),
            (i64::MIN, (-TWO_TO_63).next_down(), Greater),
            // Beyond i64.
            (i64::MAX, 1e300, Less),
            (i64::MIN, -1e300, Greater),
        ] {
            let sides = [RuntimeValue::Int(integer), RuntimeValue::Float(float)];
            let [left, right] = &sides;
            let case = format!("{integer} and {float:?}");
            assert_eq!(compare(left, right), Ok(Some(expected)), "{case}");
            assert_eq!(compare(right, left), Ok(Some(expected.reverse())), "{case}");
            let equal = Truth::from(expected == Equal);
            assert_eq!(equals(left, right), Ok(equal), "{case}");
            assert_eq!(equals(right, left), Ok(equal), "{case}");
            // Lists are compared item by item.
            let lists = sides.map(|side| RuntimeValue::List(vec![side]));
            assert_eq!(equals(&lists[0], &lists[1]), Ok(equal), "{case} in lists");
        }
    }

    /// Evaluate `left & right` and `left | right` on an empty process.
    fn connect(left: &Expr, right: &Expr) -> [EvalResult<Truth>; 2] {
        let mut document = minimal();
        document["schemas"] = json!([{"id": "t.P", "mro": ["t.P"], "fields": [
            {"name": "unset", "type": {"type": "bool"}, "required": false}]}]);
        document["elements"] = json!([{"id": "p", "name": "P", "description": "",
            "types": [PROCESS], "schema": "t.P", "props": {}, "component": null,
            "boundary": null, "controls": [], "assets": []}]);
        let model = validate(parse(&document.to_string()).unwrap()).unwrap();
        let element = model.element("p").unwrap();
        let object = Object {
            schema: &element.schema,
            props: &element.props,
        };
        let evaluator = Evaluator {
            model: &model,
            element,
        };
        let args = vec![left.clone(), right.clone()];
        let and = Expr::And { args: args.clone() };
        [and, Expr::Or { args }].map(|expr| evaluator.truth(&expr, object))
    }

    /// An expression with this truth value.
    fn side(truth: Truth) -> Expr {
        let value = match truth {
            Truth::True => true,
            Truth::False => false,
            Truth::Unknown => {
                return Expr::Prop {
                    schema: "t.P".into(),
                    name: "unset".into(),
                };
            }
        };
        Expr::Lit {
            value: Value::Bool { value },
        }
    }

    #[test]
    fn and_and_or_over_all_combinations() {
        use Truth::{False, True, Unknown};
        for (left, right, and, or) in [
            (True, True, True, True),
            (True, False, False, True),
            (True, Unknown, Unknown, True),
            (False, True, False, True),
            (False, False, False, False),
            (False, Unknown, False, Unknown),
            (Unknown, True, Unknown, True),
            (Unknown, False, False, Unknown),
            (Unknown, Unknown, Unknown, Unknown),
        ] {
            assert_eq!(
                connect(&side(left), &side(right)),
                [Ok(and), Ok(or)],
                "{left:?}, {right:?}"
            );
        }
    }

    #[test]
    fn the_right_side_is_only_evaluated_if_the_left_one_does_not_decide() {
        // Not a bool, so evaluating it is an error. Validation rejects it.
        let wrong = Expr::Lit {
            value: Value::Int { value: 1 },
        };
        let error = || Err("expected a bool, got int".to_owned());
        for (left, and, or) in [
            (Truth::True, error(), Ok(Truth::True)),
            (Truth::False, Ok(Truth::False), error()),
            (Truth::Unknown, error(), error()),
        ] {
            assert_eq!(connect(&side(left), &wrong), [and, or], "{left:?}");
        }
    }

    /// Evaluate `any` and `all` over assets with these values of a property.
    /// `None` is an asset without the property. Evaluating it is an error, and
    /// validation rejects it.
    fn quantify(items: &[Option<Truth>]) -> [EvalResult<Truth>; 2] {
        let mut document = minimal();
        document["schemas"] = json!([
            {"id": "t.P", "mro": ["t.P"], "fields": []},
            {"id": "t.Other", "mro": ["t.Other"], "fields": []},
            {"id": "t.A", "mro": ["t.A"], "fields": [
                {"name": "secret", "type": {"type": "bool"}, "required": false}]}]);
        let ids: Vec<String> = (0..items.len()).map(|index| format!("a{index}")).collect();
        document["assets"] = ids
            .iter()
            .zip(items)
            .map(|(id, item)| {
                let props = match item {
                    Some(Truth::True) => json!({"secret": {"type": "bool", "value": true}}),
                    Some(Truth::False) => json!({"secret": {"type": "bool", "value": false}}),
                    Some(Truth::Unknown) | None => json!({}),
                };
                let schema = if item.is_some() { "t.A" } else { "t.Other" };
                json!({"id": id, "name": "A", "description": "", "component": null,
                    "types": [ASSET], "schema": schema, "props": props})
            })
            .collect();
        document["elements"] = json!([{"id": "p", "name": "P", "description": "",
            "types": [ELEMENT, PROCESS], "schema": "t.P", "props": {}, "component": null,
            "boundary": null, "controls": [], "assets": ids}]);
        let model = validate(parse(&document.to_string()).unwrap()).unwrap();
        let element = model.element("p").unwrap();
        let evaluator = Evaluator {
            model: &model,
            element,
        };
        let object = Object {
            schema: &element.schema,
            props: &element.props,
        };
        let relation = Box::new(Expr::Rel {
            owner: ELEMENT.into(),
            name: "assets".into(),
        });
        let predicate = Box::new(Expr::Prop {
            schema: "t.A".into(),
            name: "secret".into(),
        });
        let any = Expr::Any {
            relation: relation.clone(),
            predicate: predicate.clone(),
        };
        let all = Expr::All {
            relation,
            predicate,
        };
        [any, all].map(|expr| evaluator.truth(&expr, object))
    }

    #[test]
    fn any_and_all_over_several_items() {
        use Truth::{False, True, Unknown};
        for (items, any, all) in [
            (vec![], False, True),
            (vec![True, True], True, True),
            (vec![False, False], False, False),
            (vec![False, True], True, False),
            (vec![True, False], True, False),
            (vec![Unknown, True], True, Unknown),
            (vec![Unknown, False], Unknown, False),
            (vec![Unknown, Unknown], Unknown, Unknown),
        ] {
            let given: Vec<_> = items.iter().copied().map(Some).collect();
            assert_eq!(quantify(&given), [Ok(any), Ok(all)], "{items:?}");
        }
    }

    #[test]
    fn any_and_all_stop_at_the_item_that_decides() {
        let error = || Err("property 'secret' of 't.A' is not part of 't.Other'".to_owned());
        for (first, any, all) in [
            (Truth::True, Ok(Truth::True), error()),
            (Truth::False, error(), Ok(Truth::False)),
            (Truth::Unknown, error(), error()),
        ] {
            assert_eq!(quantify(&[Some(first), None]), [any, all], "{first:?}");
        }
    }

    #[test]
    fn comparisons() {
        assert_eq!(
            equals(&RuntimeValue::Int(1), &RuntimeValue::Float(1.0)).unwrap(),
            Truth::True
        );
        assert_eq!(
            equals(&RuntimeValue::None, &RuntimeValue::Bool(true)).unwrap(),
            Truth::False
        );
        assert_eq!(
            equals(&RuntimeValue::Unknown, &RuntimeValue::Bool(true)).unwrap(),
            Truth::Unknown
        );
        assert!(equals(&RuntimeValue::Str("a".into()), &RuntimeValue::Bool(true)).is_err());
        assert_eq!(
            compare(
                &RuntimeValue::Enum("e".into(), 3),
                &RuntimeValue::Enum("e".into(), 2)
            )
            .unwrap(),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare(&RuntimeValue::Unknown, &RuntimeValue::Int(1)).unwrap(),
            None
        );
        assert!(
            compare(
                &RuntimeValue::Enum("a".into(), 1),
                &RuntimeValue::Enum("b".into(), 1)
            )
            .is_err()
        );
    }
}
