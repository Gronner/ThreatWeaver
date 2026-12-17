//! The rule engine.
//!
//! A rule's condition is evaluated in three-valued logic
//! ([ADR-0005](../docs/adr/0005-declarative-rules-without-python-callables.md)).
//! Anything that depends on an unset property is *unknown*. A rule produces a
//! threat unless its condition is *false*, so a missing value never hides a
//! threat.

use std::collections::BTreeMap;

use rayon::prelude::*;

use crate::ids::threat_id;
use crate::ir::{ElementDef, Expr, RefKind, RuleDef, Value};
use crate::model::{Derived, Model, Relation};
use crate::threat::{Category, Threat};

/// A truth value that may be unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tri {
    True,
    False,
    Unknown,
}

impl std::ops::Not for Tri {
    type Output = Self;

    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }
}

impl Tri {
    pub fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    pub fn or(self, other: Self) -> Self {
        !((!self).and(!other))
    }
}

impl From<bool> for Tri {
    fn from(value: bool) -> Self {
        if value { Self::True } else { Self::False }
    }
}

/// The result of evaluating a node.
#[derive(Debug, Clone, PartialEq)]
enum V {
    /// Depends on an unset property.
    Unknown,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    None,
    Ref(RefKind, String),
    /// The enum and the number of the variant.
    Enum(String, i64),
    List(Vec<V>),
}

impl V {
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

struct Eval<'a> {
    model: &'a Model,
    element: &'a ElementDef,
}

type Result<T> = std::result::Result<T, String>;

/// Evaluate all rules on all elements. Threats come out sorted by element ID
/// and rule ID, so the order doesn't depend on the order of the input or on
/// the number of threads.
pub fn run(model: &Model) -> std::result::Result<Vec<Threat>, Vec<String>> {
    let pairs: Vec<(&RuleDef, &ElementDef)> = model
        .ir
        .rules
        .iter()
        .flat_map(|rule| {
            model
                .ir
                .elements
                .iter()
                .filter(|e| e.types.contains(&rule.target))
                .map(move |e| (rule, e))
        })
        .collect();

    let results: Vec<Result<Option<Threat>>> = pairs
        .par_iter()
        .map(|(rule, element)| evaluate(model, rule, element))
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
    threats.sort_by(|a, b| (&a.element_id, &a.rule_id).cmp(&(&b.element_id, &b.rule_id)));
    Ok(threats)
}

fn evaluate(model: &Model, rule: &RuleDef, element: &ElementDef) -> Result<Option<Threat>> {
    let context = |why: String| format!("rule '{}' on '{}': {why}", rule.id, element.id);
    if !model.schemas.is_schema(&element.schema, &rule.schema) {
        return Err(context(format!(
            "the schema '{}' of the element is not a '{}'",
            element.schema, rule.schema
        )));
    }
    let matches = match &rule.when {
        None => Tri::True,
        Some(when) => {
            let eval = Eval { model, element };
            let object = Object {
                schema: &element.schema,
                props: &element.props,
            };
            eval.tri(when, object).map_err(context)?
        }
    };
    if matches == Tri::False {
        return Ok(None);
    }
    Ok(Some(Threat {
        id: threat_id(&rule.id, &element.id),
        rule_id: rule.id.clone(),
        element_id: element.id.clone(),
        category: match &rule.category {
            Some(Value::Enum { id, variant }) => Some(Category {
                enum_id: id.clone(),
                variant: variant.clone(),
            }),
            _ => None,
        },
        title: rule.title.clone(),
        description: rule.description.clone(),
        affected_assets: related_assets(element),
        references: rule.references.clone(),
        // Unknown means the data to decide is missing.
        undecided: matches == Tri::Unknown,
    }))
}

/// The assets a flow carries or a data store holds, sorted.
fn related_assets(element: &ElementDef) -> Vec<String> {
    let mut assets: Vec<String> = match (&element.flow, &element.store) {
        (Some(flow), _) => flow.data.clone(),
        (None, Some(store)) => store.data.clone(),
        (None, None) => Vec::new(),
    };
    assets.sort();
    assets.dedup();
    assets
}

impl Eval<'_> {
    fn tri(&self, expr: &Expr, object: Object<'_>) -> Result<Tri> {
        match self.value(expr, object)? {
            V::Unknown => Ok(Tri::Unknown),
            V::Bool(b) => Ok(b.into()),
            other => Err(format!("expected a bool, got {}", other.kind())),
        }
    }

    fn value(&self, expr: &Expr, object: Object<'_>) -> Result<V> {
        match expr {
            Expr::Lit { value } => self.to_v(value),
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
                    Some(value) => self.to_v(value),
                    None => Ok(V::Unknown),
                }
            }
            Expr::Derived { owner, name } => self.derived(owner, name),
            Expr::Rel { name, .. } => Err(format!("the relation '{name}' needs any or all")),
            Expr::Any {
                relation,
                predicate,
            } => self.quantify(relation, predicate, true),
            Expr::All {
                relation,
                predicate,
            } => self.quantify(relation, predicate, false),
            Expr::Eq { args } => {
                let (a, b) = self.pair(args, object)?;
                Ok(tri_value(equals(&a, &b)?))
            }
            Expr::Ne { args } => {
                let (a, b) = self.pair(args, object)?;
                Ok(tri_value(!equals(&a, &b)?))
            }
            Expr::Lt { args } => self.ordering(args, object, |o| o.is_lt()),
            Expr::Le { args } => self.ordering(args, object, |o| o.is_le()),
            Expr::Gt { args } => self.ordering(args, object, |o| o.is_gt()),
            Expr::Ge { args } => self.ordering(args, object, |o| o.is_ge()),
            Expr::In { args } => {
                let (needle, haystack) = self.pair(args, object)?;
                if haystack == V::Unknown {
                    return Ok(V::Unknown);
                }
                let V::List(items) = haystack else {
                    return Err(format!("'in' needs a list, got {}", haystack.kind()));
                };
                // Nothing is in an empty list, whatever the needle is.
                if items.is_empty() {
                    return Ok(V::Bool(false));
                }
                if needle == V::Unknown {
                    return Ok(V::Unknown);
                }
                let mut result = Tri::False;
                for item in &items {
                    result = result.or(equals(&needle, item)?);
                }
                Ok(tri_value(result))
            }
            Expr::IsSet { args } => match args.first() {
                Some(Expr::Prop { schema, name }) => Ok(V::Bool(
                    self.model.schemas.is_schema(object.schema, schema)
                        && self
                            .model
                            .schemas
                            .prop_value(object.schema, object.props, name)
                            .is_some(),
                )),
                _ => Err("is_set needs a property".into()),
            },
            Expr::Not { args } => Ok(tri_value(!self.tri(first(args)?, object)?)),
            Expr::And { args } => {
                let (a, b) = self.tri_pair(args, object)?;
                Ok(tri_value(a.and(b)))
            }
            Expr::Or { args } => {
                let (a, b) = self.tri_pair(args, object)?;
                Ok(tri_value(a.or(b)))
            }
        }
    }

    fn pair(&self, args: &[Expr], object: Object<'_>) -> Result<(V, V)> {
        match args {
            [a, b] => Ok((self.value(a, object)?, self.value(b, object)?)),
            _ => Err(format!("expected 2 arguments, got {}", args.len())),
        }
    }

    fn tri_pair(&self, args: &[Expr], object: Object<'_>) -> Result<(Tri, Tri)> {
        match args {
            [a, b] => Ok((self.tri(a, object)?, self.tri(b, object)?)),
            _ => Err(format!("expected 2 arguments, got {}", args.len())),
        }
    }

    fn ordering(
        &self,
        args: &[Expr],
        object: Object<'_>,
        test: impl Fn(std::cmp::Ordering) -> bool,
    ) -> Result<V> {
        let (a, b) = self.pair(args, object)?;
        Ok(match compare(&a, &b)? {
            None => V::Unknown,
            Some(ordering) => V::Bool(test(ordering)),
        })
    }

    fn to_v(&self, value: &Value) -> Result<V> {
        Ok(match value {
            Value::Bool { value } => V::Bool(*value),
            Value::Int { value } => V::Int(*value),
            Value::Float { value } => V::Float(*value),
            Value::Str { value } => V::Str(value.clone()),
            Value::None => V::None,
            Value::Ref { kind, value } => V::Ref(*kind, value.clone()),
            Value::Enum { id, variant } => {
                let number = self
                    .model
                    .schemas
                    .enum_number(id, variant)
                    .ok_or_else(|| format!("enum {id} has no variant '{variant}'"))?;
                V::Enum(id.clone(), number)
            }
            Value::List { items } => V::List(
                items
                    .iter()
                    .map(|item| self.to_v(item))
                    .collect::<Result<_>>()?,
            ),
        })
    }

    fn derived(&self, owner: &str, name: &str) -> Result<V> {
        let element = self.element;
        if !element.types.iter().any(|t| t == owner) {
            return Err(format!(
                "'{name}' of {owner} is not available on '{}'",
                element.id
            ));
        }
        match Derived::parse(owner, name) {
            Some(Derived::CrossesBoundary) => self
                .model
                .crosses_boundary(element)
                .map(V::Bool)
                .ok_or_else(|| format!("'{}' has no endpoints", element.id)),
            None => Err(format!("unknown derived value '{name}' of {owner}")),
        }
    }

    /// `any` (`true`) or `all` (`false`) over a relation of the target.
    fn quantify(&self, relation: &Expr, predicate: &Expr, any: bool) -> Result<V> {
        let Expr::Rel { owner, name } = relation else {
            return Err("any and all need a relation".into());
        };
        let element = self.element;
        if !element.types.iter().any(|t| t == owner) {
            return Err(format!(
                "'{name}' of {owner} is not available on '{}'",
                element.id
            ));
        }
        let ids = Relation::parse(owner, name)
            .ok_or_else(|| format!("unknown relation '{name}' of {owner}"))?
            .assets(element)
            .ok_or_else(|| format!("'{}' has no '{name}'", element.id))?;

        // `any` is an or over the items and `all` an and, so unknown items
        // only decide the result if nothing else does.
        let mut result = if any { Tri::False } else { Tri::True };
        for id in ids {
            let asset = self
                .model
                .asset(id)
                .ok_or_else(|| format!("unknown asset '{id}'"))?;
            let item = Object {
                schema: &asset.schema,
                props: &asset.props,
            };
            let value = self.tri(predicate, item)?;
            result = if any {
                result.or(value)
            } else {
                result.and(value)
            };
        }
        Ok(tri_value(result))
    }
}

fn first(args: &[Expr]) -> Result<&Expr> {
    match args {
        [only] => Ok(only),
        _ => Err(format!("expected 1 argument, got {}", args.len())),
    }
}

fn tri_value(tri: Tri) -> V {
    match tri {
        Tri::True => V::Bool(true),
        Tri::False => V::Bool(false),
        Tri::Unknown => V::Unknown,
    }
}

fn number(value: &V) -> Option<f64> {
    match value {
        #[allow(clippy::cast_precision_loss)]
        V::Int(i) => Some(*i as f64),
        V::Float(f) => Some(*f),
        _ => None,
    }
}

/// Equality. `none` is equal to `none` only.
fn equals(a: &V, b: &V) -> Result<Tri> {
    Ok(match (a, b) {
        (V::Unknown, _) | (_, V::Unknown) => Tri::Unknown,
        (V::None, V::None) => Tri::True,
        (V::None, _) | (_, V::None) => Tri::False,
        (V::Bool(a), V::Bool(b)) => (a == b).into(),
        (V::Int(a), V::Int(b)) => (a == b).into(),
        (V::Str(a), V::Str(b)) => (a == b).into(),
        (V::Ref(ka, a), V::Ref(kb, b)) => (ka == kb && a == b).into(),
        (V::Enum(ea, a), V::Enum(eb, b)) if ea == eb => (a == b).into(),
        (V::List(a), V::List(b)) => {
            if a.len() != b.len() {
                return Ok(Tri::False);
            }
            let mut result = Tri::True;
            for (x, y) in a.iter().zip(b) {
                result = result.and(equals(x, y)?);
            }
            result
        }
        (a, b) => match (number(a), number(b)) {
            (Some(a), Some(b)) => (a == b).into(),
            _ => return Err(format!("can't compare {} with {}", a.kind(), b.kind())),
        },
    })
}

/// Ordering. `None` if a side is unknown or `none`.
fn compare(a: &V, b: &V) -> Result<Option<std::cmp::Ordering>> {
    Ok(match (a, b) {
        (V::Unknown | V::None, _) | (_, V::Unknown | V::None) => None,
        (V::Int(a), V::Int(b)) => Some(a.cmp(b)),
        (V::Str(a), V::Str(b)) => Some(a.cmp(b)),
        (V::Enum(ea, a), V::Enum(eb, b)) if ea == eb => Some(a.cmp(b)),
        (a, b) => match (number(a), number(b)) {
            (Some(a), Some(b)) => a.partial_cmp(&b),
            _ => return Err(format!("can't order {} and {}", a.kind(), b.kind())),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_valued_logic() {
        use Tri::{False, True, Unknown};
        assert_eq!(False.and(Unknown), False);
        assert_eq!(Unknown.and(False), False);
        assert_eq!(True.and(Unknown), Unknown);
        assert_eq!(True.or(Unknown), True);
        assert_eq!(False.or(Unknown), Unknown);
        assert_eq!(!Unknown, Unknown);
        assert_eq!(Unknown.or(Unknown), Unknown);
    }

    #[test]
    fn comparisons() {
        assert_eq!(equals(&V::Int(1), &V::Float(1.0)).unwrap(), Tri::True);
        assert_eq!(equals(&V::None, &V::Bool(true)).unwrap(), Tri::False);
        assert_eq!(equals(&V::Unknown, &V::Bool(true)).unwrap(), Tri::Unknown);
        assert!(equals(&V::Str("a".into()), &V::Bool(true)).is_err());
        assert_eq!(
            compare(&V::Enum("e".into(), 3), &V::Enum("e".into(), 2)).unwrap(),
            Some(std::cmp::Ordering::Greater)
        );
        assert_eq!(compare(&V::Unknown, &V::Int(1)).unwrap(), None);
        assert!(compare(&V::Enum("a".into(), 1), &V::Enum("b".into(), 1)).is_err());
    }
}
