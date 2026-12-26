//! The type checker for rule conditions (chapter 8.4).
//!
//! It gives every node of a condition a static type and reports the operations
//! that don't fit, so evaluating a condition can't fail on its types.

use super::Checker;
use crate::ir::{Expr, FieldType, Value};
use crate::model::{ASSET, Derived, FLOW, FLOW_PROPS, PAIR, Relation};

/// The static type of a condition node.
#[derive(Debug, Clone, PartialEq)]
enum ConditionType {
    Bool,
    Int,
    Float,
    Str,
    Enum(String),
    Ref(String),
    List(Box<ConditionType>),
    /// The literal `none`.
    None,
    /// Not known, e.g. the items of an empty list. Fits everything.
    Any,
}

impl ConditionType {
    /// The type of a property in a condition.
    fn of_field(declared: &FieldType) -> Self {
        match declared {
            FieldType::Bool => Self::Bool,
            FieldType::Int => Self::Int,
            FieldType::Float => Self::Float,
            FieldType::Str => Self::Str,
            FieldType::Enum { id } => Self::Enum(id.clone()),
            FieldType::List { item } => Self::List(Box::new(Self::of_field(item))),
            // An optional value is compared like the value. `none` fits
            // every type in comparisons for equality.
            FieldType::Optional { item } => Self::of_field(item),
            FieldType::Ref { target } => Self::Ref(target.clone()),
        }
    }

    /// The type, for messages.
    fn describe(&self) -> String {
        match self {
            Self::Bool => "bool".into(),
            Self::Int => "int".into(),
            Self::Float => "float".into(),
            Self::Str => "str".into(),
            Self::Enum(id) => format!("enum {id}"),
            Self::Ref(target) => format!("ref to {target}"),
            Self::List(item) => format!("list of {}", item.describe()),
            Self::None => "none".into(),
            Self::Any => "a value".into(),
        }
    }

    fn is_number(&self) -> bool {
        matches!(self, Self::Int | Self::Float)
    }

    /// The type of the items of a list that has items of both types, or `None`
    /// if they don't fit. What one type leaves open, the other one decides, at
    /// every depth: a list of `[]` and `[1]` holds lists of int. Of two number
    /// types, the first one stays.
    fn merge(&self, other: &Self) -> Option<Self> {
        match (self, other) {
            (Self::Any, known) | (known, Self::Any) => Some(known.clone()),
            (Self::List(left_item), Self::List(right_item)) => left_item
                .merge(right_item)
                .map(|item| Self::List(Box::new(item))),
            (left, right) => left.fits(right).then(|| left.clone()),
        }
    }

    /// Whether values of the types can be equal.
    fn fits(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Any, _) | (_, Self::Any) => true,
            (Self::List(left_item), Self::List(right_item)) => left_item.fits(right_item),
            (left, right) if left.is_number() && right.is_number() => true,
            (left, right) => left == right,
        }
    }

    /// Whether values of the types can be ordered.
    fn orders_with(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::None, _) | (_, Self::None) => false,
            (Self::Any, _) | (_, Self::Any) => true,
            (left, right) if left.is_number() && right.is_number() => true,
            (Self::Str, Self::Str) => true,
            (Self::Enum(left_id), Self::Enum(right_id)) => left_id == right_id,
            _ => false,
        }
    }
}

/// What a `prop` in a condition refers to.
struct Scope {
    /// The schema of the object, which the properties must belong to.
    schema: String,
    /// Whether the object is the element the rule targets. Only on the target
    /// are derived values available.
    target: bool,
    /// Whether the object is the counterpart of the target, inside the
    /// predicate of `pair`. A `pair` can't be nested there.
    in_pair: bool,
}

/// The problem of a `pair` inside a `pair`.
const NESTED_PAIR: &str =
    "'pair' can't be nested, the counterpart of the counterpart is the flow itself";

impl Checker<'_> {
    /// Check the condition of a rule on elements with the given schema.
    pub(super) fn condition(&mut self, subject: &str, when: &Expr, schema: &str) {
        let scope = Scope {
            schema: schema.to_owned(),
            target: true,
            in_pair: false,
        };
        let condition_type = self.expr(subject, when, &scope);
        if !matches!(condition_type, ConditionType::Bool | ConditionType::Any) {
            self.problems.push(format!(
                "{subject}: the condition must be a bool, got {}",
                condition_type.describe()
            ));
        }
    }

    /// Check a condition node and return its type. A node with problems is
    /// `Any`, so one mistake isn't reported again by its parents.
    fn expr(&mut self, subject: &str, expr: &Expr, scope: &Scope) -> ConditionType {
        match expr {
            Expr::Lit { value } => self.literal(subject, value),
            Expr::Prop { schema, name } => self.prop(subject, schema, name, scope),
            Expr::Rel { owner, name } => self.bare_relation(subject, owner, name),
            Expr::OfType { .. } => {
                self.problems.push(format!(
                    "{subject}: 'of_type' can only be used with any or all"
                ));
                ConditionType::Any
            }
            Expr::Pair { owner, predicate } => self.pair(subject, expr, owner, predicate, scope),
            Expr::Derived { owner, name } => self.derived(subject, owner, name, scope),
            Expr::Any {
                relation,
                predicate,
            }
            | Expr::All {
                relation,
                predicate,
            } => self.quantifier(subject, expr, relation, predicate, scope),
            Expr::Eq { args } | Expr::Ne { args } => self.equality(subject, expr, args, scope),
            Expr::Lt { args } | Expr::Le { args } | Expr::Gt { args } | Expr::Ge { args } => {
                self.order(subject, expr, args, scope)
            }
            Expr::In { args } => self.membership(subject, expr, args, scope),
            Expr::And { args } | Expr::Or { args } => self.logic(subject, expr, args, 2, scope),
            Expr::Not { args } => self.logic(subject, expr, args, 1, scope),
            Expr::IsSet { args } => self.is_set(subject, expr, args, scope),
        }
    }

    /// A relation on its own, outside of the operations that take one.
    fn bare_relation(&mut self, subject: &str, owner_type: &str, name: &str) -> ConditionType {
        let used_with = if owner_type == FLOW && name == PAIR {
            "where or is_set"
        } else {
            "any or all"
        };
        self.problems.push(format!(
            "{subject}: the relation '{name}' of {owner_type} can only be used with {used_with}"
        ));
        ConditionType::Any
    }

    /// The predicate of `Flow.pair.where(...)`, checked against the flow
    /// properties.
    fn pair(
        &mut self,
        subject: &str,
        expr: &Expr,
        owner_type: &str,
        predicate: &Expr,
        scope: &Scope,
    ) -> ConditionType {
        if !scope.target {
            self.problems.push(format!(
                "{subject}: 'pair' of {owner_type} is only available on the target"
            ));
            return ConditionType::Any;
        }
        if scope.in_pair {
            self.problems.push(format!("{subject}: {NESTED_PAIR}"));
            return ConditionType::Bool;
        }
        if owner_type != FLOW {
            self.problems.push(format!(
                "{subject}: unknown relation '{PAIR}' of {owner_type}"
            ));
            return ConditionType::Any;
        }
        let inner = Scope {
            schema: FLOW_PROPS.to_owned(),
            target: true,
            in_pair: true,
        };
        let predicate_type = self.expr(subject, predicate, &inner);
        self.expect_bool(subject, expr.op_name(), &predicate_type);
        ConditionType::Bool
    }

    /// A value that the core derives, only for the target.
    fn derived(
        &mut self,
        subject: &str,
        owner_type: &str,
        name: &str,
        scope: &Scope,
    ) -> ConditionType {
        if !scope.target {
            self.problems.push(format!(
                "{subject}: the derived value '{name}' of {owner_type} is only available on \
                 the target"
            ));
            return ConditionType::Any;
        }
        match Derived::parse(owner_type, name) {
            Some(Derived::CrossesBoundary) => ConditionType::Bool,
            None => {
                self.problems.push(format!(
                    "{subject}: unknown derived value '{name}' of {owner_type}"
                ));
                ConditionType::Any
            }
        }
    }

    /// `any` and `all`.
    fn quantifier(
        &mut self,
        subject: &str,
        expr: &Expr,
        relation: &Expr,
        predicate: &Expr,
        scope: &Scope,
    ) -> ConditionType {
        let item_schema = self.relation(subject, expr, relation, scope);
        let inner = Scope {
            schema: item_schema.unwrap_or_else(|| ASSET.to_owned()),
            target: false,
            in_pair: false,
        };
        let predicate_type = self.expr(subject, predicate, &inner);
        self.expect_bool(subject, expr.op_name(), &predicate_type);
        ConditionType::Bool
    }

    /// `==` and `!=`.
    fn equality(
        &mut self,
        subject: &str,
        expr: &Expr,
        args: &[Expr],
        scope: &Scope,
    ) -> ConditionType {
        if let Some([left, right]) = self.args(subject, expr, args, scope)
            && !(left.fits(&right) || left == ConditionType::None || right == ConditionType::None)
        {
            self.problems.push(format!(
                "{subject}: can't compare {} with {}",
                left.describe(),
                right.describe()
            ));
        }
        ConditionType::Bool
    }

    /// `<`, `<=`, `>` and `>=`.
    fn order(&mut self, subject: &str, expr: &Expr, args: &[Expr], scope: &Scope) -> ConditionType {
        if let Some([left, right]) = self.args(subject, expr, args, scope)
            && !left.orders_with(&right)
        {
            self.problems.push(format!(
                "{subject}: can't order {} and {}",
                left.describe(),
                right.describe()
            ));
        }
        ConditionType::Bool
    }

    /// `in`.
    fn membership(
        &mut self,
        subject: &str,
        expr: &Expr,
        args: &[Expr],
        scope: &Scope,
    ) -> ConditionType {
        if let Some([needle, haystack]) = self.args(subject, expr, args, scope) {
            match haystack {
                ConditionType::List(item) => {
                    if !(needle.fits(&item) || needle == ConditionType::None) {
                        self.problems.push(format!(
                            "{subject}: can't look for {} in a list of {}",
                            needle.describe(),
                            item.describe()
                        ));
                    }
                }
                ConditionType::Any => {}
                other => self.problems.push(format!(
                    "{subject}: 'in' needs a list, got {}",
                    other.describe()
                )),
            }
        }
        ConditionType::Bool
    }

    /// `and`, `or` and `not`, which take `wanted` bools.
    fn logic(
        &mut self,
        subject: &str,
        expr: &Expr,
        args: &[Expr],
        wanted: usize,
        scope: &Scope,
    ) -> ConditionType {
        self.arity(subject, expr, args.len(), wanted);
        for argument in args {
            let argument_type = self.expr(subject, argument, scope);
            self.expect_bool(subject, expr.op_name(), &argument_type);
        }
        ConditionType::Bool
    }

    /// `is_set` of a property or of the pair of a flow.
    fn is_set(
        &mut self,
        subject: &str,
        expr: &Expr,
        args: &[Expr],
        scope: &Scope,
    ) -> ConditionType {
        self.arity(subject, expr, args.len(), 1);
        for arg in args {
            match arg {
                Expr::Prop { .. } => {
                    self.expr(subject, arg, scope);
                }
                Expr::Rel { owner, name } if owner == FLOW && name == PAIR => {
                    if !scope.target {
                        self.problems.push(format!(
                            "{subject}: 'pair' of {owner} is only available on the target"
                        ));
                    } else if scope.in_pair {
                        self.problems.push(format!("{subject}: {NESTED_PAIR}"));
                    }
                }
                Expr::Rel { .. } => self.problems.push(format!(
                    "{subject}: is_set needs a property or the pair of a flow"
                )),
                _ => {
                    self.problems.push(format!(
                        "{subject}: is_set needs a property or the pair of a flow"
                    ));
                    self.expr(subject, arg, scope);
                }
            }
        }
        ConditionType::Bool
    }

    /// The schema of the items of the relation of an `any` or `all`.
    fn relation(
        &mut self,
        subject: &str,
        quantifier: &Expr,
        relation: &Expr,
        scope: &Scope,
    ) -> Option<String> {
        match relation {
            Expr::OfType {
                relation: inner,
                schema,
            } => {
                // The inner relation is checked first, and it names the
                // operation if it isn't a relation.
                let inner_schema = self.relation(subject, relation, inner, scope);
                let schemas = &self.model.schemas;
                if schemas.get(schema).is_none() {
                    self.problems
                        .push(format!("{subject}: of_type: unknown schema '{schema}'"));
                    return inner_schema;
                }
                if !schemas.is_schema(schema, ASSET) {
                    self.problems.push(format!(
                        "{subject}: of_type: '{schema}' is not an asset schema"
                    ));
                    return inner_schema;
                }
                Some(schema.clone())
            }
            Expr::Rel {
                owner: owner_type,
                name,
            } if scope.target => {
                let found = Relation::parse(owner_type, name);
                if found.is_none() {
                    self.problems.push(format!(
                        "{subject}: unknown relation '{name}' of {owner_type}"
                    ));
                }
                found.map(|relation| relation.item_schema().to_owned())
            }
            Expr::Rel { .. } => {
                self.problems
                    .push(format!("{subject}: relations can't be nested"));
                None
            }
            _ => {
                self.problems.push(format!(
                    "{subject}: '{}' needs a relation",
                    quantifier.op_name()
                ));
                None
            }
        }
    }

    /// A property, which the schema of the current object has to have.
    fn prop(&mut self, subject: &str, schema: &str, name: &str, scope: &Scope) -> ConditionType {
        let schemas = &self.model.schemas;
        let Some(field) = schemas.field(schema, name) else {
            self.problems.push(format!(
                "{subject}: schema '{schema}' has no property '{name}'"
            ));
            return ConditionType::Any;
        };
        if !schemas.is_schema(&scope.schema, schema) {
            self.problems.push(format!(
                "{subject}: the property '{name}' of '{schema}' is not available on '{}'",
                scope.schema
            ));
        }
        ConditionType::of_field(&field.field_type)
    }

    /// A value that is written in the condition.
    fn literal(&mut self, subject: &str, value: &Value) -> ConditionType {
        match value {
            Value::Bool { .. } => ConditionType::Bool,
            Value::Int { .. } => ConditionType::Int,
            Value::Float { .. } => ConditionType::Float,
            Value::Str { .. } => ConditionType::Str,
            Value::None => ConditionType::None,
            Value::Ref { .. } => {
                self.problems
                    .push(format!("{subject}: references can't be used in conditions"));
                ConditionType::Any
            }
            Value::Enum { id, variant } => {
                if self.model.schemas.enum_number(id, variant).is_none() {
                    self.problems.push(format!(
                        "{subject}: the enum value {id}.{variant} doesn't exist"
                    ));
                }
                ConditionType::Enum(id.clone())
            }
            Value::List { items } => {
                let mut item_type = ConditionType::Any;
                for value in items {
                    let value_type = self.literal(subject, value);
                    // `none` fits every item type, so it doesn't decide it.
                    if value_type == ConditionType::None {
                        continue;
                    }
                    match item_type.merge(&value_type) {
                        Some(merged) => item_type = merged,
                        None => self.problems.push(format!(
                            "{subject}: a list mixes {} and {}",
                            item_type.describe(),
                            value_type.describe()
                        )),
                    }
                }
                ConditionType::List(Box::new(item_type))
            }
        }
    }

    /// The number of arguments of an operation.
    fn arity(&mut self, subject: &str, expr: &Expr, got: usize, wanted: usize) {
        if got != wanted {
            self.problems.push(format!(
                "{subject}: '{}' takes {wanted} arguments, got {got}",
                expr.op_name()
            ));
        }
    }

    /// The types of the two arguments of a binary operation. `None` if the
    /// number of arguments is wrong.
    fn args(
        &mut self,
        subject: &str,
        expr: &Expr,
        args: &[Expr],
        scope: &Scope,
    ) -> Option<[ConditionType; 2]> {
        let types: Vec<ConditionType> = args
            .iter()
            .map(|argument| self.expr(subject, argument, scope))
            .collect();
        self.arity(subject, expr, args.len(), 2);
        types.try_into().ok()
    }

    fn expect_bool(&mut self, subject: &str, operation: &str, found: &ConditionType) {
        if !matches!(found, ConditionType::Bool | ConditionType::Any) {
            self.problems.push(format!(
                "{subject}: '{operation}' needs a bool, got {}",
                found.describe()
            ));
        }
    }
}

/// The types whose relations or derived values a condition uses on the
/// target, each once.
pub(super) fn target_owner_types<'a>(expr: &'a Expr, found: &mut Vec<&'a str>) {
    fn add<'a>(found: &mut Vec<&'a str>, owner: &'a str) {
        if !found.contains(&owner) {
            found.push(owner);
        }
    }
    match expr {
        Expr::Derived { owner, .. } => add(found, owner),
        Expr::Pair { owner, predicate } => {
            if owner == FLOW {
                add(found, owner);
            }
            // Inside, the derived values and relations are the counterpart's.
            target_owner_types(predicate, found);
        }
        Expr::Any { relation, .. } | Expr::All { relation, .. } => {
            // `of_type` keeps the owner of the relation inside.
            let mut inner = &**relation;
            while let Expr::OfType { relation, .. } = inner {
                inner = relation;
            }
            if let Expr::Rel { owner, .. } = inner {
                add(found, owner);
            }
        }
        Expr::Eq { args }
        | Expr::Ne { args }
        | Expr::Lt { args }
        | Expr::Le { args }
        | Expr::Gt { args }
        | Expr::Ge { args }
        | Expr::In { args }
        | Expr::Not { args }
        | Expr::And { args }
        | Expr::Or { args } => {
            for argument in args {
                target_owner_types(argument, found);
            }
        }
        // `is_set` over the pair of a flow needs a flow, like `pair` does.
        Expr::IsSet { args } => {
            for argument in args {
                match argument {
                    Expr::Rel { owner, name } if owner == FLOW && name == PAIR => add(found, owner),
                    other => target_owner_types(other, found),
                }
            }
        }
        Expr::Lit { .. } | Expr::Prop { .. } | Expr::Rel { .. } | Expr::OfType { .. } => {}
    }
}
