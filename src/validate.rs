//! Validation of the IR.
//!
//! Everything is collected, so the user sees all problems at once. Lowering in
//! Python already catches what needs Python objects (identity, duplicate
//! objects, wrong schema classes). This module checks what the core relies on:
//! ID syntax, references, schemas and the values against them, and the rules,
//! including the types of their conditions. Evaluation can therefore not fail
//! on the data. Its errors are a safety net.

use std::collections::BTreeMap;

use crate::ids::{is_full_id, is_rule_id};
use crate::ir::{ElementDef, Expr, FieldType, Ir, RefKind, RuleDef, Value};
use crate::model::{DATA_ASSET, DATA_STORE, Derived, FLOW, Model, Relation};
use crate::schema::kind;

/// Validate the IR and index it. Returns all problems if there are any.
pub fn validate(ir: Ir) -> Result<Model, Vec<String>> {
    let mut problems = Vec::new();
    let model = Model::index(ir, &mut problems);
    Checker {
        model: &model,
        problems: &mut problems,
    }
    .run();
    if problems.is_empty() {
        Ok(model)
    } else {
        Err(problems)
    }
}

/// `'id'` or `none`, for messages.
fn quoted(id: Option<&str>) -> String {
    id.map_or_else(|| "none".to_owned(), |id| format!("'{id}'"))
}

/// The static type of a condition node.
#[derive(Debug, Clone, PartialEq)]
enum Ty {
    Bool,
    Int,
    Float,
    Str,
    Enum(String),
    Ref(String),
    List(Box<Ty>),
    /// The literal `none`.
    None,
    /// Not known, e.g. the items of an empty list. Fits everything.
    Any,
}

impl Ty {
    fn of_field(ty: &FieldType) -> Self {
        match ty {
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

    /// Whether values of the types can be equal.
    fn fits(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Any, _) | (_, Self::Any) => true,
            (Self::List(a), Self::List(b)) => a.fits(b),
            (a, b) if a.is_number() && b.is_number() => true,
            (a, b) => a == b,
        }
    }

    /// Whether values of the types can be ordered.
    fn orders_with(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::None, _) | (_, Self::None) => false,
            (Self::Any, _) | (_, Self::Any) => true,
            (a, b) if a.is_number() && b.is_number() => true,
            (Self::Str, Self::Str) => true,
            (Self::Enum(a), Self::Enum(b)) => a == b,
            _ => false,
        }
    }
}

struct Checker<'a> {
    model: &'a Model,
    problems: &'a mut Vec<String>,
}

/// What a `prop` in a condition refers to.
struct Scope {
    /// The schema of the object, which the properties must belong to.
    schema: String,
    /// Whether the object is the element the rule targets. Only on the target
    /// are derived values available.
    target: bool,
}

impl Checker<'_> {
    fn run(&mut self) {
        let model = self.model;
        if model.ir.model.id.is_empty() {
            self.problems.push("the model has no ID".into());
        }
        self.enums();
        self.schemas();
        self.components();
        self.boundaries();
        self.assets();
        self.elements();
        self.rules();
    }

    fn enums(&mut self) {
        for def in &self.model.ir.enums {
            let mut names: Vec<&str> = Vec::new();
            for variant in &def.variants {
                if names.contains(&variant.name.as_str()) {
                    self.problems.push(format!(
                        "enum '{}': duplicate variant '{}'",
                        def.id, variant.name
                    ));
                }
                names.push(&variant.name);
            }
        }
    }

    fn schemas(&mut self) {
        let schemas = &self.model.schemas;
        for schema in &self.model.ir.schemas {
            if schema.mro.first() != Some(&schema.id) {
                self.problems.push(format!(
                    "schema '{}': the MRO must start with the schema itself",
                    schema.id
                ));
            }
            for (index, entry) in schema.mro.iter().enumerate() {
                if schemas.get(entry).is_none() {
                    self.problems
                        .push(format!("schema '{}': unknown base '{entry}'", schema.id));
                }
                if schema.mro[..index].contains(entry) {
                    self.problems.push(format!(
                        "schema '{}': '{entry}' is twice in the MRO",
                        schema.id
                    ));
                }
            }
            for field in &schema.fields {
                let where_ = format!("schema '{}', property '{}'", schema.id, field.name);
                self.field_type(&where_, &field.ty);
                if let Some(default) = &field.default
                    && let Err(why) = self.check_value(default, &field.ty)
                {
                    self.problems.push(format!("{where_}: default {why}"));
                }
            }
        }
    }

    fn field_type(&mut self, where_: &str, ty: &FieldType) {
        match ty {
            FieldType::Enum { id } if self.model.schemas.enum_variants(id).is_none() => {
                self.problems.push(format!("{where_}: unknown enum '{id}'"));
            }
            FieldType::List { item } | FieldType::Optional { item } => {
                self.field_type(where_, item);
            }
            _ => {}
        }
    }

    /// `Ok` if the value matches the type, else what is wrong.
    fn check_value(&self, value: &Value, ty: &FieldType) -> Result<(), String> {
        let model = self.model;
        model
            .schemas
            .check_value(value, ty, &|kind, id| match kind {
                RefKind::Element => model.element(id).map(|e| e.types.as_slice()),
                RefKind::Asset => model.asset(id).map(|a| a.types.as_slice()),
            })
    }

    fn props(&mut self, owner: &str, schema: &str, props: &BTreeMap<String, Value>) {
        for (name, value) in props {
            match self.model.schemas.field(schema, name) {
                None => self.problems.push(format!(
                    "{owner}: schema '{schema}' has no property '{name}'"
                )),
                Some(field) => {
                    if let Err(why) = self.check_value(value, &field.ty) {
                        self.problems
                            .push(format!("{owner}: property '{name}': {why}"));
                    }
                }
            }
        }
    }

    fn components(&mut self) {
        for component in &self.model.ir.components {
            let id = &component.id;
            if !is_full_id(id) {
                self.problems.push(format!(
                    "component '{id}': IDs consist of lowercase letters, digits and '-', \
                     joined by '/'"
                ));
            }
            let expected_parent = id.rsplit_once('/').map(|(parent, _)| parent);
            if component.parent.as_deref() != expected_parent {
                self.problems.push(format!(
                    "component '{id}': the parent is {}, but the ID says {}",
                    quoted(component.parent.as_deref()),
                    quoted(expected_parent)
                ));
            }
            if let Some(parent) = &component.parent
                && self.model.component(parent).is_none()
            {
                self.problems
                    .push(format!("component '{id}': unknown parent '{parent}'"));
            }
            for (port, target) in &component.ports {
                match self.model.element(target) {
                    None => self.problems.push(format!(
                        "component '{id}': port '{port}' exposes unknown element '{target}'"
                    )),
                    Some(element) if element.component.as_deref() != Some(id) => {
                        // Elements of nested components may be exposed, too.
                        let nested = element
                            .component
                            .as_deref()
                            .is_some_and(|c| c.starts_with(&format!("{id}/")));
                        if !nested {
                            self.problems.push(format!(
                                "component '{id}': port '{port}' exposes '{target}', which \
                                 isn't part of the component"
                            ));
                        }
                    }
                    Some(_) => {}
                }
            }
        }
    }

    fn boundaries(&mut self) {
        let model = self.model;
        for boundary in &model.ir.boundaries {
            if let Some(parent) = &boundary.parent
                && !model.has_boundary(parent)
            {
                self.problems.push(format!(
                    "boundary '{}': unknown parent '{parent}'",
                    boundary.id
                ));
            }
        }
        // One cycle check over all boundaries, reported once.
        let in_cycle = |start: &str| {
            let mut seen = vec![start];
            let mut current = model.boundary_parent(start);
            while let Some(next) = current {
                if seen.contains(&next) {
                    return true;
                }
                seen.push(next);
                current = model.boundary_parent(next);
            }
            false
        };
        if model.ir.boundaries.iter().any(|b| in_cycle(&b.id)) {
            self.problems
                .push("boundaries are nested in a cycle".into());
        }
    }

    fn assets(&mut self) {
        for asset in &self.model.ir.assets {
            let owner = format!("asset '{}'", asset.id);
            if asset.types.is_empty() {
                self.problems.push(format!("{owner}: no types"));
            }
            if self.model.schemas.get(&asset.schema).is_none() {
                self.problems
                    .push(format!("{owner}: unknown schema '{}'", asset.schema));
            } else {
                self.props(&owner, &asset.schema, &asset.props);
            }
        }
    }

    fn elements(&mut self) {
        for element in &self.model.ir.elements {
            let owner = format!("element '{}'", element.id);
            self.element_id(&owner, element);
            if let Some(boundary) = &element.boundary
                && !self.model.has_boundary(boundary)
            {
                self.problems
                    .push(format!("{owner}: unknown boundary '{boundary}'"));
            }
            if self.model.schemas.get(&element.schema).is_none() {
                self.problems
                    .push(format!("{owner}: unknown schema '{}'", element.schema));
            } else {
                self.props(&owner, &element.schema, &element.props);
            }
            self.flow(&owner, element);
            self.store(&owner, element);
        }
    }

    fn element_id(&mut self, owner: &str, element: &ElementDef) {
        let id = &element.id;
        if !is_full_id(id) {
            self.problems.push(format!(
                "{owner}: IDs consist of lowercase letters, digits and '-', joined by '/'"
            ));
        }
        let prefix = match &element.component {
            Some(component) => {
                if self.model.component(component).is_none() {
                    self.problems
                        .push(format!("{owner}: unknown component '{component}'"));
                }
                format!("{component}/")
            }
            None => String::new(),
        };
        let local = id.strip_prefix(&prefix);
        if local.is_none_or(|local| local.contains('/')) {
            self.problems.push(format!(
                "{owner}: the ID doesn't match its component {}",
                quoted(element.component.as_deref())
            ));
        }
    }

    fn flow(&mut self, owner: &str, element: &ElementDef) {
        let is_flow = element.types.iter().any(|t| t == FLOW);
        let Some(flow) = &element.flow else {
            if is_flow {
                self.problems
                    .push(format!("{owner}: a flow without endpoints"));
            }
            return;
        };
        if !is_flow {
            self.problems
                .push(format!("{owner}: has flow data, but isn't a flow"));
        }
        for (role, end) in [("source", &flow.source), ("destination", &flow.destination)] {
            match self.model.element(end) {
                None => self
                    .problems
                    .push(format!("{owner}: unknown {role} '{end}'")),
                Some(other) if other.flow.is_some() => self.problems.push(format!(
                    "{owner}: the {role} '{end}' is a flow, not a DFD element"
                )),
                Some(_) => {}
            }
        }
        for asset in &flow.data {
            if self.model.asset(asset).is_none() {
                self.problems
                    .push(format!("{owner}: carries unknown asset '{asset}'"));
            }
        }
        if let Some(pair) = &flow.pair {
            match self.model.element(pair).and_then(|p| p.flow.as_ref()) {
                None => self
                    .problems
                    .push(format!("{owner}: unknown paired flow '{pair}'")),
                Some(_) if *pair == element.id => self
                    .problems
                    .push(format!("{owner}: is paired with itself")),
                Some(other) if other.pair.as_deref() != Some(&element.id) => {
                    self.problems.push(format!(
                        "{owner}: is paired with '{pair}', which isn't paired back"
                    ));
                }
                Some(_) => {}
            }
        }
    }

    fn store(&mut self, owner: &str, element: &ElementDef) {
        let Some(store) = &element.store else {
            return;
        };
        if !element.types.iter().any(|t| t == DATA_STORE) {
            self.problems
                .push(format!("{owner}: has store data, but isn't a data store"));
        }
        for asset in &store.data {
            if self.model.asset(asset).is_none() {
                self.problems
                    .push(format!("{owner}: stores unknown asset '{asset}'"));
            }
        }
    }

    fn rules(&mut self) {
        for rule in &self.model.ir.rules {
            let owner = format!("rule '{}'", rule.id);
            if !is_rule_id(&rule.id) {
                self.problems.push(format!(
                    "{owner}: IDs consist of letters, digits, '.', '_' and '-'"
                ));
            }
            self.rule(&owner, rule);
        }
    }

    fn rule(&mut self, owner: &str, rule: &RuleDef) {
        if self.model.schemas.get(&rule.schema).is_none() {
            self.problems
                .push(format!("{owner}: unknown schema '{}'", rule.schema));
        }
        match &rule.category {
            None => {}
            Some(Value::Enum { id, variant }) => {
                if self.model.schemas.enum_number(id, variant).is_none() {
                    self.problems.push(format!(
                        "{owner}: the category {id}.{variant} doesn't exist"
                    ));
                }
            }
            Some(other) => self.problems.push(format!(
                "{owner}: the category must be an enum value, got {}",
                kind(other)
            )),
        }
        if let Some(when) = &rule.when {
            let scope = Scope {
                schema: rule.schema.clone(),
                target: true,
            };
            let ty = self.expr(owner, when, &scope);
            if !matches!(ty, Ty::Bool | Ty::Any) {
                self.problems.push(format!(
                    "{owner}: the condition must be a bool, got {}",
                    ty.describe()
                ));
            }
        }
        self.rule_on_elements(owner, rule);
    }

    /// Check the rule against the elements it applies to, so evaluation can't
    /// fail on them. Each problem is reported once per rule, with the first
    /// element that has it.
    fn rule_on_elements(&mut self, owner: &str, rule: &RuleDef) {
        let model = self.model;
        let matching: Vec<&ElementDef> = model
            .ir
            .elements
            .iter()
            .filter(|e| e.types.contains(&rule.target))
            .collect();
        // An unknown schema of the rule is reported already.
        let wrong_schema: Vec<&&ElementDef> = matching
            .iter()
            .filter(|e| {
                model.schemas.get(&rule.schema).is_some()
                    && !model.schemas.is_schema(&e.schema, &rule.schema)
            })
            .collect();
        if let Some(first) = wrong_schema.first() {
            let more = match wrong_schema.len() {
                1 => String::new(),
                n => format!(" (and {} more)", n - 1),
            };
            self.problems.push(format!(
                "{owner}: the schema '{}' of '{}' doesn't derive from '{}'{more}",
                first.schema, first.id, rule.schema
            ));
        }
        let mut owners = Vec::new();
        if let Some(when) = &rule.when {
            target_owners(when, &mut owners);
        }
        for of in owners {
            if let Some(element) = matching.iter().find(|e| !e.types.iter().any(|t| t == of)) {
                self.problems.push(format!(
                    "{owner}: a value of {of} is used, but '{}' is not a {of}",
                    element.id
                ));
            }
        }
    }

    /// Check a condition node and return its type. A node with problems is
    /// `Any`, so one mistake isn't reported again by its parents.
    fn expr(&mut self, owner: &str, expr: &Expr, scope: &Scope) -> Ty {
        match expr {
            Expr::Lit { value } => self.literal(owner, value),
            Expr::Prop { schema, name } => self.prop(owner, schema, name, scope),
            Expr::Rel { owner: of, name } => {
                self.problems.push(format!(
                    "{owner}: the relation '{name}' of {of} can only be used with any or all"
                ));
                Ty::Any
            }
            Expr::Derived { owner: of, name } => {
                if !scope.target {
                    self.problems.push(format!(
                        "{owner}: the derived value '{name}' of {of} is only available on \
                         the target"
                    ));
                    return Ty::Any;
                }
                match Derived::parse(of, name) {
                    Some(Derived::CrossesBoundary) => Ty::Bool,
                    None => {
                        self.problems
                            .push(format!("{owner}: unknown derived value '{name}' of {of}"));
                        Ty::Any
                    }
                }
            }
            Expr::Any {
                relation,
                predicate,
            }
            | Expr::All {
                relation,
                predicate,
            } => {
                let item_schema = self.relation(owner, expr, relation, scope);
                let inner = Scope {
                    schema: item_schema.unwrap_or(DATA_ASSET).to_owned(),
                    target: false,
                };
                let ty = self.expr(owner, predicate, &inner);
                self.expect_bool(owner, expr.op_name(), &ty);
                Ty::Bool
            }
            Expr::Eq { args } | Expr::Ne { args } => {
                if let Some([a, b]) = self.args(owner, expr, args, scope)
                    && !(a.fits(&b) || a == Ty::None || b == Ty::None)
                {
                    self.problems.push(format!(
                        "{owner}: can't compare {} with {}",
                        a.describe(),
                        b.describe()
                    ));
                }
                Ty::Bool
            }
            Expr::Lt { args } | Expr::Le { args } | Expr::Gt { args } | Expr::Ge { args } => {
                if let Some([a, b]) = self.args(owner, expr, args, scope)
                    && !a.orders_with(&b)
                {
                    self.problems.push(format!(
                        "{owner}: can't order {} and {}",
                        a.describe(),
                        b.describe()
                    ));
                }
                Ty::Bool
            }
            Expr::In { args } => {
                if let Some([needle, haystack]) = self.args(owner, expr, args, scope) {
                    match haystack {
                        Ty::List(item) => {
                            if !(needle.fits(&item) || needle == Ty::None) {
                                self.problems.push(format!(
                                    "{owner}: can't look for {} in a list of {}",
                                    needle.describe(),
                                    item.describe()
                                ));
                            }
                        }
                        Ty::Any => {}
                        other => self.problems.push(format!(
                            "{owner}: 'in' needs a list, got {}",
                            other.describe()
                        )),
                    }
                }
                Ty::Bool
            }
            Expr::And { args } | Expr::Or { args } | Expr::Not { args } => {
                let wanted = if matches!(expr, Expr::Not { .. }) {
                    1
                } else {
                    2
                };
                self.arity(owner, expr, args.len(), wanted);
                for arg in args {
                    let ty = self.expr(owner, arg, scope);
                    self.expect_bool(owner, expr.op_name(), &ty);
                }
                Ty::Bool
            }
            Expr::IsSet { args } => {
                self.arity(owner, expr, args.len(), 1);
                for arg in args {
                    if !matches!(arg, Expr::Prop { .. }) {
                        self.problems
                            .push(format!("{owner}: is_set needs a property"));
                    }
                    self.expr(owner, arg, scope);
                }
                Ty::Bool
            }
        }
    }

    /// The schema of the items of the relation of an `any` or `all`.
    fn relation(
        &mut self,
        owner: &str,
        quantifier: &Expr,
        relation: &Expr,
        scope: &Scope,
    ) -> Option<&'static str> {
        match relation {
            Expr::Rel { owner: of, name } if scope.target => {
                let found = Relation::parse(of, name);
                if found.is_none() {
                    self.problems
                        .push(format!("{owner}: unknown relation '{name}' of {of}"));
                }
                found.map(Relation::item_schema)
            }
            Expr::Rel { .. } => {
                self.problems
                    .push(format!("{owner}: relations can't be nested"));
                None
            }
            _ => {
                self.problems.push(format!(
                    "{owner}: '{}' needs a relation",
                    quantifier.op_name()
                ));
                None
            }
        }
    }

    fn prop(&mut self, owner: &str, schema: &str, name: &str, scope: &Scope) -> Ty {
        let schemas = &self.model.schemas;
        let Some(field) = schemas.field(schema, name) else {
            self.problems.push(format!(
                "{owner}: schema '{schema}' has no property '{name}'"
            ));
            return Ty::Any;
        };
        if !schemas.is_schema(&scope.schema, schema) {
            self.problems.push(format!(
                "{owner}: the property '{name}' of '{schema}' is not available on '{}'",
                scope.schema
            ));
        }
        Ty::of_field(&field.ty)
    }

    fn literal(&mut self, owner: &str, value: &Value) -> Ty {
        match value {
            Value::Bool { .. } => Ty::Bool,
            Value::Int { .. } => Ty::Int,
            Value::Float { .. } => Ty::Float,
            Value::Str { .. } => Ty::Str,
            Value::None => Ty::None,
            Value::Ref { .. } => {
                self.problems
                    .push(format!("{owner}: references can't be used in conditions"));
                Ty::Any
            }
            Value::Enum { id, variant } => {
                if self.model.schemas.enum_number(id, variant).is_none() {
                    self.problems.push(format!(
                        "{owner}: the enum value {id}.{variant} doesn't exist"
                    ));
                }
                Ty::Enum(id.clone())
            }
            Value::List { items } => {
                let mut item = Ty::Any;
                for value in items {
                    let ty = self.literal(owner, value);
                    // `none` fits every item type, so it doesn't decide it.
                    if ty == Ty::None {
                        continue;
                    }
                    if item == Ty::Any {
                        item = ty;
                    } else if !item.fits(&ty) {
                        self.problems.push(format!(
                            "{owner}: a list mixes {} and {}",
                            item.describe(),
                            ty.describe()
                        ));
                    }
                }
                Ty::List(Box::new(item))
            }
        }
    }

    fn arity(&mut self, owner: &str, expr: &Expr, got: usize, wanted: usize) {
        if got != wanted {
            self.problems.push(format!(
                "{owner}: '{}' takes {wanted} arguments, got {got}",
                expr.op_name()
            ));
        }
    }

    /// The types of the two arguments of a binary operation. `None` if the
    /// number of arguments is wrong.
    fn args(&mut self, owner: &str, expr: &Expr, args: &[Expr], scope: &Scope) -> Option<[Ty; 2]> {
        let types: Vec<Ty> = args.iter().map(|a| self.expr(owner, a, scope)).collect();
        self.arity(owner, expr, args.len(), 2);
        types.try_into().ok()
    }

    fn expect_bool(&mut self, owner: &str, op: &str, ty: &Ty) {
        if !matches!(ty, Ty::Bool | Ty::Any) {
            self.problems.push(format!(
                "{owner}: '{op}' needs a bool, got {}",
                ty.describe()
            ));
        }
    }
}

/// The types whose relations or derived values a condition uses on the
/// target, each once.
fn target_owners<'a>(expr: &'a Expr, out: &mut Vec<&'a str>) {
    let mut add = |owner: &'a str| {
        if !out.contains(&owner) {
            out.push(owner);
        }
    };
    match expr {
        Expr::Derived { owner, .. } => add(owner),
        Expr::Any { relation, .. } | Expr::All { relation, .. } => {
            if let Expr::Rel { owner, .. } = &**relation {
                add(owner);
            }
        }
        Expr::Eq { args }
        | Expr::Ne { args }
        | Expr::Lt { args }
        | Expr::Le { args }
        | Expr::Gt { args }
        | Expr::Ge { args }
        | Expr::In { args }
        | Expr::IsSet { args }
        | Expr::Not { args }
        | Expr::And { args }
        | Expr::Or { args } => {
            for arg in args {
                target_owners(arg, out);
            }
        }
        Expr::Lit { .. } | Expr::Prop { .. } | Expr::Rel { .. } => {}
    }
}
