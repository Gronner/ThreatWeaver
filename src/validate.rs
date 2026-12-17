//! Validation of the IR.
//!
//! Everything is collected, so the user sees all problems at once. Lowering in
//! Python already catches what needs Python objects (identity, duplicate
//! objects, wrong schema classes). This module checks what the core relies on:
//! ID syntax, references, schemas and the values against them, and the rules.

use std::collections::BTreeMap;

use crate::ir::{ElementDef, Expr, FieldType, Ir, RuleDef, Value};
use crate::model::{DATA_STORE, DERIVED, FLOW, Model, RELATIONS};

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

/// `[a-z0-9][a-z0-9-]*`
fn valid_local_id(id: &str) -> bool {
    let mut chars = id.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// `[A-Za-z0-9][A-Za-z0-9._-]*`
fn valid_rule_id(id: &str) -> bool {
    let mut chars = id.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn kind(value: &Value) -> &'static str {
    match value {
        Value::Bool { .. } => "bool",
        Value::Int { .. } => "int",
        Value::Float { .. } => "float",
        Value::Str { .. } => "str",
        Value::None => "none",
        Value::Ref { .. } => "ref",
        Value::Enum { .. } => "enum",
        Value::List { .. } => "list",
    }
}

fn describe(ty: &FieldType) -> String {
    match ty {
        FieldType::Bool => "bool".into(),
        FieldType::Int => "int".into(),
        FieldType::Float => "float".into(),
        FieldType::Str => "str".into(),
        FieldType::Enum { id } => format!("enum {id}"),
        FieldType::List { item } => format!("list of {}", describe(item)),
        FieldType::Optional { item } => format!("optional {}", describe(item)),
        FieldType::Ref { target } => format!("ref to {target}"),
    }
}

struct Checker<'a> {
    model: &'a Model,
    problems: &'a mut Vec<String>,
}

/// What a `prop` in a condition refers to.
#[derive(Clone, Copy)]
enum Scope {
    /// The element the rule targets.
    Target,
    /// An item of a relation inside `any` and `all`.
    Item,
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
        for schema in &self.model.ir.schemas {
            for base in &schema.bases {
                if self.model.schema(base).is_none() {
                    self.problems
                        .push(format!("schema '{}': unknown base '{base}'", schema.id));
                }
                if self.model.is_schema(base, &schema.id) {
                    self.problems.push(format!(
                        "schema '{}': inherits from itself through '{base}'",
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
            FieldType::Enum { id } if self.model.enum_variants(id).is_none() => {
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
        let mismatch = || Err(format!("expected {}, got {}", describe(ty), kind(value)));
        match (ty, value) {
            (FieldType::Bool, Value::Bool { .. })
            | (FieldType::Int, Value::Int { .. })
            | (FieldType::Float, Value::Int { .. } | Value::Float { .. })
            | (FieldType::Str, Value::Str { .. })
            | (FieldType::Optional { .. }, Value::None) => Ok(()),
            (FieldType::Optional { item }, _) => self.check_value(value, item),
            (FieldType::Enum { id }, Value::Enum { id: given, variant }) => {
                if id != given {
                    return Err(format!("expected a value of enum {id}, got one of {given}"));
                }
                match self.model.enum_number(id, variant) {
                    Some(_) => Ok(()),
                    None => Err(format!("enum {id} has no variant '{variant}'")),
                }
            }
            (FieldType::List { item }, Value::List { items }) => {
                items.iter().try_for_each(|v| self.check_value(v, item))
            }
            (FieldType::Ref { target }, Value::Ref { value: id }) => {
                let types = match (self.model.element(id), self.model.asset(id)) {
                    (Some(element), _) => &element.types,
                    (None, Some(asset)) => &asset.types,
                    (None, None) => return Err(format!("refers to '{id}', which doesn't exist")),
                };
                if types.contains(target) {
                    Ok(())
                } else {
                    Err(format!("'{id}' is not a {target}"))
                }
            }
            _ => mismatch(),
        }
    }

    fn props(&mut self, owner: &str, schema: &str, props: &BTreeMap<String, Value>) {
        for (name, value) in props {
            match self.model.field(schema, name) {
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
            if !id.split('/').all(valid_local_id) {
                self.problems.push(format!(
                    "component '{id}': IDs consist of lowercase letters, digits and '-', \
                     joined by '/'"
                ));
            }
            let expected_parent = id.rsplit_once('/').map(|(parent, _)| parent);
            if component.parent.as_deref() != expected_parent {
                self.problems.push(format!(
                    "component '{id}': the parent {:?} doesn't match the ID",
                    component.parent
                ));
            }
            if let Some(parent) = &component.parent
                && !self.model.ir.components.iter().any(|c| &c.id == parent)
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
            if self.model.schema(&asset.schema).is_none() {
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
            if self.model.schema(&element.schema).is_none() {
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
        if !id.split('/').all(valid_local_id) {
            self.problems.push(format!(
                "{owner}: IDs consist of lowercase letters, digits and '-', joined by '/'"
            ));
        }
        let expected = match &element.component {
            Some(component) => {
                if !self.model.ir.components.iter().any(|c| &c.id == component) {
                    self.problems
                        .push(format!("{owner}: unknown component '{component}'"));
                }
                format!("{component}/")
            }
            None => String::new(),
        };
        let local = id.strip_prefix(&expected);
        if local.is_none_or(|local| local.contains('/')) {
            self.problems.push(format!(
                "{owner}: the ID doesn't match its component {:?}",
                element.component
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
            if !self.model.has_asset(asset) {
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
            if !self.model.has_asset(asset) {
                self.problems
                    .push(format!("{owner}: stores unknown asset '{asset}'"));
            }
        }
    }

    fn rules(&mut self) {
        for rule in &self.model.ir.rules {
            let owner = format!("rule '{}'", rule.id);
            if !valid_rule_id(&rule.id) {
                self.problems.push(format!(
                    "{owner}: IDs consist of letters, digits, '.', '_' and '-'"
                ));
            }
            self.rule(&owner, rule);
        }
    }

    fn rule(&mut self, owner: &str, rule: &RuleDef) {
        if self.model.schema(&rule.schema).is_none() {
            self.problems
                .push(format!("{owner}: unknown schema '{}'", rule.schema));
        }
        match &rule.category {
            None => {}
            Some(Value::Enum { id, variant }) => {
                if self.model.enum_number(id, variant).is_none() {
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
            self.expr(owner, when, Scope::Target);
        }
    }

    fn expr(&mut self, owner: &str, expr: &Expr, scope: Scope) {
        let arity = |this: &mut Self, op: &str, args: &[Expr], n: usize| {
            if args.len() != n {
                this.problems.push(format!(
                    "{owner}: '{op}' takes {n} arguments, got {}",
                    args.len()
                ));
            }
        };
        match expr {
            Expr::Lit { value } => self.literal(owner, value),
            Expr::Prop { schema, name } => {
                if self.model.field(schema, name).is_none() {
                    self.problems.push(format!(
                        "{owner}: schema '{schema}' has no property '{name}'"
                    ));
                }
            }
            Expr::Rel { owner: of, name } => {
                self.problems.push(format!(
                    "{owner}: the relation '{name}' of {of} can only be used with any or all"
                ));
            }
            Expr::Derived { owner: of, name } => {
                if !matches!(scope, Scope::Target) {
                    self.problems.push(format!(
                        "{owner}: the derived value '{name}' of {of} is only available on the \
                         target"
                    ));
                } else if !DERIVED.contains(&(of.as_str(), name.as_str())) {
                    self.problems
                        .push(format!("{owner}: unknown derived value '{name}' of {of}"));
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
                match (&**relation, scope) {
                    (Expr::Rel { owner: of, name }, Scope::Target) => {
                        if !RELATIONS.contains(&(of.as_str(), name.as_str())) {
                            self.problems
                                .push(format!("{owner}: unknown relation '{name}' of {of}"));
                        }
                    }
                    (Expr::Rel { .. }, Scope::Item) => self
                        .problems
                        .push(format!("{owner}: relations can't be nested")),
                    _ => self
                        .problems
                        .push(format!("{owner}: any and all need a relation")),
                }
                self.expr(owner, predicate, Scope::Item);
            }
            Expr::Eq { args }
            | Expr::Ne { args }
            | Expr::Lt { args }
            | Expr::Le { args }
            | Expr::Gt { args }
            | Expr::Ge { args }
            | Expr::In { args }
            | Expr::And { args }
            | Expr::Or { args } => {
                arity(self, "binary operator", args, 2);
                for arg in args {
                    self.expr(owner, arg, scope);
                }
            }
            Expr::Not { args } => {
                arity(self, "not", args, 1);
                for arg in args {
                    self.expr(owner, arg, scope);
                }
            }
            Expr::IsSet { args } => {
                arity(self, "is_set", args, 1);
                for arg in args {
                    if !matches!(arg, Expr::Prop { .. }) {
                        self.problems
                            .push(format!("{owner}: is_set needs a property"));
                    }
                    self.expr(owner, arg, scope);
                }
            }
        }
    }

    fn literal(&mut self, owner: &str, value: &Value) {
        match value {
            Value::Enum { id, variant } if self.model.enum_number(id, variant).is_none() => {
                self.problems.push(format!(
                    "{owner}: the enum value {id}.{variant} doesn't exist"
                ));
            }
            Value::List { items } => {
                for item in items {
                    self.literal(owner, item);
                }
            }
            _ => {}
        }
    }
}
