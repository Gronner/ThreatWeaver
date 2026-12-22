//! Validation of the IR.
//!
//! Everything is collected, so the user sees all problems at once. Lowering in
//! Python already catches what needs Python objects (identity, duplicate
//! objects, wrong schema classes). This module checks what the core relies on:
//! ID syntax, references, schemas and the values against them, and the rules,
//! including the types of their conditions. Evaluation can therefore not fail
//! on the data. Its errors are a safety net.

use std::collections::BTreeMap;

use crate::ids::{is_full_id, is_local_id, is_rule_id};
use crate::ir::{ElementDefinition, Expr, FieldType, Ir, RefKind, RuleDefinition, Value};
use crate::model::{
    ASSET, AssumptionStatus, DATA_STORE, Derived, FLOW, FLOW_PROPS, Model, PAIR, Relation,
};
use crate::render::{ElementContext, Part};
use crate::schema::kind;

mod assessment;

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
    /// Whether the object is the counterpart of the target, inside the
    /// predicate of `pair`. A `pair` can't be nested there.
    in_pair: bool,
}

const NESTED_PAIR: &str =
    "'pair' can't be nested, the counterpart of the counterpart is the flow itself";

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
        self.controls();
        self.assumptions();
        self.elements();
        self.rules();
        self.manual_threats();
        // Rendering needs a model without broken references, or the problems
        // would only repeat what is reported already.
        if self.problems.is_empty() {
            self.templates();
        }
        self.rating_scheme();
        self.assessment();
        self.problems
            .extend(crate::lint::check_configuration(model));
    }

    fn enums(&mut self) {
        for definition in &self.model.ir.enums {
            let mut names: Vec<&str> = Vec::new();
            for variant in &definition.variants {
                if names.contains(&variant.name.as_str()) {
                    self.problems.push(format!(
                        "enum '{}': duplicate variant '{}'",
                        definition.id, variant.name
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
                let location = format!("schema '{}', property '{}'", schema.id, field.name);
                self.field_type(&location, &field.field_type);
                if let Some(default) = &field.default
                    && let Err(why) = self.check_value(default, &field.field_type)
                {
                    self.problems.push(format!("{location}: default {why}"));
                }
            }
        }
    }

    fn field_type(&mut self, location: &str, declared: &FieldType) {
        match declared {
            FieldType::Enum { id } if self.model.schemas.enum_variants(id).is_none() => {
                self.problems
                    .push(format!("{location}: unknown enum '{id}'"));
            }
            FieldType::List { item } | FieldType::Optional { item } => {
                self.field_type(location, item);
            }
            _ => {}
        }
    }

    /// `Ok` if the value matches the type, else what is wrong.
    fn check_value(&self, value: &Value, declared: &FieldType) -> Result<(), String> {
        let model = self.model;
        model
            .schemas
            .check_value(value, declared, &|kind, id| match kind {
                RefKind::Element => model.element(id).map(|element| element.types.as_slice()),
                RefKind::Asset => model.asset(id).map(|asset| asset.types.as_slice()),
            })
    }

    fn props(&mut self, subject: &str, schema: &str, props: &BTreeMap<String, Value>) {
        for (name, value) in props {
            match self.model.schemas.field(schema, name) {
                None => self.problems.push(format!(
                    "{subject}: schema '{schema}' has no property '{name}'"
                )),
                Some(field) => {
                    if let Err(why) = self.check_value(value, &field.field_type) {
                        self.problems
                            .push(format!("{subject}: property '{name}': {why}"));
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
                            .is_some_and(|candidate| candidate.starts_with(&format!("{id}/")));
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
        if model
            .ir
            .boundaries
            .iter()
            .any(|boundary| in_cycle(&boundary.id))
        {
            self.problems
                .push("boundaries are nested in a cycle".into());
        }
    }

    /// The ID of a control or an asset: the path of its owner, if it has one,
    /// then a local ID.
    fn owned_id(&mut self, kind: &str, id: &str, component: Option<&str>) {
        let subject = format!("{kind} '{id}'");
        let prefix = match component {
            Some(component) => {
                if self.model.component(component).is_none() {
                    self.problems
                        .push(format!("{subject}: unknown component '{component}'"));
                }
                format!("{component}/")
            }
            None => String::new(),
        };
        match id.strip_prefix(&prefix) {
            None => self.problems.push(format!(
                "{subject}: the ID doesn't match its component {}",
                quoted(component)
            )),
            Some(local) if !is_local_id(local) => self.problems.push(format!(
                "{subject}: IDs consist of lowercase letters, digits and '-'"
            )),
            Some(_) => {}
        }
    }

    fn assets(&mut self) {
        let model = self.model;
        for asset in &model.ir.assets {
            self.owned_id("asset", &asset.id, asset.component.as_deref());
            let subject = format!("asset '{}'", asset.id);
            if asset.types.is_empty() {
                self.problems.push(format!("{subject}: no types"));
            }
            if self.model.schemas.get(&asset.schema).is_none() {
                self.problems
                    .push(format!("{subject}: unknown schema '{}'", asset.schema));
            } else {
                self.props(&subject, &asset.schema, &asset.props);
            }
        }
    }

    fn controls(&mut self) {
        let model = self.model;
        for control in &model.ir.controls {
            self.owned_id("control", &control.id, control.component.as_deref());
            let subject = format!("control '{}'", control.id);
            self.kinds(&subject, &control.kinds);
            if control.evidence.iter().any(|entry| entry.trim().is_empty()) {
                self.problems
                    .push(format!("{subject}: an evidence entry is empty"));
            }
        }
    }

    /// Control kinds, as of a control or of `addressed_by`, are enum values
    /// that exist.
    fn kinds(&mut self, subject: &str, kinds: &[Value]) {
        for value in kinds {
            match value {
                Value::Enum { id, variant } => {
                    if self.model.schemas.enum_number(id, variant).is_none() {
                        self.problems
                            .push(format!("{subject}: the kind {id}.{variant} doesn't exist"));
                    }
                }
                other => self.problems.push(format!(
                    "{subject}: the kind must be an enum value, got {}",
                    kind(other)
                )),
            }
        }
    }

    fn assumptions(&mut self) {
        let model = self.model;
        for assumption in &model.ir.assumptions {
            let subject = format!("assumption '{}'", assumption.id);
            if !is_local_id(&assumption.id) {
                self.problems.push(format!(
                    "{subject}: IDs consist of lowercase letters, digits and '-'"
                ));
            }
            if AssumptionStatus::parse(&assumption.status).is_none() {
                self.problems.push(format!(
                    "{subject}: unknown status '{}', expected unvalidated, validated or invalid",
                    assumption.status
                ));
            }
            let related = [
                ("element", &assumption.elements),
                ("boundary", &assumption.boundaries),
                ("asset", &assumption.assets),
                ("control", &assumption.controls),
            ];
            for (kind, ids) in related {
                for id in ids {
                    let known = match kind {
                        // Components share the namespace of elements.
                        "element" => model.element(id).is_some() || model.component(id).is_some(),
                        "boundary" => model.has_boundary(id),
                        "asset" => model.asset(id).is_some(),
                        _ => model.control(id).is_some(),
                    };
                    if !known {
                        self.problems
                            .push(format!("{subject}: unknown {kind} '{id}'"));
                    }
                }
            }
            if assumption
                .evidence
                .iter()
                .any(|entry| entry.trim().is_empty())
            {
                self.problems
                    .push(format!("{subject}: an evidence entry is empty"));
            }
        }
    }

    fn elements(&mut self) {
        for element in &self.model.ir.elements {
            let subject = format!("element '{}'", element.id);
            self.element_id(&subject, element);
            if let Some(boundary) = &element.boundary
                && !self.model.has_boundary(boundary)
            {
                self.problems
                    .push(format!("{subject}: unknown boundary '{boundary}'"));
            }
            if self.model.schemas.get(&element.schema).is_none() {
                self.problems
                    .push(format!("{subject}: unknown schema '{}'", element.schema));
            } else {
                self.props(&subject, &element.schema, &element.props);
            }
            for control in &element.controls {
                if self.model.control(control).is_none() {
                    self.problems
                        .push(format!("{subject}: unknown control '{control}'"));
                }
            }
            for asset in &element.assets {
                if self.model.asset(asset).is_none() {
                    self.problems
                        .push(format!("{subject}: names unknown asset '{asset}'"));
                }
            }
            self.flow(&subject, element);
            self.store(&subject, element);
        }
    }

    fn element_id(&mut self, subject: &str, element: &ElementDefinition) {
        let id = &element.id;
        if !is_full_id(id) {
            self.problems.push(format!(
                "{subject}: IDs consist of lowercase letters, digits and '-', joined by '/'"
            ));
        }
        let prefix = match &element.component {
            Some(component) => {
                if self.model.component(component).is_none() {
                    self.problems
                        .push(format!("{subject}: unknown component '{component}'"));
                }
                format!("{component}/")
            }
            None => String::new(),
        };
        let local = id.strip_prefix(&prefix);
        if local.is_none_or(|local| local.contains('/')) {
            self.problems.push(format!(
                "{subject}: the ID doesn't match its component {}",
                quoted(element.component.as_deref())
            ));
        }
    }

    fn flow(&mut self, subject: &str, element: &ElementDefinition) {
        let is_flow = element.types.iter().any(|type_id| type_id == FLOW);
        let Some(flow) = &element.flow else {
            if is_flow {
                self.problems
                    .push(format!("{subject}: a flow without endpoints"));
            }
            return;
        };
        if !is_flow {
            self.problems
                .push(format!("{subject}: has flow data, but isn't a flow"));
        }
        for (role, end) in [("source", &flow.source), ("destination", &flow.destination)] {
            match self.model.element(end) {
                None => self
                    .problems
                    .push(format!("{subject}: unknown {role} '{end}'")),
                Some(other) if other.flow.is_some() => self.problems.push(format!(
                    "{subject}: the {role} '{end}' is a flow, not a DFD element"
                )),
                Some(_) => {}
            }
        }
        for asset in &flow.data {
            if self.model.asset(asset).is_none() {
                self.problems
                    .push(format!("{subject}: carries unknown asset '{asset}'"));
            }
        }
        if let Some(pair) = &flow.pair {
            match self
                .model
                .element(pair)
                .and_then(|paired| paired.flow.as_ref())
            {
                None => self
                    .problems
                    .push(format!("{subject}: unknown paired flow '{pair}'")),
                Some(_) if *pair == element.id => self
                    .problems
                    .push(format!("{subject}: is paired with itself")),
                Some(other) if other.pair.as_deref() != Some(&element.id) => {
                    self.problems.push(format!(
                        "{subject}: is paired with '{pair}', which isn't paired back"
                    ));
                }
                Some(_) => {}
            }
        }
    }

    fn store(&mut self, subject: &str, element: &ElementDefinition) {
        let Some(store) = &element.store else {
            return;
        };
        if !element.types.iter().any(|type_id| type_id == DATA_STORE) {
            self.problems
                .push(format!("{subject}: has store data, but isn't a data store"));
        }
        for asset in &store.data {
            if self.model.asset(asset).is_none() {
                self.problems
                    .push(format!("{subject}: stores unknown asset '{asset}'"));
            }
        }
    }

    fn rules(&mut self) {
        for rule in &self.model.ir.rules {
            let subject = format!("rule '{}'", rule.id);
            if !is_rule_id(&rule.id) {
                self.problems.push(format!(
                    "{subject}: IDs consist of letters, digits, '.', '_' and '-'"
                ));
            }
            self.rule(&subject, rule);
        }
    }

    /// The category of a rule or a manual threat is an enum value that exists.
    fn category(&mut self, subject: &str, category: Option<&Value>) {
        match category {
            None => {}
            Some(Value::Enum { id, variant }) => {
                if self.model.schemas.enum_number(id, variant).is_none() {
                    self.problems.push(format!(
                        "{subject}: the category {id}.{variant} doesn't exist"
                    ));
                }
            }
            Some(other) => self.problems.push(format!(
                "{subject}: the category must be an enum value, got {}",
                kind(other)
            )),
        }
    }

    fn manual_threats(&mut self) {
        let model = self.model;
        for threat in &model.ir.manual_threats {
            let subject = format!("manual threat '{}'", threat.id);
            // The ID starts with the component path of the element, like the
            // ID of the element itself.
            let (prefix, name) = threat
                .id
                .rsplit_once('/')
                .map_or(("", &*threat.id), |(path, name)| {
                    (&threat.id[..=path.len()], name)
                });
            if !is_rule_id(name) {
                self.problems.push(format!(
                    "{subject}: IDs consist of letters, digits, '.', '_' and '-'"
                ));
            }
            let expected = threat
                .element
                .rsplit_once('/')
                .map_or(String::new(), |(path, _)| format!("{path}/"));
            if model.element(&threat.element).is_some() && prefix != expected {
                self.problems.push(if expected.is_empty() {
                    format!("{subject}: the ID must have no component path")
                } else {
                    format!("{subject}: the ID must start with '{expected}', the component of its element")
                });
            }
            // Rules and manual threats share the namespace of threat IDs.
            if model.ir.rules.iter().any(|rule| rule.id == threat.id) {
                self.problems.push(format!("{subject}: a rule has this ID"));
            }
            if model.element(&threat.element).is_none() {
                self.problems
                    .push(format!("{subject}: unknown element '{}'", threat.element));
            }
            if threat.title.trim().is_empty() {
                self.problems.push(format!("{subject}: the title is empty"));
            }
            self.category(&subject, threat.category.as_ref());
            self.kinds(&subject, &threat.addressed_by);
        }
    }

    fn rule(&mut self, subject: &str, rule: &RuleDefinition) {
        if self.model.schemas.get(&rule.schema).is_none() {
            self.problems
                .push(format!("{subject}: unknown schema '{}'", rule.schema));
        }
        self.category(subject, rule.category.as_ref());
        self.kinds(subject, &rule.addressed_by);
        if let Some(when) = &rule.when {
            let scope = Scope {
                schema: rule.schema.clone(),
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
        self.rule_on_elements(subject, rule);
    }

    /// Render the title and the description of every rule for every element it
    /// targets, so rendering a threat can't fail. Each problem is reported once
    /// per part, with the first element that has it. Syntax errors are
    /// reported when the model is indexed.
    fn templates(&mut self) {
        let model = self.model;
        let contexts: Vec<(&ElementDefinition, ElementContext)> = model
            .ir
            .elements
            .iter()
            .map(|element| (element, ElementContext::new(model, element)))
            .collect();
        for (rule_index, rule) in model.ir.rules.iter().enumerate() {
            for part in [Part::Title, Part::Description] {
                let failure = contexts
                    .iter()
                    .filter(|(element, _)| element.types.contains(&rule.target))
                    .find_map(|(element, context)| {
                        model
                            .templates
                            .render_part(model, rule_index, part, context)
                            .err()
                            .map(|error| (element, error))
                    });
                if let Some((element, error)) = failure {
                    self.problems.push(format!(
                        "rule '{}': {}: {error} (on '{}')",
                        rule.id,
                        part.name(),
                        element.id
                    ));
                }
            }
        }
    }

    /// Check the rule against the elements it applies to, so evaluation can't
    /// fail on them. Each problem is reported once per rule, with the first
    /// element that has it.
    fn rule_on_elements(&mut self, subject: &str, rule: &RuleDefinition) {
        let model = self.model;
        let matching: Vec<&ElementDefinition> = model
            .ir
            .elements
            .iter()
            .filter(|element| element.types.contains(&rule.target))
            .collect();
        // An unknown schema of the rule is reported already.
        let wrong_schema: Vec<&&ElementDefinition> = matching
            .iter()
            .filter(|element| {
                model.schemas.get(&rule.schema).is_some()
                    && !model.schemas.is_schema(&element.schema, &rule.schema)
            })
            .collect();
        if let Some(first) = wrong_schema.first() {
            let more = match wrong_schema.len() {
                1 => String::new(),
                n => format!(" (and {} more)", n - 1),
            };
            self.problems.push(format!(
                "{subject}: the schema '{}' of '{}' doesn't derive from '{}'{more}",
                first.schema, first.id, rule.schema
            ));
        }
        let mut owner_types = Vec::new();
        if let Some(when) = &rule.when {
            target_owner_types(when, &mut owner_types);
        }
        for owner_type in owner_types {
            if let Some(element) = matching
                .iter()
                .find(|element| !element.types.iter().any(|type_id| type_id == owner_type))
            {
                self.problems.push(format!(
                    "{subject}: a value of {owner_type} is used, but '{}' is not a {owner_type}",
                    element.id
                ));
            }
        }
    }

    /// Check a condition node and return its type. A node with problems is
    /// `Any`, so one mistake isn't reported again by its parents.
    fn expr(&mut self, subject: &str, expr: &Expr, scope: &Scope) -> ConditionType {
        match expr {
            Expr::Lit { value } => self.literal(subject, value),
            Expr::Prop { schema, name } => self.prop(subject, schema, name, scope),
            Expr::Rel {
                owner: owner_type,
                name,
            } => {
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
            Expr::OfType { .. } => {
                self.problems.push(format!(
                    "{subject}: 'of_type' can only be used with any or all"
                ));
                ConditionType::Any
            }
            Expr::Pair {
                owner: owner_type,
                predicate,
            } => {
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
            Expr::Derived {
                owner: owner_type,
                name,
            } => {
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
            Expr::Any {
                relation,
                predicate,
            }
            | Expr::All {
                relation,
                predicate,
            } => {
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
            Expr::Eq { args } | Expr::Ne { args } => {
                if let Some([left, right]) = self.args(subject, expr, args, scope)
                    && !(left.fits(&right)
                        || left == ConditionType::None
                        || right == ConditionType::None)
                {
                    self.problems.push(format!(
                        "{subject}: can't compare {} with {}",
                        left.describe(),
                        right.describe()
                    ));
                }
                ConditionType::Bool
            }
            Expr::Lt { args } | Expr::Le { args } | Expr::Gt { args } | Expr::Ge { args } => {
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
            Expr::In { args } => {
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
            Expr::And { args } | Expr::Or { args } | Expr::Not { args } => {
                let wanted = if matches!(expr, Expr::Not { .. }) {
                    1
                } else {
                    2
                };
                self.arity(subject, expr, args.len(), wanted);
                for argument in args {
                    let argument_type = self.expr(subject, argument, scope);
                    self.expect_bool(subject, expr.op_name(), &argument_type);
                }
                ConditionType::Bool
            }
            Expr::IsSet { args } => {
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
        }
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
                    if item_type == ConditionType::Any {
                        item_type = value_type;
                    } else if !item_type.fits(&value_type) {
                        self.problems.push(format!(
                            "{subject}: a list mixes {} and {}",
                            item_type.describe(),
                            value_type.describe()
                        ));
                    }
                }
                ConditionType::List(Box::new(item_type))
            }
        }
    }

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
fn target_owner_types<'a>(expr: &'a Expr, found: &mut Vec<&'a str>) {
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
