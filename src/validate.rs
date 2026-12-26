//! Validation of the IR.
//!
//! Everything is collected, so the user sees all problems at once. Lowering in
//! Python already catches what needs Python objects (identity, duplicate
//! objects, wrong schema classes). This module checks what the core relies on:
//! ID syntax, references, schemas and the values against them, and the rules,
//! including the types of their conditions (`condition`). Evaluation can
//! therefore not fail on the data. Its errors are a safety net.

use std::collections::BTreeMap;

use rayon::prelude::*;

use crate::ids::{
    FULL_ID_SYNTAX, LOCAL_ID_SYNTAX, RULE_ID_SYNTAX, is_full_id, is_local_id, is_rule_id,
};
use crate::ir::{ElementDefinition, FieldType, Ir, RefKind, RuleDefinition, Value};
use crate::model::{AssumptionStatus, DATA_STORE, FLOW, Model};
use crate::render::{ElementContext, Part, is_plain_text};
use crate::schema::kind;

mod assessment;
mod condition;

use condition::target_owner_types;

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

/// Runs the checks. Each method adds the problems of one part of the IR.
struct Checker<'a> {
    model: &'a Model,
    problems: &'a mut Vec<String>,
}

impl Checker<'_> {
    /// All checks, in the order in which the problems are reported.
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

    /// No enum has a variant twice.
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

    /// The bases of the schemas exist, and the properties have valid types and
    /// defaults.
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

    /// The enum in a type exists.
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

    /// The schema has these properties, and the values match their types.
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

    /// The IDs, parents and ports of the components.
    fn components(&mut self) {
        for component in &self.model.ir.components {
            let id = &component.id;
            if !is_full_id(id) {
                self.problems
                    .push(format!("component '{id}': {FULL_ID_SYNTAX}"));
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

    /// The IDs and parents of the boundaries, which can't form a cycle.
    fn boundaries(&mut self) {
        let model = self.model;
        for boundary in &model.ir.boundaries {
            if !is_local_id(&boundary.id) {
                self.problems
                    .push(format!("boundary '{}': {LOCAL_ID_SYNTAX}", boundary.id));
            }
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
            Some(local) if !is_local_id(local) => {
                self.problems.push(format!("{subject}: {LOCAL_ID_SYNTAX}"))
            }
            Some(_) => {}
        }
    }

    /// The IDs, types, schemas and values of the assets.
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

    /// The IDs, kinds and evidence of the controls.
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

    /// The IDs, statuses, related objects and evidence of the assumptions.
    fn assumptions(&mut self) {
        let model = self.model;
        for assumption in &model.ir.assumptions {
            let subject = format!("assumption '{}'", assumption.id);
            if !is_local_id(&assumption.id) {
                self.problems.push(format!("{subject}: {LOCAL_ID_SYNTAX}"));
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

    /// The IDs, values and references of the DFD elements and the flows.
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

    /// The ID of an element is the path of its component, if it has one, then a
    /// local ID.
    fn element_id(&mut self, subject: &str, element: &ElementDefinition) {
        let id = &element.id;
        if !is_full_id(id) {
            self.problems.push(format!("{subject}: {FULL_ID_SYNTAX}"));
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

    /// The endpoints, the data and the counterpart of a flow.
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

    /// The assets in a data store.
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

    /// The IDs and the content of the rules.
    fn rules(&mut self) {
        for rule in &self.model.ir.rules {
            let subject = format!("rule '{}'", rule.id);
            if !is_rule_id(&rule.id) {
                self.problems.push(format!("{subject}: {RULE_ID_SYNTAX}"));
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

    /// The IDs, elements, titles, categories and kinds of the manual threats.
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
                self.problems.push(format!("{subject}: {RULE_ID_SYNTAX}"));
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

    /// The schema, the category, the kinds and the condition of a rule, also
    /// against the elements it applies to.
    fn rule(&mut self, subject: &str, rule: &RuleDefinition) {
        if self.model.schemas.get(&rule.schema).is_none() {
            self.problems
                .push(format!("{subject}: unknown schema '{}'", rule.schema));
        }
        self.category(subject, rule.category.as_ref());
        self.kinds(subject, &rule.addressed_by);
        if let Some(when) = &rule.when {
            self.condition(subject, when, &rule.schema);
        }
        self.rule_on_elements(subject, rule);
    }

    /// Render the title and the description of every rule for every element it
    /// targets, so rendering a threat can't fail. Plain text is rendered for one
    /// element only. Each problem is reported once per part, with the first
    /// element that has it. Syntax errors are reported when the model is indexed.
    ///
    /// Rules are independent, so they are checked in parallel. The problems keep
    /// the order of the rules.
    fn templates(&mut self) {
        let model = self.model;
        let contexts: Vec<ElementContext> = model
            .ir
            .elements
            .par_iter()
            .map(|element| ElementContext::new(model, element))
            .collect();
        let check = |rule_index: usize, part: Part| {
            let rule = &model.ir.rules[rule_index];
            let mut positions = model.positions_of(&rule.target);
            if is_plain_text(part.template(rule)) {
                positions = &positions[..positions.len().min(1)];
            }
            positions.iter().find_map(|&position| {
                let error = model
                    .templates
                    .render_part(model, rule_index, part, &contexts[position])
                    .err()?;
                Some(format!(
                    "rule '{}': {}: {error} (on '{}')",
                    rule.id,
                    part.name(),
                    model.ir.elements[position].id
                ))
            })
        };
        let problems: Vec<String> = (0..model.ir.rules.len())
            .into_par_iter()
            .flat_map_iter(|rule_index| {
                [Part::Title, Part::Description]
                    .into_iter()
                    .filter_map(move |part| check(rule_index, part))
            })
            .collect();
        self.problems.extend(problems);
    }

    /// Check the rule against the elements it applies to, so evaluation can't
    /// fail on them. Each problem is reported once per rule, with the first
    /// element that has it.
    fn rule_on_elements(&mut self, subject: &str, rule: &RuleDefinition) {
        let model = self.model;
        let matching: Vec<&ElementDefinition> = model.elements_of(&rule.target).collect();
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
}
