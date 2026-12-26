//! Titles and descriptions of rules.
//!
//! They are [minijinja](https://docs.rs/minijinja) templates rendered in the
//! core, so every consumer (Python views, JSON export, reports) gets the same
//! text. A plain string is a template without placeholders.
//!
//! The templates are restricted on purpose. Expressions, filters and `if` and
//! `for` blocks work, includes, inheritance and macros don't. Undefined names
//! are errors, so a typo like `{{ target.nmae }}` is a problem and not an
//! empty string. Every template is rendered for every element its rule
//! targets during validation (plain text for one of them), so rendering a threat
//! can't fail afterwards.
//!
//! What a template can use:
//!
//! - `target`: the element, with `id`, `name`, `description`, `props` (all
//!   properties of its schema, `None` if unset), `controls`, `boundary` and
//!   `component` (IDs or `none`). Flows also have `source` and `destination`
//!   (elements with `id`, `name` and `description`) and `pair`, flows and data
//!   stores `data`, and every element `affected_assets`.
//! - `source`, `destination`, `data`, `affected_assets`, `pair` and `controls`:
//!   shortcuts for the same fields of the target. `source`, `destination`,
//!   `data` and `pair` only exist where the target has them. `data` is a list
//!   of the carried or stored assets, `affected_assets` of all affected ones
//!   (carried, stored and named), each with `id`, `name`, `description` and
//!   `props`, sorted by ID. `pair` is the counterpart of a paired
//!   flow (`id`, `name`, `description`, `props`, `source` and `destination`)
//!   and `none` for an unpaired one, so a template guards it with
//!   `{% if pair %}`.
//!
//! A property value renders as its natural form: an enum as the name of its
//! variant, a reference as the ID of the element or asset.

use std::collections::BTreeMap;

use minijinja::value::{Serde, Value as TemplateValue};
use minijinja::{AutoEscape, Environment, UndefinedBehavior, context};
use serde_json::{Map, Value as Json, json};

use crate::ids::sorted_ids;
use crate::ir::{AssetDefinition, ControlDefinition, ElementDefinition, RuleDefinition, Value};
use crate::model::{Model, affected_assets, is_relevant};

/// Work a single render may do. Bounds nested loops. (`range` alone refuses
/// more than 100000 items by itself.)
const FUEL: u64 = 100_000;

/// The compiled titles and descriptions of all rules.
#[derive(Debug)]
pub struct Templates {
    environment: Environment<'static>,
}

/// A title and a description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    pub title: String,
    pub description: String,
}

/// The variables of the templates for an element. Building them costs far more
/// than rendering, so they are built once and shared by all rules.
#[derive(Debug)]
pub struct ElementContext<'model> {
    /// Everything that doesn't depend on the rule.
    shared: TemplateValue,
    /// The controls of the element, sorted by ID.
    controls: Vec<(&'model ControlDefinition, TemplateValue)>,
}

impl<'model> ElementContext<'model> {
    /// Build the variables for an element.
    pub fn new(model: &'model Model, element: &ElementDefinition) -> Self {
        let controls: Vec<(&ControlDefinition, Json)> = sorted_ids(&element.controls)
            .iter()
            .filter_map(|id| model.control(id))
            .map(|control| (control, control_value(control)))
            .collect();
        let values = controls.iter().map(|(_, value)| value.clone()).collect();
        Self {
            shared: Serde(shared_variables(model, element, values)).into(),
            controls: controls
                .into_iter()
                .map(|(control, value)| (control, Serde(value).into()))
                .collect(),
        }
    }

    /// The variables for a rule: the shared ones and `relevant_controls`.
    fn for_rule(&self, rule: &RuleDefinition) -> TemplateValue {
        let relevant: Vec<TemplateValue> = self
            .controls
            .iter()
            .filter(|(control, _)| is_relevant(control, &rule.addressed_by))
            .map(|(_, value)| value.clone())
            .collect();
        context! { relevant_controls => relevant, ..self.shared.clone() }
    }
}

/// Whether a template is plain text, which renders the same for every element.
///
/// These are the only markers that start anything but text in minijinja's
/// default syntax. So the variables of the element can't matter. Rendering plain
/// text can still fail: a text of several megabytes runs out of fuel, but then it
/// does so for every element.
pub fn is_plain_text(template: &str) -> bool {
    !["{{", "{%", "{#"]
        .iter()
        .any(|marker| template.contains(marker))
}

/// Which text of a rule a problem is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Title,
    Description,
}

impl Part {
    /// The name of the part in messages.
    pub fn name(self) -> &'static str {
        match self {
            Self::Title => "title",
            Self::Description => "description",
        }
    }

    /// The template of this part of a rule.
    pub fn template(self, rule: &RuleDefinition) -> &str {
        match self {
            Self::Title => &rule.title,
            Self::Description => &rule.description,
        }
    }
}

/// The name of a template: rules are told apart by index, since rule IDs may
/// be duplicated in an invalid model.
fn template_name(rule_index: usize, part: Part) -> String {
    format!("{rule_index}.{}", part.name())
}

/// An error of minijinja, for messages.
fn describe(error: &minijinja::Error) -> String {
    match error.detail() {
        Some(detail) => format!("{}: {detail}", error.kind()),
        None => error.kind().to_string(),
    }
}

impl Templates {
    /// Compile the templates. Syntax errors are pushed to `problems`, and the
    /// template is left out, so later steps skip it.
    pub fn compile(rules: &[RuleDefinition], problems: &mut Vec<String>) -> Self {
        let mut environment = Environment::new();
        environment.set_undefined_behavior(UndefinedBehavior::Strict);
        environment.set_auto_escape_callback(|_| AutoEscape::None);
        environment.set_fuel(Some(FUEL));
        for (index, rule) in rules.iter().enumerate() {
            for part in [Part::Title, Part::Description] {
                let source = part.template(rule).to_owned();
                if let Err(error) =
                    environment.add_template_owned(template_name(index, part), source)
                {
                    problems.push(format!(
                        "rule '{}': {}: {}",
                        rule.id,
                        part.name(),
                        describe(&error)
                    ));
                }
            }
        }
        Self { environment }
    }

    /// Render one part of a rule for an element. A template that didn't compile
    /// is an error here, too. [`Templates::compile`] reports its syntax error.
    pub fn render_part(
        &self,
        model: &Model,
        rule_index: usize,
        part: Part,
        context: &ElementContext,
    ) -> Result<String, String> {
        let template = self
            .environment
            .get_template(&template_name(rule_index, part))
            .map_err(|error| describe(&error))?;
        template
            .render(context.for_rule(&model.ir.rules[rule_index]))
            .map_err(|error| describe(&error))
    }

    /// Render the title and the description for an element. Problems name the
    /// part, not the rule or the element.
    pub fn render(
        &self,
        model: &Model,
        rule_index: usize,
        element: &ElementDefinition,
    ) -> Result<Rendered, String> {
        let context = ElementContext::new(model, element);
        let mut texts = [String::new(), String::new()];
        for (text, part) in texts.iter_mut().zip([Part::Title, Part::Description]) {
            *text = self
                .render_part(model, rule_index, part, &context)
                .map_err(|error| format!("{}: {error}", part.name()))?;
        }
        let [title, description] = texts;
        Ok(Rendered { title, description })
    }
}

/// The variables of the templates for an element that don't depend on the rule.
fn shared_variables(model: &Model, element: &ElementDefinition, controls: Vec<Json>) -> Json {
    let mut target = Map::new();
    target.insert("id".into(), json!(element.id));
    target.insert("name".into(), json!(element.name));
    target.insert("description".into(), json!(element.description));
    target.insert(
        "props".into(),
        props(model, &element.schema, &element.props),
    );
    target.insert("boundary".into(), json!(element.boundary));
    target.insert("component".into(), json!(element.component));
    target.insert("controls".into(), Json::Array(controls));

    let mut shortcuts = Vec::new();
    if let Some(flow) = &element.flow {
        for (name, id) in [("source", &flow.source), ("destination", &flow.destination)] {
            if let Some(endpoint) = model.element(id) {
                let value = json!({
                    "id": endpoint.id,
                    "name": endpoint.name,
                    "description": endpoint.description,
                });
                target.insert(name.into(), value.clone());
                shortcuts.push((name, value));
            }
        }
    }
    if let Some(flow) = &element.flow {
        // `none` for an unpaired flow, so that a template can test it.
        let pair = flow
            .pair
            .as_deref()
            .and_then(|id| model.element(id))
            .map_or(Json::Null, |counterpart| {
                counterpart_value(model, counterpart)
            });
        target.insert("pair".into(), pair.clone());
        shortcuts.push(("pair", pair));
    }
    let affected: Vec<Json> = affected_assets(element)
        .iter()
        .filter_map(|id| model.asset(id))
        .map(|asset| asset_value(model, asset))
        .collect();
    target.insert("affected_assets".into(), Json::Array(affected.clone()));
    shortcuts.push(("affected_assets", Json::Array(affected)));
    let data = match (&element.flow, &element.store) {
        (Some(flow), _) => Some(&flow.data),
        (None, Some(store)) => Some(&store.data),
        (None, None) => None,
    };
    if let Some(ids) = data {
        let assets: Vec<Json> = sorted_ids(ids)
            .iter()
            .filter_map(|id| model.asset(id))
            .map(|asset| asset_value(model, asset))
            .collect();
        target.insert("data".into(), Json::Array(assets.clone()));
        shortcuts.push(("data", Json::Array(assets)));
    }

    let mut root = Map::new();
    root.insert("controls".into(), target["controls"].clone());
    for (name, value) in shortcuts {
        root.insert(name.into(), value);
    }
    root.insert("target".into(), Json::Object(target));
    Json::Object(root)
}

/// What a template sees of a control.
fn control_value(control: &ControlDefinition) -> Json {
    let kinds: Vec<&str> = control
        .kinds
        .iter()
        .filter_map(|kind| match kind {
            Value::Enum { variant, .. } => Some(variant.as_str()),
            _ => None,
        })
        .collect();
    json!({
        "id": control.id,
        "name": control.name,
        "description": control.description,
        "kinds": kinds,
    })
}

/// The counterpart of a paired flow, with its endpoints.
fn counterpart_value(model: &Model, counterpart: &ElementDefinition) -> Json {
    let endpoint = |id: &str| {
        model.element(id).map_or(Json::Null, |element| {
            json!({
                "id": element.id,
                "name": element.name,
                "description": element.description,
            })
        })
    };
    let (source, destination) = counterpart
        .flow
        .as_ref()
        .map_or((Json::Null, Json::Null), |flow| {
            (endpoint(&flow.source), endpoint(&flow.destination))
        });
    json!({
        "id": counterpart.id,
        "name": counterpart.name,
        "description": counterpart.description,
        "props": props(model, &counterpart.schema, &counterpart.props),
        "source": source,
        "destination": destination,
    })
}

/// What a template sees of an asset.
fn asset_value(model: &Model, asset: &AssetDefinition) -> Json {
    json!({
        "id": asset.id,
        "name": asset.name,
        "description": asset.description,
        "props": props(model, &asset.schema, &asset.props),
    })
}

/// All properties of a schema: the value that is set, else the default, else
/// `none`.
pub(crate) fn props(model: &Model, schema: &str, set: &BTreeMap<String, Value>) -> Json {
    let map: Map<String, Json> = model
        .schemas
        .field_names(schema)
        .into_iter()
        .map(|name| {
            let value = model
                .schemas
                .prop_value(schema, set, name)
                .map_or(Json::Null, plain);
            (name.to_owned(), value)
        })
        .collect();
    Json::Object(map)
}

/// A value as a template sees it.
fn plain(value: &Value) -> Json {
    match value {
        Value::Bool { value } => json!(value),
        Value::Int { value } => json!(value),
        Value::Float { value } => json!(value),
        Value::Str { value } | Value::Ref { value, .. } => json!(value),
        Value::None => Json::Null,
        Value::Enum { variant, .. } => json!(variant),
        Value::List { items } => Json::Array(items.iter().map(plain).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_has_nothing_minijinja_evaluates() {
        for text in ["", "Tampering.", "{ } % # }} %} #}", "a {", "{ {name} }"] {
            assert!(is_plain_text(text), "{text}");
            let rendered = Environment::new().render_str(text, ()).unwrap();
            assert_eq!(rendered, text);
        }
        for template in [
            "{{ name }}",
            "a {%- if b %}{% endif %}",
            "{# note #}",
            "{{{",
        ] {
            assert!(!is_plain_text(template), "{template}");
        }
    }
}
