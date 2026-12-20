//! Property schemas and enums: the vocabulary values are checked against.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::ids::index_by;
use crate::ir::{FieldDefinition, FieldType, Ir, RefKind, SchemaDefinition, Value};

/// A schema with everything it inherits, resolved once.
#[derive(Debug)]
struct Resolved {
    definition: SchemaDefinition,
    /// The schema and all its bases.
    ancestors: HashSet<String>,
    /// Own and inherited fields. The nearest declaration in the method
    /// resolution order wins.
    fields: HashMap<String, FieldDefinition>,
}

/// All schemas and enums of a model.
#[derive(Debug)]
pub struct Schemas {
    schemas: HashMap<String, Resolved>,
    enums: HashMap<String, BTreeMap<String, i64>>,
}

impl Schemas {
    /// Resolve schemas and enums. Duplicate IDs go to `problems`, and the first
    /// definition wins. Unknown entries of the MRO are skipped here and
    /// reported by validation.
    pub fn build(ir: &Ir, problems: &mut Vec<String>) -> Self {
        let by_id = index_by("schema", &ir.schemas, |schema| &schema.id, problems);
        index_by("enum", &ir.enums, |enumeration| &enumeration.id, problems);

        let mut schemas = HashMap::new();
        for (id, &index) in &by_id {
            let chain: Vec<&SchemaDefinition> = ir.schemas[index]
                .mro
                .iter()
                .filter_map(|member| by_id.get(member).map(|&index| &ir.schemas[index]))
                .collect();
            let mut fields = HashMap::new();
            for schema in &chain {
                for field in &schema.fields {
                    fields
                        .entry(field.name.clone())
                        .or_insert_with(|| field.clone());
                }
            }
            schemas.insert(
                id.clone(),
                Resolved {
                    definition: ir.schemas[index].clone(),
                    ancestors: chain.iter().map(|schema| schema.id.clone()).collect(),
                    fields,
                },
            );
        }

        let mut enums: HashMap<String, BTreeMap<String, i64>> = HashMap::new();
        for enumeration in &ir.enums {
            enums.entry(enumeration.id.clone()).or_insert_with(|| {
                enumeration
                    .variants
                    .iter()
                    .map(|variant| (variant.name.clone(), variant.value))
                    .collect()
            });
        }
        Self { schemas, enums }
    }

    pub fn get(&self, id: &str) -> Option<&SchemaDefinition> {
        self.schemas.get(id).map(|resolved| &resolved.definition)
    }

    /// Whether `schema` is `of` or derives from it.
    pub fn is_schema(&self, schema: &str, ancestor: &str) -> bool {
        self.schemas
            .get(schema)
            .is_some_and(|resolved| resolved.ancestors.contains(ancestor))
    }

    /// The declaration of a property, looked up on a schema and its bases.
    pub fn field(&self, schema: &str, name: &str) -> Option<&FieldDefinition> {
        self.schemas.get(schema)?.fields.get(name)
    }

    /// The names of the properties of a schema, own and inherited, sorted.
    pub fn field_names(&self, schema: &str) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .schemas
            .get(schema)
            .map(|resolved| resolved.fields.keys().map(String::as_str).collect())
            .unwrap_or_default();
        names.sort_unstable();
        names
    }

    /// The value of a property: the one that is set, else the default.
    pub fn prop_value<'a>(
        &'a self,
        schema: &str,
        props: &'a BTreeMap<String, Value>,
        name: &str,
    ) -> Option<&'a Value> {
        props
            .get(name)
            .or_else(|| self.field(schema, name)?.default.as_ref())
    }

    pub fn enum_variants(&self, id: &str) -> Option<&BTreeMap<String, i64>> {
        self.enums.get(id)
    }

    /// The number of an enum variant, which ordering comparisons use.
    pub fn enum_number(&self, id: &str, variant: &str) -> Option<i64> {
        self.enums.get(id)?.get(variant).copied()
    }

    /// `Ok` if the value matches the type, else what is wrong.
    ///
    /// `ref_types` returns the types of the element or asset a reference
    /// points to, or `None` if there is none of that kind.
    pub fn check_value<'a>(
        &self,
        value: &Value,
        declared: &FieldType,
        ref_types: &dyn Fn(RefKind, &str) -> Option<&'a [String]>,
    ) -> Result<(), String> {
        match (declared, value) {
            (FieldType::Bool, Value::Bool { .. })
            | (FieldType::Int, Value::Int { .. })
            | (FieldType::Float, Value::Int { .. } | Value::Float { .. })
            | (FieldType::Str, Value::Str { .. })
            | (FieldType::Optional { .. }, Value::None) => Ok(()),
            (FieldType::Optional { item }, _) => self.check_value(value, item, ref_types),
            (FieldType::Enum { id }, Value::Enum { id: given, variant }) => {
                if id != given {
                    return Err(format!("expected a value of enum {id}, got one of {given}"));
                }
                match self.enum_number(id, variant) {
                    Some(_) => Ok(()),
                    None => Err(format!("enum {id} has no variant '{variant}'")),
                }
            }
            (FieldType::List { item }, Value::List { items }) => items
                .iter()
                .try_for_each(|element| self.check_value(element, item, ref_types)),
            (FieldType::Ref { target }, Value::Ref { kind, value: id }) => {
                match ref_types(*kind, id) {
                    None => Err(format!("refers to {kind} '{id}', which doesn't exist")),
                    Some(types) if types.contains(target) => Ok(()),
                    Some(_) => Err(format!("'{id}' is not a {target}")),
                }
            }
            _ => Err(format!(
                "expected {}, got {}",
                describe(declared),
                kind(value)
            )),
        }
    }
}

/// The type of a value, for messages.
pub fn kind(value: &Value) -> &'static str {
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

fn describe(declared: &FieldType) -> String {
    match declared {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::parse;

    fn parse_schemas(ir: &str) -> Schemas {
        let ir = parse(ir).unwrap();
        Schemas::build(&ir, &mut Vec::new())
    }

    const IR: &str = r#"{
        "ir_version": 7,
        "model": {"id": "m", "name": "M", "description": ""},
        "profile": null,
        "enums": [{"id": "e.Level", "variants": [
            {"name": "LOW", "value": 1}, {"name": "HIGH", "value": 3}]}],
        "schemas": [
            {"id": "a.Base", "mro": ["a.Base"], "fields": [
                {"name": "x", "type": {"type": "bool"}, "required": false,
                 "default": {"type": "bool", "value": true}}]},
            {"id": "a.Mid", "mro": ["a.Mid", "a.Base"], "fields": [
                {"name": "y", "type": {"type": "int"}, "required": false}]},
            {"id": "a.Leaf", "mro": ["a.Leaf", "a.Mid", "a.Base"], "fields": [
                {"name": "x", "type": {"type": "str"}, "required": false}]}
        ],
        "components": [], "boundaries": [], "assets": [], "controls": [], "assumptions": [],
        "elements": [], "rules": [], "manual_threats": [], "rating_scheme": {"id": "t.scheme", "kind": "composed", "levels": "e.Level", "factors": [{"name": "level", "scale": "e.Level"}], "level": {"op": "factor", "name": "level"}, "value": null}, "assessment": [],
        "lints": {"levels": {}, "untreated_risk_above": null}
    }"#;

    #[test]
    fn inherited_fields_and_the_nearest_declaration() {
        let schemas = parse_schemas(IR);
        assert!(schemas.is_schema("a.Leaf", "a.Base"));
        assert!(schemas.is_schema("a.Leaf", "a.Leaf"));
        assert!(!schemas.is_schema("a.Base", "a.Leaf"));
        assert!(!schemas.is_schema("a.Nothing", "a.Base"));
        assert_eq!(
            schemas.field("a.Mid", "x").unwrap().field_type,
            FieldType::Bool
        );
        assert_eq!(
            schemas.field("a.Leaf", "x").unwrap().field_type,
            FieldType::Str
        );
        assert_eq!(
            schemas.field("a.Leaf", "y").unwrap().field_type,
            FieldType::Int
        );
        assert!(schemas.field("a.Base", "y").is_none());
    }

    #[test]
    fn defaults_are_found_through_bases() {
        let schemas = parse_schemas(IR);
        let none = BTreeMap::new();
        assert_eq!(
            schemas.prop_value("a.Mid", &none, "x"),
            Some(&Value::Bool { value: true })
        );
        let set = BTreeMap::from([("x".to_owned(), Value::Bool { value: false })]);
        assert_eq!(
            schemas.prop_value("a.Mid", &set, "x"),
            Some(&Value::Bool { value: false })
        );
        assert_eq!(schemas.prop_value("a.Mid", &none, "y"), None);
    }

    #[test]
    fn enum_numbers() {
        let schemas = parse_schemas(IR);
        assert_eq!(schemas.enum_number("e.Level", "HIGH"), Some(3));
        assert_eq!(schemas.enum_number("e.Level", "EXTREME"), None);
        assert_eq!(schemas.enum_number("e.Other", "HIGH"), None);
    }

    #[test]
    fn values_are_checked_against_types() {
        let schemas = parse_schemas(IR);
        let no_refs = |_: RefKind, _: &str| None;
        let level = FieldType::Enum {
            id: "e.Level".into(),
        };
        let high = Value::Enum {
            id: "e.Level".into(),
            variant: "HIGH".into(),
        };
        assert!(schemas.check_value(&high, &level, &no_refs).is_ok());
        let list = FieldType::List {
            item: Box::new(level.clone()),
        };
        let bad = Value::List {
            items: vec![
                high.clone(),
                Value::Enum {
                    id: "e.Level".into(),
                    variant: "NO".into(),
                },
            ],
        };
        assert_eq!(
            schemas.check_value(&bad, &list, &no_refs),
            Err("enum e.Level has no variant 'NO'".into())
        );
        let optional = FieldType::Optional {
            item: Box::new(FieldType::Int),
        };
        assert!(
            schemas
                .check_value(&Value::None, &optional, &no_refs)
                .is_ok()
        );
        assert_eq!(
            schemas.check_value(&Value::Bool { value: true }, &optional, &no_refs),
            Err("expected int, got bool".into())
        );
        let types = ["t.A".to_owned()];
        let refs = |kind: RefKind, id: &str| {
            (kind == RefKind::Element && id == "x").then_some(types.as_slice())
        };
        let target = FieldType::Ref {
            target: "t.A".into(),
        };
        assert!(
            schemas
                .check_value(
                    &Value::Ref {
                        kind: RefKind::Element,
                        value: "x".into()
                    },
                    &target,
                    &refs
                )
                .is_ok()
        );
        let missing = |kind, value: &str| Value::Ref {
            kind,
            value: value.into(),
        };
        // An asset with the same ID is not the element.
        assert_eq!(
            schemas.check_value(&missing(RefKind::Asset, "x"), &target, &refs),
            Err("refers to asset 'x', which doesn't exist".into())
        );
        assert_eq!(
            schemas.check_value(&missing(RefKind::Element, "y"), &target, &refs),
            Err("refers to element 'y', which doesn't exist".into())
        );
    }

    #[test]
    fn fields_follow_the_given_mro_not_the_bases() {
        // Diamond(Left, Right) with Right redeclaring `tag`. Python's MRO is
        // Diamond, Left, Right, Base.
        let ir = r#"{
            "ir_version": 7,
            "model": {"id": "m", "name": "M", "description": ""},
            "profile": null, "enums": [],
            "schemas": [
                {"id": "Base", "mro": ["Base"], "fields": [
                    {"name": "tag", "type": {"type": "bool"}, "required": false}]},
                {"id": "Left", "mro": ["Left", "Base"], "fields": []},
                {"id": "Right", "mro": ["Right", "Base"], "fields": [
                    {"name": "tag", "type": {"type": "str"}, "required": false}]},
                {"id": "Diamond", "mro": ["Diamond", "Left", "Right", "Base"], "fields": []}
            ],
            "components": [], "boundaries": [], "assets": [], "controls": [], "assumptions": [],
        "elements": [], "rules": [], "manual_threats": [], "rating_scheme": {"id": "t.scheme", "kind": "composed", "levels": "e.Level", "factors": [{"name": "level", "scale": "e.Level"}], "level": {"op": "factor", "name": "level"}, "value": null}, "assessment": [],
        "lints": {"levels": {}, "untreated_risk_above": null}
        }"#;
        let schemas = parse_schemas(ir);
        assert_eq!(
            schemas.field("Diamond", "tag").unwrap().field_type,
            FieldType::Str
        );
        assert_eq!(
            schemas.field("Left", "tag").unwrap().field_type,
            FieldType::Bool
        );
    }
}
