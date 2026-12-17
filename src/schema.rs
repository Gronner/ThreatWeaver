//! Property schemas and enums: the vocabulary values are checked against.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::ir::{FieldDef, FieldType, Ir, SchemaDef, Value};
use crate::model::index_by;

/// A schema with everything it inherits, resolved once.
#[derive(Debug)]
struct Resolved {
    def: SchemaDef,
    /// The schema and all its bases.
    ancestors: HashSet<String>,
    /// Own and inherited fields. The nearest declaration wins.
    fields: HashMap<String, FieldDef>,
}

/// All schemas and enums of a model.
#[derive(Debug)]
pub struct Schemas {
    schemas: HashMap<String, Resolved>,
    enums: HashMap<String, BTreeMap<String, i64>>,
}

impl Schemas {
    /// Resolve schemas and enums. Duplicate IDs go to `problems`, and the first
    /// definition wins. Unknown bases are skipped here and reported by
    /// validation.
    pub fn build(ir: &Ir, problems: &mut Vec<String>) -> Self {
        let by_id = index_by("schema", &ir.schemas, |s| &s.id, problems);
        index_by("enum", &ir.enums, |e| &e.id, problems);

        let mut schemas = HashMap::new();
        for (id, &index) in &by_id {
            let mut chain: Vec<&SchemaDef> = Vec::new();
            collect(ir, &by_id, id, &mut chain);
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
                    def: ir.schemas[index].clone(),
                    ancestors: chain.iter().map(|s| s.id.clone()).collect(),
                    fields,
                },
            );
        }

        let mut enums: HashMap<String, BTreeMap<String, i64>> = HashMap::new();
        for def in &ir.enums {
            enums.entry(def.id.clone()).or_insert_with(|| {
                def.variants
                    .iter()
                    .map(|v| (v.name.clone(), v.value))
                    .collect()
            });
        }
        Self { schemas, enums }
    }

    pub fn get(&self, id: &str) -> Option<&SchemaDef> {
        self.schemas.get(id).map(|r| &r.def)
    }

    /// Whether `schema` is `of` or derives from it.
    pub fn is_schema(&self, schema: &str, of: &str) -> bool {
        self.schemas
            .get(schema)
            .is_some_and(|r| r.ancestors.contains(of))
    }

    /// The declaration of a property, looked up on a schema and its bases.
    pub fn field(&self, schema: &str, name: &str) -> Option<&FieldDef> {
        self.schemas.get(schema)?.fields.get(name)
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
    /// points to, or `None` if there is none.
    pub fn check_value<'a>(
        &self,
        value: &Value,
        ty: &FieldType,
        ref_types: &dyn Fn(&str) -> Option<&'a [String]>,
    ) -> Result<(), String> {
        match (ty, value) {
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
                .try_for_each(|v| self.check_value(v, item, ref_types)),
            (FieldType::Ref { target }, Value::Ref { value: id }) => match ref_types(id) {
                None => Err(format!("refers to '{id}', which doesn't exist")),
                Some(types) if types.contains(target) => Ok(()),
                Some(_) => Err(format!("'{id}' is not a {target}")),
            },
            _ => Err(format!("expected {}, got {}", describe(ty), kind(value))),
        }
    }
}

/// `id` and its bases, depth first, each once. Unknown IDs are skipped.
fn collect<'a>(ir: &'a Ir, by_id: &HashMap<String, usize>, id: &str, out: &mut Vec<&'a SchemaDef>) {
    let Some(&index) = by_id.get(id) else {
        return;
    };
    let schema = &ir.schemas[index];
    if out.iter().any(|s| s.id == schema.id) {
        return;
    }
    out.push(schema);
    for base in &schema.bases {
        collect(ir, by_id, base, out);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::parse;

    fn schemas(ir: &str) -> Schemas {
        let ir = parse(ir).unwrap();
        Schemas::build(&ir, &mut Vec::new())
    }

    const IR: &str = r#"{
        "ir_version": 1,
        "model": {"id": "m", "name": "M", "description": ""},
        "profile": null,
        "enums": [{"id": "e.Level", "variants": [
            {"name": "LOW", "value": 1}, {"name": "HIGH", "value": 3}]}],
        "schemas": [
            {"id": "a.Base", "bases": [], "fields": [
                {"name": "x", "type": {"type": "bool"}, "required": false,
                 "default": {"type": "bool", "value": true}}]},
            {"id": "a.Mid", "bases": ["a.Base"], "fields": [
                {"name": "y", "type": {"type": "int"}, "required": false}]},
            {"id": "a.Leaf", "bases": ["a.Mid"], "fields": [
                {"name": "x", "type": {"type": "str"}, "required": false}]}
        ],
        "components": [], "boundaries": [], "assets": [], "elements": [], "rules": []
    }"#;

    #[test]
    fn inherited_fields_and_the_nearest_declaration() {
        let s = schemas(IR);
        assert!(s.is_schema("a.Leaf", "a.Base"));
        assert!(s.is_schema("a.Leaf", "a.Leaf"));
        assert!(!s.is_schema("a.Base", "a.Leaf"));
        assert!(!s.is_schema("a.Nothing", "a.Base"));
        assert_eq!(s.field("a.Mid", "x").unwrap().ty, FieldType::Bool);
        assert_eq!(s.field("a.Leaf", "x").unwrap().ty, FieldType::Str);
        assert_eq!(s.field("a.Leaf", "y").unwrap().ty, FieldType::Int);
        assert!(s.field("a.Base", "y").is_none());
    }

    #[test]
    fn defaults_are_found_through_bases() {
        let s = schemas(IR);
        let none = BTreeMap::new();
        assert_eq!(
            s.prop_value("a.Mid", &none, "x"),
            Some(&Value::Bool { value: true })
        );
        let set = BTreeMap::from([("x".to_owned(), Value::Bool { value: false })]);
        assert_eq!(
            s.prop_value("a.Mid", &set, "x"),
            Some(&Value::Bool { value: false })
        );
        assert_eq!(s.prop_value("a.Mid", &none, "y"), None);
    }

    #[test]
    fn enum_numbers() {
        let s = schemas(IR);
        assert_eq!(s.enum_number("e.Level", "HIGH"), Some(3));
        assert_eq!(s.enum_number("e.Level", "EXTREME"), None);
        assert_eq!(s.enum_number("e.Other", "HIGH"), None);
    }

    #[test]
    fn values_are_checked_against_types() {
        let s = schemas(IR);
        let no_refs = |_: &str| None;
        let level = FieldType::Enum {
            id: "e.Level".into(),
        };
        let high = Value::Enum {
            id: "e.Level".into(),
            variant: "HIGH".into(),
        };
        assert!(s.check_value(&high, &level, &no_refs).is_ok());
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
            s.check_value(&bad, &list, &no_refs),
            Err("enum e.Level has no variant 'NO'".into())
        );
        let optional = FieldType::Optional {
            item: Box::new(FieldType::Int),
        };
        assert!(s.check_value(&Value::None, &optional, &no_refs).is_ok());
        assert_eq!(
            s.check_value(&Value::Bool { value: true }, &optional, &no_refs),
            Err("expected int, got bool".into())
        );
        let types = ["t.A".to_owned()];
        let refs = |id: &str| (id == "x").then_some(types.as_slice());
        let target = FieldType::Ref {
            target: "t.A".into(),
        };
        assert!(
            s.check_value(&Value::Ref { value: "x".into() }, &target, &refs)
                .is_ok()
        );
        assert_eq!(
            s.check_value(&Value::Ref { value: "y".into() }, &target, &refs),
            Err("refers to 'y', which doesn't exist".into())
        );
    }
}
