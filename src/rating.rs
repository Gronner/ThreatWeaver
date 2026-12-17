//! Rating schemes: what a rating consists of and how its risk level follows.
//!
//! M0 knows one scheme kind, `simple`. Its single factor, `level`, is the risk
//! level itself. The scale of the level is an enum of the IR. Its variants are
//! ordered by their numbers, the weights.

use crate::ir::RatingSchemeDefinition;
use crate::schema::Schemas;

/// The kind of the simple scheme.
pub const SIMPLE: &str = "simple";

/// The factor of the simple scheme.
pub const LEVEL: &str = "level";

/// The kinds of rating schemes the core implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The level is assigned directly.
    Simple,
}

impl Kind {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            SIMPLE => Some(Self::Simple),
            _ => None,
        }
    }

    /// The names of the factors of a scheme of this kind.
    pub fn factors(self) -> &'static [&'static str] {
        match self {
            Self::Simple => &[LEVEL],
        }
    }
}

/// A rating scheme that passed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scheme {
    pub id: String,
    pub kind: Kind,
    /// The ID of the enum of the risk levels.
    pub levels: String,
}

impl Scheme {
    /// Check the definition against the enums. Returns all problems.
    pub fn resolve(
        definition: &RatingSchemeDefinition,
        schemas: &Schemas,
    ) -> Result<Self, Vec<String>> {
        let mut problems = Vec::new();
        let kind = Kind::parse(&definition.kind);
        if kind.is_none() {
            problems.push(format!(
                "rating scheme '{}': unknown kind '{}'",
                definition.id, definition.kind
            ));
        }
        match schemas.enum_variants(&definition.levels) {
            None => problems.push(format!(
                "rating scheme '{}': unknown level scale '{}'",
                definition.id, definition.levels
            )),
            Some(variants) if variants.is_empty() => problems.push(format!(
                "rating scheme '{}': the level scale '{}' has no variants",
                definition.id, definition.levels
            )),
            Some(_) => {}
        }
        match kind {
            Some(kind) if problems.is_empty() => Ok(Self {
                id: definition.id.clone(),
                kind,
                levels: definition.levels.clone(),
            }),
            _ => Err(problems),
        }
    }

    /// The names of the factors, in the order a rating lists them.
    pub fn factors(&self) -> &'static [&'static str] {
        self.kind.factors()
    }

    /// The ID of the enum of a factor, if the scheme has the factor.
    pub fn factor_scale(&self, name: &str) -> Option<&str> {
        match self.kind {
            Kind::Simple => (name == LEVEL).then_some(self.levels.as_str()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schemas_with(levels: &[(&str, i64)]) -> Schemas {
        let ir = crate::ir::parse(
            &serde_json::json!({
                "ir_version": 2,
                "model": {"id": "m", "name": "M", "description": ""},
                "profile": null,
                "enums": [{"id": "e.Levels", "variants": levels.iter()
                    .map(|(name, value)| serde_json::json!({"name": name, "value": value}))
                    .collect::<Vec<_>>()}],
                "schemas": [], "components": [], "boundaries": [], "assets": [],
                "controls": [], "elements": [], "rules": [], "rating_scheme": null,
                "assessment": []
            })
            .to_string(),
        )
        .unwrap();
        Schemas::build(&ir, &mut Vec::new())
    }

    fn definition(kind: &str, levels: &str) -> RatingSchemeDefinition {
        RatingSchemeDefinition {
            id: "s".into(),
            kind: kind.into(),
            levels: levels.into(),
        }
    }

    #[test]
    fn the_simple_scheme_has_the_level_as_its_only_factor() {
        let schemas = schemas_with(&[("NONE", 0), ("LOW", 1)]);
        let scheme = Scheme::resolve(&definition("simple", "e.Levels"), &schemas).unwrap();
        assert_eq!(scheme.factors(), ["level"]);
        assert_eq!(scheme.factor_scale("level"), Some("e.Levels"));
        assert_eq!(scheme.factor_scale("impact"), None);
    }

    #[test]
    fn kind_and_scale_are_checked_together() {
        let schemas = schemas_with(&[("NONE", 0)]);
        assert_eq!(
            Scheme::resolve(&definition("matrix", "e.Nothing"), &schemas).unwrap_err(),
            [
                "rating scheme 's': unknown kind 'matrix'",
                "rating scheme 's': unknown level scale 'e.Nothing'"
            ]
        );
        let empty = schemas_with(&[]);
        assert_eq!(
            Scheme::resolve(&definition("simple", "e.Levels"), &empty).unwrap_err(),
            ["rating scheme 's': the level scale 'e.Levels' has no variants"]
        );
    }
}
