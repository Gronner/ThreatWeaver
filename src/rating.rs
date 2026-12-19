//! Rating schemes: what a rating consists of and how its risk level follows.
//!
//! M0 knows one scheme kind, `simple`. Its single factor, `level`, is the risk
//! level itself. The scale of the level is an enum of the IR. Its variants are
//! ordered by their numbers, the weights.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::ir::{FactorDefinition, RatingDefinition, RatingSchemeDefinition, Value};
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

/// One factor of a rating, with the scale member it has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FactorResult {
    /// The ID of the enum of the factor.
    pub scale: String,
    pub variant: String,
    /// The number of the variant. Variants are ordered by it.
    pub weight: i64,
    pub rationale: Option<String>,
    /// Whether a residual changed the factor. Always `false` in a rating.
    pub changed: bool,
}

/// The risk level of a rating.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LevelResult {
    pub scale: String,
    pub variant: String,
    pub weight: i64,
}

/// A rating, or a residual, with the risk level the scheme computes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RatingResult {
    pub factors: BTreeMap<String, FactorResult>,
    pub level: LevelResult,
}

/// Replace the factors `changes` gives, and mark them as changed. The other
/// factors keep their value and their rationale.
pub fn replace_factors(
    base: &BTreeMap<String, FactorResult>,
    changes: &BTreeMap<String, FactorResult>,
) -> BTreeMap<String, FactorResult> {
    let mut factors = base.clone();
    for (name, change) in changes {
        factors.insert(
            name.clone(),
            FactorResult {
                changed: true,
                ..change.clone()
            },
        );
    }
    factors
}

impl Scheme {
    /// The variant of the lowest level: the smallest number, the name breaks a
    /// tie. Not the first by position and not the one called `NONE`.
    fn lowest_level(&self, schemas: &Schemas) -> Option<LevelResult> {
        let variants = schemas.enum_variants(&self.levels)?;
        let (variant, weight) =
            variants
                .iter()
                .min_by(|(left_name, left), (right_name, right)| {
                    (left, left_name).cmp(&(right, right_name))
                })?;
        Some(LevelResult {
            scale: self.levels.clone(),
            variant: variant.clone(),
            weight: *weight,
        })
    }

    /// The risk level the scheme computes from the factors.
    fn level_of(&self, factors: &BTreeMap<String, FactorResult>) -> Option<LevelResult> {
        match self.kind {
            Kind::Simple => factors.get(LEVEL).map(|factor| LevelResult {
                scale: factor.scale.clone(),
                variant: factor.variant.clone(),
                weight: factor.weight,
            }),
        }
    }

    fn result(&self, factors: BTreeMap<String, FactorResult>) -> Option<RatingResult> {
        let level = self.level_of(&factors)?;
        Some(RatingResult { factors, level })
    }

    /// The factors of a validated rating or residual.
    fn factor_results(
        &self,
        schemas: &Schemas,
        definition: &RatingDefinition,
    ) -> BTreeMap<String, FactorResult> {
        definition
            .factors
            .iter()
            .filter_map(|(name, factor)| Some((name.clone(), factor_result(schemas, factor)?)))
            .collect()
    }

    /// The rating the definition describes, with its risk level.
    pub fn rating(&self, schemas: &Schemas, definition: &RatingDefinition) -> Option<RatingResult> {
        self.result(self.factor_results(schemas, definition))
    }

    /// `base` with the factors of `changes` replaced.
    pub fn residual(
        &self,
        schemas: &Schemas,
        base: &RatingResult,
        changes: &RatingDefinition,
    ) -> Option<RatingResult> {
        let changes = self.factor_results(schemas, changes);
        self.result(replace_factors(&base.factors, &changes))
    }

    /// The residual of an elimination that gives none: the lowest risk level.
    /// Without a rating, the lowest level is the whole rating.
    pub fn eliminated(
        &self,
        schemas: &Schemas,
        base: Option<&RatingResult>,
    ) -> Option<RatingResult> {
        let lowest = self.lowest_level(schemas)?;
        let changes = match self.kind {
            Kind::Simple => BTreeMap::from([(
                LEVEL.to_owned(),
                FactorResult {
                    scale: lowest.scale,
                    variant: lowest.variant,
                    weight: lowest.weight,
                    rationale: None,
                    changed: true,
                },
            )]),
        };
        let factors = match base {
            Some(base) => replace_factors(&base.factors, &changes),
            None => changes,
        };
        self.result(factors)
    }
}

/// A factor of a validated rating. `None` if its value isn't an enum value.
fn factor_result(schemas: &Schemas, factor: &FactorDefinition) -> Option<FactorResult> {
    let Value::Enum { id, variant } = &factor.value else {
        return None;
    };
    Some(FactorResult {
        scale: id.clone(),
        variant: variant.clone(),
        weight: schemas.enum_number(id, variant)?,
        rationale: factor.rationale.clone(),
        changed: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schemas_with(levels: &[(&str, i64)]) -> Schemas {
        let ir = crate::ir::parse(
            &serde_json::json!({
                "ir_version": 5,
                "model": {"id": "m", "name": "M", "description": ""},
                "profile": null,
                "enums": [{"id": "e.Levels", "variants": levels.iter()
                    .map(|(name, value)| serde_json::json!({"name": name, "value": value}))
                    .collect::<Vec<_>>()}],
                "schemas": [], "components": [], "boundaries": [], "assets": [],
                "controls": [], "assumptions": [], "elements": [], "rules": [], "manual_threats": [],
                "rating_scheme": null,
                "assessment": [],
                "lints": {"levels": {}, "untreated_risk_above": null}
            })
            .to_string(),
        )
        .unwrap();
        Schemas::build(&ir, &mut Vec::new())
    }

    fn factor(variant: &str, weight: i64, rationale: Option<&str>) -> FactorResult {
        FactorResult {
            scale: "e.Levels".into(),
            variant: variant.into(),
            weight,
            rationale: rationale.map(str::to_owned),
            changed: false,
        }
    }

    fn definition_with(levels: &[(&str, &str, Option<&str>)]) -> RatingDefinition {
        RatingDefinition {
            factors: levels
                .iter()
                .map(|(name, variant, rationale)| {
                    (
                        (*name).to_owned(),
                        FactorDefinition {
                            value: Value::Enum {
                                id: "e.Levels".into(),
                                variant: (*variant).into(),
                            },
                            rationale: rationale.map(str::to_owned),
                        },
                    )
                })
                .collect(),
        }
    }

    fn simple() -> (Scheme, Schemas) {
        // The lowest level is neither the first variant nor called NONE.
        let schemas = schemas_with(&[("HIGH", 3), ("LOWEST", -1), ("MID", 2), ("LOW", 1)]);
        let scheme = Scheme::resolve(&definition("simple", "e.Levels"), &schemas).unwrap();
        (scheme, schemas)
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

    #[test]
    fn the_level_of_the_simple_scheme_is_its_factor() {
        let (scheme, schemas) = simple();
        let rating = scheme
            .rating(&schemas, &definition_with(&[("level", "MID", Some("why"))]))
            .unwrap();
        assert_eq!(rating.level.variant, "MID");
        assert_eq!(rating.level.weight, 2);
        assert_eq!(rating.level.scale, "e.Levels");
        assert_eq!(rating.factors["level"], factor("MID", 2, Some("why")));
        assert!(!rating.factors["level"].changed);
    }

    #[test]
    fn a_residual_replaces_only_what_it_gives() {
        let (scheme, schemas) = simple();
        let base = scheme
            .rating(
                &schemas,
                &definition_with(&[("level", "HIGH", Some("before"))]),
            )
            .unwrap();
        // The empty residual keeps the level, and marks nothing.
        let kept = scheme
            .residual(&schemas, &base, &definition_with(&[]))
            .unwrap();
        assert_eq!(kept, base);
        let lower = scheme
            .residual(&schemas, &base, &definition_with(&[("level", "LOW", None)]))
            .unwrap();
        assert_eq!(lower.level.variant, "LOW");
        assert_eq!(
            lower.factors["level"],
            FactorResult {
                changed: true,
                ..factor("LOW", 1, None)
            }
        );
        // The rating is untouched.
        assert!(!base.factors["level"].changed);
    }

    #[test]
    fn factors_are_replaced_one_by_one() {
        // The simple scheme has one factor, so this is tested on the maps.
        let base = BTreeMap::from([
            ("impact".to_owned(), factor("HIGH", 3, Some("impact why"))),
            (
                "likelihood".to_owned(),
                factor("MID", 2, Some("likelihood why")),
            ),
        ]);
        let changes = BTreeMap::from([("likelihood".to_owned(), factor("LOW", 1, None))]);
        let residual = replace_factors(&base, &changes);
        assert_eq!(residual["impact"], base["impact"]);
        assert_eq!(
            residual["likelihood"],
            FactorResult {
                changed: true,
                ..factor("LOW", 1, None)
            }
        );
        assert!(replace_factors(&base, &BTreeMap::new()) == base);
        let both = BTreeMap::from([
            ("impact".to_owned(), factor("LOW", 1, None)),
            ("likelihood".to_owned(), factor("LOW", 1, None)),
        ]);
        assert!(
            replace_factors(&base, &both)
                .values()
                .all(|factor| factor.changed)
        );
    }

    #[test]
    fn an_elimination_goes_to_the_lowest_level_by_weight() {
        let (scheme, schemas) = simple();
        let base = scheme
            .rating(
                &schemas,
                &definition_with(&[("level", "HIGH", Some("before"))]),
            )
            .unwrap();
        let with_rating = scheme.eliminated(&schemas, Some(&base)).unwrap();
        assert_eq!(with_rating.level.variant, "LOWEST");
        assert_eq!(with_rating.level.weight, -1);
        assert!(with_rating.factors["level"].changed);
        let without = scheme.eliminated(&schemas, None).unwrap();
        assert_eq!(without, with_rating);
        assert_eq!(without.factors["level"].rationale, None);
    }

    #[test]
    fn the_lowest_level_breaks_a_tie_by_name() {
        let schemas = schemas_with(&[("B", 0), ("A", 0), ("C", 1)]);
        let scheme = Scheme::resolve(&definition("simple", "e.Levels"), &schemas).unwrap();
        assert_eq!(scheme.lowest_level(&schemas).unwrap().variant, "A");
    }
}
