//! Rating schemes: what a rating consists of and how its risk level and risk
//! value follow (chapter 8.6).
//!
//! A `composed` scheme gets its level, and optionally its value, from a tree
//! of combination steps ([`steps`]). The simple scheme and the matrix are
//! written in it. The scales of the factors are enums of the IR. Their
//! variants are ordered by their numbers, the weights.

pub mod cvss;
mod steps;

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::ir::{FactorDefinition, RatingDefinition, RatingSchemeDefinition, Step, Value};
use crate::schema::Schemas;
pub use steps::ordered_variants;
use steps::{Checker, Evaluated, evaluate};

/// The kind of the schemes written in the combination vocabulary.
pub const COMPOSED: &str = "composed";

/// The kinds of rating schemes the core implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The level, and the value, come from steps of the vocabulary.
    Composed,
    /// CVSS v3.1 Base metrics, scored by the `cvss` crate.
    Cvss31,
    /// CVSS v4.0 Base metrics, scored by the `cvss` crate.
    Cvss40,
}

impl Kind {
    /// The kind with this name in the IR.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            COMPOSED => Some(Self::Composed),
            name => match cvss::version_of_kind(name)?.module {
                "cvss31" => Some(Self::Cvss31),
                _ => Some(Self::Cvss40),
            },
        }
    }

    /// The CVSS table, for the CVSS kinds.
    pub fn cvss(self) -> Option<&'static cvss::Version> {
        match self {
            Self::Composed => None,
            Self::Cvss31 => Some(&cvss::V31),
            Self::Cvss40 => Some(&cvss::V40),
        }
    }
}

/// A factor of a scheme: its name and the ID of its scale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemeFactor {
    pub name: String,
    pub scale: String,
}

/// A rating scheme that passed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scheme {
    pub id: String,
    pub kind: Kind,
    /// The ID of the enum of the risk levels.
    pub levels: String,
    /// In the order of the rating class's fields.
    pub factors: Vec<SchemeFactor>,
    /// The step that gives the level, `None` for the CVSS kinds.
    level: Option<Step>,
    /// The step that gives the value. A CVSS scheme has a value without it.
    value: Option<Step>,
}

impl Scheme {
    /// Check the definition against the enums. Returns all problems.
    pub fn resolve(
        definition: &RatingSchemeDefinition,
        schemas: &Schemas,
    ) -> Result<Self, Vec<String>> {
        let id = &definition.id;
        let mut problems = Vec::new();
        let kind = Kind::parse(&definition.kind);
        if kind.is_none() {
            problems.push(format!(
                "rating scheme '{id}': unknown kind '{}'",
                definition.kind
            ));
        }
        let mut scales: BTreeSet<String> = BTreeSet::new();
        match schemas.enum_variants(&definition.levels) {
            None => problems.push(format!(
                "rating scheme '{id}': unknown level scale '{}'",
                definition.levels
            )),
            Some(variants) if variants.is_empty() => problems.push(format!(
                "rating scheme '{id}': the level scale '{}' has no variants",
                definition.levels
            )),
            Some(_) => {
                scales.insert(definition.levels.clone());
            }
        }
        let mut factors: BTreeMap<String, String> = BTreeMap::new();
        for factor in &definition.factors {
            if factors.contains_key(&factor.name) {
                problems.push(format!(
                    "rating scheme '{id}': factor '{}' is listed twice",
                    factor.name
                ));
                continue;
            }
            match schemas.enum_variants(&factor.scale) {
                None => problems.push(format!(
                    "rating scheme '{id}': unknown scale '{}' of factor '{}'",
                    factor.scale, factor.name
                )),
                Some(variants) if variants.is_empty() => problems.push(format!(
                    "rating scheme '{id}': the scale '{}' of factor '{}' has no variants",
                    factor.scale, factor.name
                )),
                Some(_) => {
                    scales.insert(factor.scale.clone());
                }
            }
            factors.insert(factor.name.clone(), factor.scale.clone());
        }
        let mut steps_ok = problems.is_empty();
        if let Some(version) = kind.and_then(Kind::cvss)
            && problems.is_empty()
        {
            problems.extend(check_cvss(definition, version, schemas));
            steps_ok = problems.is_empty();
        }
        if kind == Some(Kind::Composed) && problems.is_empty() {
            let mut used = BTreeSet::new();
            let mut checker = Checker {
                scheme: id,
                schemas,
                factors: &factors,
                problems: &mut problems,
                used: &mut used,
                scales: &mut scales,
            };
            match &definition.level {
                None => checker.problems.push(format!(
                    "rating scheme '{id}': a composed scheme needs a level"
                )),
                Some(step) => match checker.check("level", step) {
                    Some(checked) if checked.member_scale() == Some(&definition.levels) => {}
                    Some(_) => checker.problems.push(format!(
                        "rating scheme '{id}', level: the level must give a member of the \
                         level scale '{}'",
                        definition.levels
                    )),
                    None => {}
                },
            }
            if let Some(step) = &definition.value
                && let Some(checked) = checker.check("value", step)
                && checked.member_scale().is_some()
            {
                checker.problems.push(format!(
                    "rating scheme '{id}', value: the value must give a number, not a member"
                ));
            }
            steps_ok = checker.problems.is_empty();
            if steps_ok {
                for name in factors.keys() {
                    if !used.contains(name) {
                        problems.push(format!(
                            "rating scheme '{id}': factor '{name}' is used by neither the level \
                             nor the value"
                        ));
                    }
                }
            }
        }
        for scale in &scales {
            problems.extend(equal_weights(id, scale, schemas));
        }
        match kind {
            Some(kind) if problems.is_empty() && steps_ok => Ok(Self {
                id: id.clone(),
                kind,
                levels: definition.levels.clone(),
                factors: definition
                    .factors
                    .iter()
                    .map(|factor| SchemeFactor {
                        name: factor.name.clone(),
                        scale: factor.scale.clone(),
                    })
                    .collect(),
                level: definition.level.clone(),
                value: definition.value.clone(),
            }),
            _ => Err(problems),
        }
    }

    /// The names of the factors, in the order a rating lists them.
    pub fn factor_names(&self) -> impl Iterator<Item = &str> {
        self.factors.iter().map(|factor| factor.name.as_str())
    }

    /// The ID of the enum of a factor, if the scheme has the factor.
    pub fn factor_scale(&self, name: &str) -> Option<&str> {
        self.factors
            .iter()
            .find(|factor| factor.name == name)
            .map(|factor| factor.scale.as_str())
    }

    /// Whether the scheme computes a risk value.
    pub fn has_value(&self) -> bool {
        self.value.is_some() || self.kind.cvss().is_some()
    }
}

/// The problems of a CVSS scheme: it has the factors of the table with the
/// scales of the table, the level scale `RiskLevel`, and no steps.
fn check_cvss(
    definition: &RatingSchemeDefinition,
    version: &cvss::Version,
    schemas: &Schemas,
) -> Vec<String> {
    let id = &definition.id;
    let mut problems = Vec::new();
    if definition.level.is_some() || definition.value.is_some() {
        problems.push(format!(
            "rating scheme '{id}': a '{}' scheme has no level and no value steps",
            version.kind
        ));
    }
    if definition.levels != cvss::LEVELS {
        problems.push(format!(
            "rating scheme '{id}': the level scale of a '{}' scheme is '{}', got '{}'",
            version.kind,
            cvss::LEVELS,
            definition.levels
        ));
    } else if let Some(variants) = schemas.enum_variants(&definition.levels)
        && !has_variants(variants, cvss::LEVEL_WEIGHTS)
    {
        problems.push(format!(
            "rating scheme '{id}': the level scale '{}' differs from the table of '{}'",
            definition.levels, version.kind
        ));
    }
    let expected: Vec<&str> = version.metrics.iter().map(|metric| metric.field).collect();
    let given: Vec<&str> = definition
        .factors
        .iter()
        .map(|factor| factor.name.as_str())
        .collect();
    if given != expected {
        problems.push(format!(
            "rating scheme '{id}': the factors of a '{}' scheme are {}, got {}",
            version.kind,
            quoted(&expected),
            quoted(&given)
        ));
        return problems;
    }
    for (metric, factor) in version.metrics.iter().zip(&definition.factors) {
        let scale = version.scale_id(metric.scale);
        if factor.scale != scale {
            problems.push(format!(
                "rating scheme '{id}': the scale of factor '{}' is '{scale}', got '{}'",
                factor.name, factor.scale
            ));
            continue;
        }
        let Some(variants) = schemas.enum_variants(&scale) else {
            continue;
        };
        let wanted = metric.values.iter().map(|value| (value.member, value.rank));
        if !has_variants(variants, wanted) {
            problems.push(format!(
                "rating scheme '{id}': the scale '{scale}' differs from the table of '{}'",
                version.kind
            ));
        }
    }
    problems
}

/// Whether a scale has exactly these variants with these weights.
fn has_variants<'a>(
    variants: &BTreeMap<String, i64>,
    wanted: impl IntoIterator<Item = (&'a str, i64)>,
) -> bool {
    let wanted: BTreeMap<&str, i64> = wanted.into_iter().collect();
    variants
        .iter()
        .map(|(name, weight)| (name.as_str(), *weight))
        .eq(wanted)
}

/// Names in quotes, for messages.
fn quoted(names: &[&str]) -> String {
    names
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A problem for every pair of variants with the same weight. Weights are
/// unique, so the lowest level and the order of a scale are well defined.
fn equal_weights(scheme: &str, scale: &str, schemas: &Schemas) -> Vec<String> {
    let mut by_weight: BTreeMap<i64, Vec<&str>> = BTreeMap::new();
    for (name, weight) in schemas.enum_variants(scale).into_iter().flatten() {
        by_weight.entry(*weight).or_default().push(name);
    }
    by_weight
        .into_iter()
        .filter(|(_, names)| names.len() > 1)
        .map(|(weight, names)| {
            let quoted: Vec<String> = names.iter().map(|name| format!("'{name}'")).collect();
            format!(
                "rating scheme '{scheme}': the scale '{scale}' gives the variants {} the same \
                 weight {weight}",
                quoted.join(", ")
            )
        })
        .collect()
}

/// The risk value as a number of billionths, to compare values exactly. `None`
/// for a string that isn't a decimal number with at most nine decimals.
fn value_number(text: &str) -> Option<i128> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    if whole.is_empty()
        || fraction.len() > 9
        || !whole
            .chars()
            .chain(fraction.chars())
            .all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let whole: i128 = whole.parse().ok()?;
    let fraction: i128 = format!("{fraction:0<9}").parse().ok()?;
    let magnitude = whole * 1_000_000_000 + fraction;
    Some(if negative { -magnitude } else { magnitude })
}

/// One factor of a rating, with the scale member it has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FactorResult {
    pub name: String,
    /// The ID of the enum of the factor.
    pub scale: String,
    pub variant: String,
    /// The number of the variant. Variants are ordered by it.
    pub weight: i64,
    pub rationale: Option<String>,
    /// Whether the residual gives this factor, even with the same value. Always
    /// `false` in a rating.
    pub changed: bool,
}

/// The risk level of a rating.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LevelResult {
    pub scale: String,
    pub variant: String,
    pub weight: i64,
}

/// A rating, or a residual, with the risk level and value the scheme computes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RatingResult {
    /// In the order of the scheme. Empty for the residual of an elimination.
    pub factors: Vec<FactorResult>,
    pub level: LevelResult,
    /// The risk value as a decimal string, `None` if the scheme has none.
    pub value: Option<String>,
    /// The vector string of a CVSS rating, otherwise `None`.
    pub vector: Option<String>,
}

impl RatingResult {
    /// Whether this result is above `other`: a higher level, or the same level
    /// and a higher risk value (a CVSS score of 7.5 after 7.3).
    pub fn is_above(&self, other: &Self) -> bool {
        match self.level.weight.cmp(&other.level.weight) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => {
                match (
                    self.value.as_deref().and_then(value_number),
                    other.value.as_deref().and_then(value_number),
                ) {
                    (Some(own), Some(theirs)) => own > theirs,
                    _ => false,
                }
            }
        }
    }
}

impl Scheme {
    /// The variant of the lowest level: the smallest weight. Weights are
    /// unique, which validation checks.
    fn lowest_level(&self, schemas: &Schemas) -> Option<LevelResult> {
        let (variant, weight) = schemas
            .enum_variants(&self.levels)?
            .iter()
            .min_by_key(|(_, weight)| **weight)?;
        Some(LevelResult {
            scale: self.levels.clone(),
            variant: variant.clone(),
            weight: *weight,
        })
    }

    /// The level and the value the scheme computes from the factors.
    fn result(&self, schemas: &Schemas, factors: Vec<FactorResult>) -> Option<RatingResult> {
        if let Some(version) = self.kind.cvss() {
            return self.cvss_result(version, schemas, factors);
        }
        let Evaluated::Member {
            scale,
            variant,
            weight,
        } = evaluate(self.level.as_ref()?, &factors, schemas)?
        else {
            return None;
        };
        let value = match &self.value {
            None => None,
            Some(step) => match evaluate(step, &factors, schemas)? {
                Evaluated::Number(number) => Some(number.to_string()),
                Evaluated::Member { .. } => return None,
            },
        };
        Some(RatingResult {
            factors,
            level: LevelResult {
                scale,
                variant,
                weight,
            },
            value,
            vector: None,
        })
    }

    /// The vector string of the factors, the score the crate gives it, and the
    /// level of that score.
    fn cvss_result(
        &self,
        version: &cvss::Version,
        schemas: &Schemas,
        factors: Vec<FactorResult>,
    ) -> Option<RatingResult> {
        let vector = version.vector(|field| {
            factors
                .iter()
                .find(|factor| factor.name == field)
                .map(|factor| factor.variant.as_str())
        })?;
        let (value, tenths) = cvss::format_score(version.score(&vector)?);
        let variant = cvss::level_name(tenths);
        Some(RatingResult {
            level: LevelResult {
                scale: self.levels.clone(),
                variant: variant.to_owned(),
                weight: schemas.enum_number(&self.levels, variant)?,
            },
            factors,
            value: Some(value),
            vector: Some(vector),
        })
    }

    /// The rating the definition describes, with its risk level and value.
    pub fn rating(&self, schemas: &Schemas, definition: &RatingDefinition) -> Option<RatingResult> {
        let factors = self
            .factors
            .iter()
            .map(|factor| {
                factor_result(
                    schemas,
                    &factor.name,
                    definition.factors.get(&factor.name)?,
                    false,
                )
            })
            .collect::<Option<Vec<_>>>()?;
        self.result(schemas, factors)
    }

    /// `base` with the factors of `changes` replaced and marked as changed, even
    /// if the value is the same. The other factors keep their value and their
    /// rationale.
    pub fn residual(
        &self,
        schemas: &Schemas,
        base: &RatingResult,
        changes: &RatingDefinition,
    ) -> Option<RatingResult> {
        let factors = base
            .factors
            .iter()
            .map(|factor| match changes.factors.get(&factor.name) {
                Some(change) => factor_result(schemas, &factor.name, change, true),
                None => Some(factor.clone()),
            })
            .collect::<Option<Vec<_>>>()?;
        self.result(schemas, factors)
    }

    /// The residual of an elimination that gives none: no factors, the lowest
    /// level and no value, for every scheme. The cause is gone, so there is
    /// nothing to rate.
    pub fn eliminated(&self, schemas: &Schemas) -> Option<RatingResult> {
        Some(RatingResult {
            factors: Vec::new(),
            level: self.lowest_level(schemas)?,
            value: None,
            vector: None,
        })
    }
}

/// A factor of a validated rating. `None` if its value isn't an enum value.
fn factor_result(
    schemas: &Schemas,
    name: &str,
    factor: &FactorDefinition,
    changed: bool,
) -> Option<FactorResult> {
    let Value::Enum { id, variant } = &factor.value else {
        return None;
    };
    Some(FactorResult {
        name: name.to_owned(),
        scale: id.clone(),
        variant: variant.clone(),
        weight: schemas.enum_number(id, variant)?,
        rationale: factor.rationale.clone(),
        changed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(variant: &str, weight: i64, value: Option<&str>) -> RatingResult {
        RatingResult {
            factors: Vec::new(),
            level: LevelResult {
                scale: "e.Level".into(),
                variant: variant.into(),
                weight,
            },
            value: value.map(str::to_owned),
            vector: None,
        }
    }

    #[test]
    fn values_compare_as_numbers_not_as_text() {
        assert!(value_number("10") > value_number("9"));
        assert!(value_number("7.5") > value_number("7.3"));
        assert_eq!(value_number("9"), value_number("9.0"));
        assert!(value_number("-1") < value_number("0"));
        assert!(value_number("0.1") > value_number("0"));
        assert_eq!(
            value_number("9223372036854775807"),
            Some(9_223_372_036_854_775_807 * 1_000_000_000)
        );
        assert_eq!(value_number("1.0000000001"), None);
        assert_eq!(value_number("1e3"), None);
        assert_eq!(value_number(""), None);
        assert_eq!(value_number("."), None);
    }

    #[test]
    fn the_level_decides_before_the_value() {
        let high = result("HIGH", 3, Some("7.0"));
        let medium = result("MEDIUM", 2, Some("6.9"));
        assert!(high.is_above(&medium));
        assert!(!medium.is_above(&high));
        // A lower level with a higher value (another scheme's quirk) isn't above.
        assert!(!result("MEDIUM", 2, Some("9")).is_above(&high));
    }

    #[test]
    fn the_same_level_is_above_by_a_higher_value_only() {
        let before = result("HIGH", 3, Some("7.3"));
        let after = result("HIGH", 3, Some("7.5"));
        assert!(after.is_above(&before));
        assert!(!before.is_above(&after));
        assert!(!before.is_above(&before));
        // Without values, equal levels aren't above each other.
        assert!(!result("HIGH", 3, None).is_above(&result("HIGH", 3, None)));
        assert!(!result("HIGH", 3, Some("1")).is_above(&result("HIGH", 3, None)));
    }
}
