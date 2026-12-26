//! The combination vocabulary of composed rating schemes (chapter 8.6).
//!
//! A step gives a number or a member of a scale. Evaluation uses integers
//! only, so nothing is rounded. [`Checker`] validates a step tree before it is
//! evaluated, and [`evaluate`] doesn't fail on a validated tree.

use std::collections::{BTreeMap, BTreeSet};

use crate::ir::{Bound, LookupEntry, MatrixRow, Step, StepResult};
use crate::rating::FactorResult;
use crate::schema::Schemas;

/// What a step gives.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Number,
    /// A member of the scale with this ID.
    Member(String),
}

/// What a step gives, and the range its number (or the weight of its member)
/// can have, to find sums that leave the range of a 64-bit integer.
#[derive(Debug, Clone)]
struct Typed {
    kind: Kind,
    min: i128,
    max: i128,
}

/// The value of a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evaluated {
    Number(i64),
    Member {
        scale: String,
        variant: String,
        weight: i64,
    },
}

impl Evaluated {
    /// The number, or the weight of the member.
    fn number(&self) -> i64 {
        match self {
            Self::Number(number) => *number,
            Self::Member { weight, .. } => *weight,
        }
    }
}

/// The variants of a scale, lowest weight first. The name breaks a tie, which
/// validation reports.
pub fn ordered_variants(schemas: &Schemas, scale: &str) -> Vec<(String, i64)> {
    let mut variants: Vec<(String, i64)> = schemas
        .enum_variants(scale)
        .map(|variants| {
            variants
                .iter()
                .map(|(name, weight)| (name.clone(), *weight))
                .collect()
        })
        .unwrap_or_default();
    variants.sort_by(|(left_name, left), (right_name, right)| {
        (left, left_name).cmp(&(right, right_name))
    });
    variants
}

/// Validates the steps of one scheme. Problems name the scheme and the place.
pub struct Checker<'a> {
    pub scheme: &'a str,
    pub schemas: &'a Schemas,
    /// The scale of each factor by name.
    pub factors: &'a BTreeMap<String, String>,
    pub problems: &'a mut Vec<String>,
    /// The factors a step used.
    pub used: &'a mut BTreeSet<String>,
    /// The scales a step used, to check their weights.
    pub scales: &'a mut BTreeSet<String>,
}

/// What the check of a step found.
pub struct Checked {
    kind: Kind,
}

impl Checked {
    /// The scale of the member the step gives, `None` for a number.
    pub fn member_scale(&self) -> Option<&str> {
        match &self.kind {
            Kind::Member(scale) => Some(scale),
            Kind::Number => None,
        }
    }
}

impl Checker<'_> {
    /// Add a problem. `place` is the part of the scheme, `level` or `value`.
    fn problem(&mut self, place: &str, message: String) {
        self.problems.push(format!(
            "rating scheme '{}', {place}: {message}",
            self.scheme
        ));
    }

    /// Check a step. `None` if it has a problem that stops its type from being
    /// known, so the steps around it don't report follow-up problems.
    pub fn check(&mut self, place: &str, step: &Step) -> Option<Checked> {
        self.step(place, step)
            .map(|typed| Checked { kind: typed.kind })
    }

    /// Like [`Self::check`], with the range of the result.
    fn step(&mut self, place: &str, step: &Step) -> Option<Typed> {
        match step {
            Step::Factor { name } => self.factor(place, name),
            Step::Sum { args } => self.sum(place, args),
            Step::Max { args } => self.extreme(place, "max", args, i128::max),
            Step::Min { args } => self.extreme(place, "min", args, i128::min),
            Step::Lookup { arg, table } => self.lookup(place, arg, table),
            Step::Matrix { row, column, cells } => self.matrix(place, row, column, cells),
            Step::Thresholds { arg, below, bounds } => self.thresholds(place, arg, below, bounds),
        }
    }

    /// The lowest and the highest weight of a scale, which counts as used.
    fn scale_range(&mut self, place: &str, scale: &str) -> Option<(i128, i128)> {
        self.scales.insert(scale.to_owned());
        let Some(variants) = self.schemas.enum_variants(scale) else {
            self.problem(place, format!("unknown scale '{scale}'"));
            return None;
        };
        let min = variants.values().min()?;
        let max = variants.values().max()?;
        Some((i128::from(*min), i128::from(*max)))
    }

    /// A factor gives a member of its scale. It counts as used.
    fn factor(&mut self, place: &str, name: &str) -> Option<Typed> {
        let Some(scale) = self.factors.get(name) else {
            self.problem(place, format!("unknown factor '{name}'"));
            return None;
        };
        self.used.insert(name.to_owned());
        let scale = scale.clone();
        let (min, max) = self.scale_range(place, &scale)?;
        Some(Typed {
            kind: Kind::Member(scale),
            min,
            max,
        })
    }

    /// The arguments of `sum`, `max` or `min`, which need at least one.
    fn arguments(&mut self, place: &str, operation: &str, args: &[Step]) -> Option<Vec<Typed>> {
        if args.is_empty() {
            self.problem(place, format!("'{operation}' needs at least one argument"));
            return None;
        }
        // Every argument is checked, so all problems come at once.
        let typed: Vec<Option<Typed>> = args.iter().map(|arg| self.step(place, arg)).collect();
        typed.into_iter().collect()
    }

    /// A sum gives a number, which has to fit into 64 bits for all ratings.
    fn sum(&mut self, place: &str, args: &[Step]) -> Option<Typed> {
        let typed = self.arguments(place, "sum", args)?;
        let min: i128 = typed.iter().map(|typed| typed.min).sum();
        let max: i128 = typed.iter().map(|typed| typed.max).sum();
        if i64::try_from(min).is_err() || i64::try_from(max).is_err() {
            self.problem(
                place,
                "the sum could leave the range of a 64-bit integer".to_owned(),
            );
            return None;
        }
        Some(Typed {
            kind: Kind::Number,
            min,
            max,
        })
    }

    /// `max` and `min`: a member if all arguments are members of one scale,
    /// otherwise a number. `pick` takes the larger or the smaller bound.
    fn extreme(
        &mut self,
        place: &str,
        operation: &str,
        args: &[Step],
        pick: fn(i128, i128) -> i128,
    ) -> Option<Typed> {
        let typed = self.arguments(place, operation, args)?;
        let first = typed.first()?;
        let kind = match &first.kind {
            Kind::Member(scale)
                if typed
                    .iter()
                    .all(|other| other.kind == Kind::Member(scale.clone())) =>
            {
                Kind::Member(scale.clone())
            }
            _ => Kind::Number,
        };
        Some(Typed {
            kind,
            min: typed.iter().map(|typed| typed.min).reduce(pick)?,
            max: typed.iter().map(|typed| typed.max).reduce(pick)?,
        })
    }

    /// The argument of a lookup or a matrix: a member, whose scale is returned.
    fn member_argument(&mut self, place: &str, operation: &str, step: &Step) -> Option<String> {
        let typed = self.step(place, step)?;
        match typed.kind {
            Kind::Member(scale) => Some(scale),
            Kind::Number => {
                self.problem(
                    place,
                    format!("'{operation}' needs a member as its argument, got a number"),
                );
                None
            }
        }
    }

    /// The weight of a result, if it is a member of a known scale.
    fn result_weight(&mut self, place: &str, result: &StepResult) -> Option<(Kind, i128)> {
        match result {
            StepResult::Int { value } => Some((Kind::Number, i128::from(*value))),
            StepResult::Enum { id, variant } => {
                self.scales.insert(id.clone());
                let Some(variants) = self.schemas.enum_variants(id) else {
                    self.problem(place, format!("unknown scale '{id}'"));
                    return None;
                };
                let Some(weight) = variants.get(variant) else {
                    self.problem(place, format!("unknown variant '{variant}' of '{id}'"));
                    return None;
                };
                Some((Kind::Member(id.clone()), i128::from(*weight)))
            }
        }
    }

    /// The type of the results of a table, a matrix or the bounds: all numbers
    /// or all members of one scale.
    fn results(&mut self, place: &str, what: &str, results: &[&StepResult]) -> Option<Typed> {
        let mut typed: Vec<(Kind, i128)> = Vec::new();
        let mut failed = false;
        for result in results {
            match self.result_weight(place, result) {
                Some(found) => typed.push(found),
                None => failed = true,
            }
        }
        if failed {
            return None;
        }
        let (first, _) = typed.first()?;
        let kind = first.clone();
        if typed.iter().any(|(other, _)| *other != kind) {
            let has_number = typed.iter().any(|(other, _)| *other == Kind::Number);
            let has_member = typed.iter().any(|(other, _)| *other != Kind::Number);
            let message = if has_number && has_member {
                format!("the {what} mix numbers and members")
            } else {
                format!("the {what} are members of different scales")
            };
            self.problem(place, message);
            return None;
        }
        Some(Typed {
            kind,
            min: typed.iter().map(|(_, weight)| *weight).min()?,
            max: typed.iter().map(|(_, weight)| *weight).max()?,
        })
    }

    /// Every variant of `scale` exactly once among `names`. Returns whether the
    /// names are fine.
    fn covers(&mut self, place: &str, what: &str, scale: &str, names: &[&str]) -> bool {
        let variants = ordered_variants(self.schemas, scale);
        let mut fine = true;
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for name in names {
            if !variants.iter().any(|(variant, _)| variant == name) {
                self.problem(
                    place,
                    format!("{what} has '{name}', which is not a variant of '{scale}'"),
                );
                fine = false;
            } else if !seen.insert(name) {
                self.problem(place, format!("{what} has '{name}' twice"));
                fine = false;
            }
        }
        let missing: Vec<String> = variants
            .iter()
            .filter(|(variant, _)| !seen.contains(variant.as_str()))
            .map(|(variant, _)| format!("'{variant}'"))
            .collect();
        if !missing.is_empty() {
            self.problem(
                place,
                format!("{what} has no entry for {}", missing.join(", ")),
            );
            fine = false;
        }
        fine
    }

    /// A lookup needs one entry for each variant of the scale of its argument.
    fn lookup(&mut self, place: &str, arg: &Step, table: &[LookupEntry]) -> Option<Typed> {
        let scale = self.member_argument(place, "lookup", arg);
        let covered = scale.as_deref().map(|scale| {
            let names: Vec<&str> = table.iter().map(|entry| entry.variant.as_str()).collect();
            self.covers(place, "the lookup table", scale, &names)
        });
        let results: Vec<&StepResult> = table.iter().map(|entry| &entry.result).collect();
        let typed = self.results(place, "values of the lookup table", &results);
        if covered == Some(true) { typed } else { None }
    }

    /// A matrix needs one row for each variant of the row scale, and one cell
    /// in it for each variant of the column scale.
    fn matrix(
        &mut self,
        place: &str,
        row: &Step,
        column: &Step,
        cells: &[MatrixRow],
    ) -> Option<Typed> {
        let row_scale = self.member_argument(place, "matrix", row);
        let column_scale = self.member_argument(place, "matrix", column);
        let mut fine = true;
        if let Some(scale) = &row_scale {
            let names: Vec<&str> = cells.iter().map(|row| row.variant.as_str()).collect();
            fine &= self.covers(place, "the matrix", scale, &names);
        } else {
            fine = false;
        }
        if let Some(scale) = &column_scale {
            let wanted = ordered_variants(self.schemas, scale).len();
            for cell_row in cells {
                if cell_row.results.len() != wanted {
                    self.problem(
                        place,
                        format!(
                            "the row of '{}' has {} cells, '{scale}' has {wanted} members",
                            cell_row.variant,
                            cell_row.results.len()
                        ),
                    );
                    fine = false;
                }
            }
        } else {
            fine = false;
        }
        let results: Vec<&StepResult> = cells.iter().flat_map(|row| &row.results).collect();
        let typed = self.results(place, "cells of the matrix", &results);
        if fine { typed } else { None }
    }

    /// The bounds have to increase, and every result is a member of one scale.
    fn thresholds(
        &mut self,
        place: &str,
        arg: &Step,
        below: &StepResult,
        bounds: &[Bound],
    ) -> Option<Typed> {
        let argument = self.step(place, arg);
        let mut fine = argument.is_some();
        if bounds.is_empty() {
            self.problem(place, "'thresholds' needs at least one bound".to_owned());
            fine = false;
        }
        if bounds
            .windows(2)
            .any(|pair| pair[0].at_least >= pair[1].at_least)
        {
            self.problem(
                place,
                "the bounds of 'thresholds' must be strictly increasing".to_owned(),
            );
            fine = false;
        }
        let mut results: Vec<&StepResult> = vec![below];
        results.extend(bounds.iter().map(|bound| &bound.result));
        let typed = self.results(place, "results of 'thresholds'", &results)?;
        if typed.kind == Kind::Number {
            self.problem(
                place,
                "'thresholds' maps to members of a scale, not to numbers".to_owned(),
            );
            return None;
        }
        if fine { Some(typed) } else { None }
    }
}

/// Evaluate a validated step on the factors of a rating.
pub fn evaluate(step: &Step, factors: &[FactorResult], schemas: &Schemas) -> Option<Evaluated> {
    match step {
        Step::Factor { name } => {
            let factor = factors.iter().find(|factor| factor.name == *name)?;
            Some(Evaluated::Member {
                scale: factor.scale.clone(),
                variant: factor.variant.clone(),
                weight: factor.weight,
            })
        }
        Step::Sum { args } => {
            // The checker only knows that the whole sum fits, so a partial sum
            // may leave the 64-bit range. Add up wide and convert once.
            let mut total: i128 = 0;
            for arg in args {
                total += i128::from(evaluate(arg, factors, schemas)?.number());
            }
            Some(Evaluated::Number(i64::try_from(total).ok()?))
        }
        Step::Max { args } => extreme(args, factors, schemas, true),
        Step::Min { args } => extreme(args, factors, schemas, false),
        Step::Lookup { arg, table } => {
            let Evaluated::Member { variant, .. } = evaluate(arg, factors, schemas)? else {
                return None;
            };
            let entry = table.iter().find(|entry| entry.variant == variant)?;
            result(&entry.result, schemas)
        }
        Step::Matrix { row, column, cells } => {
            let Evaluated::Member {
                variant: row_variant,
                ..
            } = evaluate(row, factors, schemas)?
            else {
                return None;
            };
            let Evaluated::Member {
                scale: column_scale,
                variant: column_variant,
                ..
            } = evaluate(column, factors, schemas)?
            else {
                return None;
            };
            let index = ordered_variants(schemas, &column_scale)
                .iter()
                .position(|(name, _)| *name == column_variant)?;
            let cell_row = cells
                .iter()
                .find(|cell_row| cell_row.variant == row_variant)?;
            result(cell_row.results.get(index)?, schemas)
        }
        Step::Thresholds { arg, below, bounds } => {
            let value = evaluate(arg, factors, schemas)?.number();
            let chosen = bounds
                .iter()
                .rev()
                .find(|bound| bound.at_least <= value)
                .map_or(below, |bound| &bound.result);
            result(chosen, schemas)
        }
    }
}

/// `max` or `min`, which give a member under the same condition as in the
/// check.
fn extreme(
    args: &[Step],
    factors: &[FactorResult],
    schemas: &Schemas,
    highest: bool,
) -> Option<Evaluated> {
    let values: Option<Vec<Evaluated>> = args
        .iter()
        .map(|arg| evaluate(arg, factors, schemas))
        .collect();
    let values = values?;
    let chosen = if highest {
        values.iter().max_by_key(|value| value.number())?
    } else {
        values.iter().min_by_key(|value| value.number())?
    };
    let same_scale = match values.first()? {
        Evaluated::Member { scale, .. } => values
            .iter()
            .all(|value| matches!(value, Evaluated::Member { scale: other, .. } if other == scale)),
        Evaluated::Number(_) => false,
    };
    if same_scale {
        Some(chosen.clone())
    } else {
        Some(Evaluated::Number(chosen.number()))
    }
}

/// A result of a table or a bound, with the weight of a member.
fn result(result: &StepResult, schemas: &Schemas) -> Option<Evaluated> {
    match result {
        StepResult::Int { value } => Some(Evaluated::Number(*value)),
        StepResult::Enum { id, variant } => Some(Evaluated::Member {
            scale: id.clone(),
            variant: variant.clone(),
            weight: schemas.enum_number(id, variant)?,
        }),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::ir::{Bound, LookupEntry, MatrixRow, parse};
    use crate::testing::minimal;

    fn schemas() -> Schemas {
        let mut ir = minimal();
        ir["enums"].as_array_mut().unwrap().extend([
            json!({"id": "e.Size", "variants": [
                {"name": "SMALL", "value": 1}, {"name": "LARGE", "value": 5},
                {"name": "MEDIUM", "value": 3}]}),
            json!({"id": "e.Other", "variants": [{"name": "ONE", "value": 2}]}),
            json!({"id": "e.Level", "variants": [
                {"name": "LOW", "value": 0}, {"name": "HIGH", "value": 1}]}),
        ]);
        let ir = parse(&ir.to_string()).unwrap();
        Schemas::build(&ir, &mut Vec::new())
    }

    fn factor(name: &str, scale: &str, variant: &str, weight: i64) -> FactorResult {
        FactorResult {
            name: name.into(),
            scale: scale.into(),
            variant: variant.into(),
            weight,
            rationale: None,
            changed: false,
        }
    }

    fn size(name: &str, variant: &str, weight: i64) -> FactorResult {
        factor(name, "e.Size", variant, weight)
    }

    fn named(name: &str) -> Step {
        Step::Factor { name: name.into() }
    }

    fn int(value: i64) -> StepResult {
        StepResult::Int { value }
    }

    fn level(variant: &str) -> StepResult {
        StepResult::Enum {
            id: "e.Level".into(),
            variant: variant.into(),
        }
    }

    fn eval(step: &Step, factors: &[FactorResult]) -> Option<Evaluated> {
        evaluate(step, factors, &schemas())
    }

    fn member(variant: &str, weight: i64) -> Evaluated {
        Evaluated::Member {
            scale: "e.Size".into(),
            variant: variant.into(),
            weight,
        }
    }

    fn check(step: &Step) -> Vec<String> {
        let schemas = schemas();
        let factors = BTreeMap::from([
            ("a".to_owned(), "e.Size".to_owned()),
            ("b".to_owned(), "e.Size".to_owned()),
            ("c".to_owned(), "e.Other".to_owned()),
        ]);
        let mut problems = Vec::new();
        let (mut used, mut scales) = (BTreeSet::new(), BTreeSet::new());
        Checker {
            scheme: "s",
            schemas: &schemas,
            factors: &factors,
            problems: &mut problems,
            used: &mut used,
            scales: &mut scales,
        }
        .check("level", step);
        problems
    }

    #[test]
    fn a_sum_counts_members_as_their_weights() {
        let factors = [size("a", "LARGE", 5), size("b", "SMALL", 1)];
        let step = Step::Sum {
            args: vec![named("a"), named("b")],
        };
        assert_eq!(eval(&step, &factors), Some(Evaluated::Number(6)));
    }

    #[test]
    fn max_and_min_give_a_member_over_members_of_one_scale() {
        let factors = [size("a", "LARGE", 5), size("b", "SMALL", 1)];
        let args = vec![named("a"), named("b")];
        assert_eq!(
            eval(&Step::Max { args: args.clone() }, &factors),
            Some(member("LARGE", 5))
        );
        assert_eq!(
            eval(&Step::Min { args }, &factors),
            Some(member("SMALL", 1))
        );
    }

    #[test]
    fn max_and_min_give_a_number_if_anything_else_is_mixed_in() {
        let factors = [
            size("a", "LARGE", 5),
            factor("c", "e.Other", "ONE", 2),
            size("b", "SMALL", 1),
        ];
        let sum = Step::Sum {
            args: vec![named("b")],
        };
        // A sum is a number, so the maximum is one.
        let step = Step::Max {
            args: vec![named("a"), sum],
        };
        assert_eq!(eval(&step, &factors), Some(Evaluated::Number(5)));
        // Members of two scales count as numbers.
        let step = Step::Min {
            args: vec![named("a"), named("c")],
        };
        assert_eq!(eval(&step, &factors), Some(Evaluated::Number(2)));
    }

    #[test]
    fn a_lookup_finds_the_value_of_the_member() {
        let table = ["SMALL", "MEDIUM", "LARGE"]
            .iter()
            .zip([10, 20, 30])
            .map(|(variant, value)| LookupEntry {
                variant: (*variant).into(),
                result: int(value),
            })
            .collect();
        let step = Step::Lookup {
            arg: Box::new(named("a")),
            table,
        };
        assert_eq!(
            eval(&step, &[size("a", "MEDIUM", 3)]),
            Some(Evaluated::Number(20))
        );
    }

    #[test]
    fn the_columns_of_a_matrix_follow_the_weights_not_the_names() {
        // By weight: SMALL (1), MEDIUM (3), LARGE (5). By name it would be
        // LARGE, MEDIUM, SMALL.
        let row = |variant: &str| MatrixRow {
            variant: variant.into(),
            results: vec![int(1), int(2), int(3)],
        };
        let step = Step::Matrix {
            row: Box::new(named("a")),
            column: Box::new(named("b")),
            cells: vec![row("SMALL"), row("MEDIUM"), row("LARGE")],
        };
        for (variant, weight, expected) in [("SMALL", 1, 1), ("MEDIUM", 3, 2), ("LARGE", 5, 3)] {
            let factors = [size("a", "SMALL", 1), size("b", variant, weight)];
            assert_eq!(eval(&step, &factors), Some(Evaluated::Number(expected)));
        }
    }

    #[test]
    fn thresholds_are_inclusive_at_every_bound() {
        let step = Step::Thresholds {
            arg: Box::new(named("a")),
            below: level("LOW"),
            bounds: vec![
                Bound {
                    at_least: 3,
                    result: level("HIGH"),
                },
                Bound {
                    at_least: 5,
                    result: level("LOW"),
                },
            ],
        };
        let at = |weight: i64| {
            let Some(Evaluated::Member { variant, .. }) = eval(&step, &[size("a", "X", weight)])
            else {
                panic!("not a member");
            };
            variant
        };
        assert_eq!(at(2), "LOW");
        assert_eq!(at(3), "HIGH");
        assert_eq!(at(4), "HIGH");
        assert_eq!(at(5), "LOW");
        assert_eq!(at(i64::MAX), "LOW");
        assert_eq!(at(i64::MIN), "LOW");
    }

    #[test]
    fn the_checker_names_each_kind_of_problem() {
        assert_eq!(
            check(&Step::Sum { args: vec![] }),
            ["rating scheme 's', level: 'sum' needs at least one argument"]
        );
        assert_eq!(
            check(&named("ghost")),
            ["rating scheme 's', level: unknown factor 'ghost'"]
        );
        let sum = Step::Sum {
            args: vec![named("a")],
        };
        let lookup = Step::Lookup {
            arg: Box::new(sum),
            table: vec![],
        };
        assert_eq!(
            check(&lookup),
            ["rating scheme 's', level: 'lookup' needs a member as its argument, got a number"]
        );
    }

    #[test]
    fn a_lookup_with_results_of_different_kinds_is_a_problem() {
        let table = |results: Vec<StepResult>| {
            ["SMALL", "MEDIUM", "LARGE"]
                .iter()
                .zip(results)
                .map(|(variant, result)| LookupEntry {
                    variant: (*variant).into(),
                    result,
                })
                .collect()
        };
        let lookup = |results| Step::Lookup {
            arg: Box::new(named("a")),
            table: table(results),
        };
        assert_eq!(
            check(&lookup(vec![int(1), level("LOW"), int(3)])),
            ["rating scheme 's', level: the values of the lookup table mix numbers and members"]
        );
        let other = StepResult::Enum {
            id: "e.Other".into(),
            variant: "ONE".into(),
        };
        assert_eq!(
            check(&lookup(vec![level("LOW"), other, level("HIGH")])),
            [
                "rating scheme 's', level: the values of the lookup table are members of different \
              scales"
            ]
        );
    }

    #[test]
    fn a_lookup_with_a_foreign_or_repeated_variant_is_a_problem() {
        let entry = |variant: &str| LookupEntry {
            variant: variant.into(),
            result: int(1),
        };
        let lookup = Step::Lookup {
            arg: Box::new(named("a")),
            table: vec![
                entry("SMALL"),
                entry("SMALL"),
                entry("MEDIUM"),
                entry("LARGE"),
                entry("HUGE"),
            ],
        };
        assert_eq!(
            check(&lookup),
            [
                "rating scheme 's', level: the lookup table has 'SMALL' twice",
                "rating scheme 's', level: the lookup table has 'HUGE', which is not a variant \
                 of 'e.Size'"
            ]
        );
    }
}
