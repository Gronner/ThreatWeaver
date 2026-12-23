//! The CVSS tables of the core, the Python modules rendered from them and the
//! `cvss` crate that scores the vectors (ADR-0028). These tests cover our
//! integration: the table against the files and against the crate. The
//! formulas are the crate's and aren't tested here.

use std::path::PathBuf;

use _core::rating::cvss::{self, Version};

fn module_path(version: &Version) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("python/threatweaver/rating")
        .join(format!("{}.py", version.module))
}

#[test]
fn the_python_modules_are_what_the_table_renders() {
    let update = std::env::var_os("UPDATE_GOLDEN").is_some();
    for version in cvss::VERSIONS {
        let path = module_path(version);
        let rendered = cvss::render_module(version);
        if update {
            std::fs::write(&path, &rendered).unwrap();
        }
        let checked_in = std::fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(
            checked_in,
            rendered,
            "{} differs from the table, `UPDATE_GOLDEN=1 cargo test --test integration cvss_modules` writes it",
            path.display()
        );
    }
}

/// The vector with the first value of every metric, and `value` for `metric`.
fn vector_with(version: &Version, metric: &str, value: &str) -> String {
    let mut vector = version.prefix.to_owned();
    for each in version.metrics {
        let chosen = if each.abbreviation == metric {
            value
        } else {
            each.values[0].abbreviation
        };
        vector.push_str(&format!("/{}:{chosen}", each.abbreviation));
    }
    vector
}

#[test]
fn the_crate_parses_every_value_of_the_table() {
    for version in cvss::VERSIONS {
        for metric in version.metrics {
            for value in metric.values {
                let vector = vector_with(version, metric.abbreviation, value.abbreviation);
                let score = version
                    .score(&vector)
                    .unwrap_or_else(|| panic!("the crate rejects {vector}"));
                assert!((0.0..=10.0).contains(&score), "{vector}: {score}");
            }
        }
    }
}

#[test]
fn the_table_has_unique_abbreviations_fields_and_ranks() {
    for version in cvss::VERSIONS {
        let mut abbreviations: Vec<&str> = version
            .metrics
            .iter()
            .map(|metric| metric.abbreviation)
            .collect();
        let mut fields: Vec<&str> = version.metrics.iter().map(|metric| metric.field).collect();
        abbreviations.sort();
        fields.sort();
        abbreviations.dedup();
        fields.dedup();
        assert_eq!(
            abbreviations.len(),
            version.metrics.len(),
            "{}",
            version.kind
        );
        assert_eq!(fields.len(), version.metrics.len(), "{}", version.kind);
        for other in version.other_metrics {
            assert!(!abbreviations.contains(other), "{other} is a Base metric");
        }
        for metric in version.metrics {
            let mut ranks: Vec<i64> = metric.values.iter().map(|value| value.rank).collect();
            ranks.sort();
            ranks.dedup();
            assert_eq!(ranks.len(), metric.values.len(), "{}", metric.field);
            let mut abbreviations: Vec<&str> = metric
                .values
                .iter()
                .map(|value| value.abbreviation)
                .collect();
            abbreviations.sort();
            abbreviations.dedup();
            assert_eq!(abbreviations.len(), metric.values.len(), "{}", metric.field);
        }
    }
}

#[test]
fn metrics_that_share_a_scale_have_the_same_values() {
    for version in cvss::VERSIONS {
        for metric in version.metrics {
            let first = version
                .metrics
                .iter()
                .find(|other| other.scale == metric.scale)
                .unwrap();
            let members = |metric: &cvss::Metric| -> Vec<(&str, i64)> {
                metric
                    .values
                    .iter()
                    .map(|value| (value.member, value.rank))
                    .collect()
            };
            assert_eq!(members(first), members(metric), "{}", metric.field);
        }
    }
}

#[test]
fn the_most_severe_value_of_a_metric_has_the_highest_rank() {
    // Not the formulas, only that "higher rank is more severe" holds for the
    // vector with one metric changed: the score doesn't drop for a higher rank.
    for version in cvss::VERSIONS {
        for metric in version.metrics {
            let mut by_rank: Vec<_> = metric.values.iter().collect();
            by_rank.sort_by_key(|value| value.rank);
            let scores: Vec<f64> = by_rank
                .iter()
                .map(|value| {
                    version
                        .score(&vector_with(
                            version,
                            metric.abbreviation,
                            value.abbreviation,
                        ))
                        .unwrap()
                })
                .collect();
            assert!(
                scores.windows(2).all(|pair| pair[0] <= pair[1]),
                "{} {}: {scores:?}",
                version.kind,
                metric.field
            );
        }
    }
}

#[test]
fn the_vector_string_follows_the_order_of_the_table() {
    for version in cvss::VERSIONS {
        let vector = version
            .vector(|field| {
                let metric = version
                    .metrics
                    .iter()
                    .find(|metric| metric.field == field)?;
                Some(metric.values[0].member)
            })
            .unwrap();
        assert_eq!(vector, vector_with(version, "", ""));
        // A field without a value, or with a member that isn't in the table.
        assert_eq!(version.vector(|_| None), None);
        assert_eq!(version.vector(|_| Some("NOWHERE")), None);
    }
}

#[test]
fn the_score_maps_to_the_levels_of_the_specification_at_every_boundary() {
    // A unit test of the mapping: not every score comes from a vector.
    for (tenths, level) in [
        (0, "NONE"),
        (1, "LOW"),
        (39, "LOW"),
        (40, "MEDIUM"),
        (69, "MEDIUM"),
        (70, "HIGH"),
        (89, "HIGH"),
        (90, "CRITICAL"),
        (100, "CRITICAL"),
    ] {
        assert_eq!(cvss::level_name(tenths), level, "{tenths}");
    }
    for (score, text, tenths) in [
        (0.0, "0.0", 0),
        (3.9, "3.9", 39),
        (7.0, "7.0", 70),
        (10.0, "10.0", 100),
    ] {
        assert_eq!(cvss::format_score(score), (text.to_owned(), tenths));
    }
}

#[test]
fn published_examples_of_first() {
    // Well-known vectors, scored end to end. The calculators of FIRST give the
    // same scores (the last two of v4.0 are the vectors of the worked example).
    let v31 = [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", 7.5),
    ];
    for (vector, expected) in v31 {
        assert_eq!(cvss::V31.score(vector), Some(expected), "{vector}");
    }
    let v40 = [
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            9.3,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N",
            8.7,
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N",
            5.9,
        ),
    ];
    for (vector, expected) in v40 {
        assert_eq!(cvss::V40.score(vector), Some(expected), "{vector}");
    }
}

#[test]
fn the_crates_rounding_differs_from_the_web_calculator_of_first() {
    // Variation 14 and ADR-0028: the crate gives 8.6, FIRST's web calculator
    // shows 8.5. We use the crate as it is.
    let vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H";
    assert_eq!(cvss::V40.score(vector), Some(8.6));
}
