//! CVSS v3.1 and v4.0 Base metrics (chapter 8.6, ADR-0028).
//!
//! One table per version: the metric abbreviation, the name of the field, the
//! scale and the values with their abbreviation, member name and rank. The
//! core builds the vector string of a rating's factors from it and lets the
//! `cvss` crate compute the score. The checked-in Python modules
//! `rating/cvss31.py` and `cvss40.py` are rendered from the same table
//! ([`render_module`]), so the enums, the fields and the vector strings can't
//! drift apart.
//!
//! The formulas are the crate's. The rank of a value is the weight of the
//! scale member: higher means more severe.

use std::fmt::Write;

/// One value of a metric: `N` is `NETWORK` with rank 4.
pub struct MetricValue {
    pub abbreviation: &'static str,
    pub member: &'static str,
    pub rank: i64,
}

/// A Base metric, with the field of the rating class and its scale.
pub struct Metric {
    pub abbreviation: &'static str,
    /// The name in the specification.
    pub name: &'static str,
    /// The name of the field of the rating class.
    pub field: &'static str,
    /// The name of the scale, in the module of the version.
    pub scale: &'static str,
    pub values: &'static [MetricValue],
}

/// One version of CVSS.
pub struct Version {
    /// The kind of the scheme in the IR.
    pub kind: &'static str,
    /// The first component of a vector string.
    pub prefix: &'static str,
    /// The name of the Python module and of the scheme ID (`cvss31`).
    pub module: &'static str,
    /// `Cvss31` for `Cvss31Rating` and `Cvss31Residual`.
    pub class_prefix: &'static str,
    /// The title of the module: `CVSS v3.1`.
    pub title: &'static str,
    /// Whether a vector string needs its metrics in the order of the
    /// specification (v4.0 does, v3.1 takes any order).
    pub ordered: bool,
    /// The Base metrics, in the order of a vector string.
    pub metrics: &'static [Metric],
    /// The metrics of the other groups (Temporal, Threat, Environmental,
    /// Supplemental), which a vector string may give as `X` (Not Defined).
    pub other_metrics: &'static [&'static str],
}

/// The values of a metric, each as abbreviation, member and rank.
macro_rules! values {
    ($(($abbreviation:expr, $member:expr, $rank:expr)),* $(,)?) => {
        &[$(MetricValue { abbreviation: $abbreviation, member: $member, rank: $rank }),*]
    };
}

const ATTACK_VECTOR: &[MetricValue] = values![
    ("N", "NETWORK", 4),
    ("A", "ADJACENT", 3),
    ("L", "LOCAL", 2),
    ("P", "PHYSICAL", 1),
];
const ATTACK_COMPLEXITY: &[MetricValue] = values![("L", "LOW", 2), ("H", "HIGH", 1)];
const ATTACK_REQUIREMENTS: &[MetricValue] = values![("N", "NONE", 2), ("P", "PRESENT", 1)];
const PRIVILEGES_REQUIRED: &[MetricValue] =
    values![("N", "NONE", 3), ("L", "LOW", 2), ("H", "HIGH", 1)];
const IMPACT: &[MetricValue] = values![("H", "HIGH", 3), ("L", "LOW", 2), ("N", "NONE", 1)];

/// CVSS v3.1, Base metrics (specification section 2).
pub const V31: Version = Version {
    kind: "cvss-3.1",
    prefix: "CVSS:3.1",
    module: "cvss31",
    class_prefix: "Cvss31",
    title: "CVSS v3.1",
    ordered: false,
    metrics: &[
        Metric {
            abbreviation: "AV",
            name: "Attack Vector",
            field: "attack_vector",
            scale: "AttackVector",
            values: ATTACK_VECTOR,
        },
        Metric {
            abbreviation: "AC",
            name: "Attack Complexity",
            field: "attack_complexity",
            scale: "AttackComplexity",
            values: ATTACK_COMPLEXITY,
        },
        Metric {
            abbreviation: "PR",
            name: "Privileges Required",
            field: "privileges_required",
            scale: "PrivilegesRequired",
            values: PRIVILEGES_REQUIRED,
        },
        Metric {
            abbreviation: "UI",
            name: "User Interaction",
            field: "user_interaction",
            scale: "UserInteraction",
            values: values![("N", "NONE", 2), ("R", "REQUIRED", 1)],
        },
        Metric {
            abbreviation: "S",
            name: "Scope",
            field: "scope",
            scale: "Scope",
            values: values![("U", "UNCHANGED", 1), ("C", "CHANGED", 2)],
        },
        Metric {
            abbreviation: "C",
            name: "Confidentiality",
            field: "confidentiality",
            scale: "Impact",
            values: IMPACT,
        },
        Metric {
            abbreviation: "I",
            name: "Integrity",
            field: "integrity",
            scale: "Impact",
            values: IMPACT,
        },
        Metric {
            abbreviation: "A",
            name: "Availability",
            field: "availability",
            scale: "Impact",
            values: IMPACT,
        },
    ],
    other_metrics: &[
        "E", "RL", "RC", "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA",
    ],
};

/// CVSS v4.0, Base metrics (specification section 2, vector string order of
/// Table 23).
pub const V40: Version = Version {
    kind: "cvss-4.0",
    prefix: "CVSS:4.0",
    module: "cvss40",
    class_prefix: "Cvss40",
    title: "CVSS v4.0",
    ordered: true,
    metrics: &[
        Metric {
            abbreviation: "AV",
            name: "Attack Vector",
            field: "attack_vector",
            scale: "AttackVector",
            values: ATTACK_VECTOR,
        },
        Metric {
            abbreviation: "AC",
            name: "Attack Complexity",
            field: "attack_complexity",
            scale: "AttackComplexity",
            values: ATTACK_COMPLEXITY,
        },
        Metric {
            abbreviation: "AT",
            name: "Attack Requirements",
            field: "attack_requirements",
            scale: "AttackRequirements",
            values: ATTACK_REQUIREMENTS,
        },
        Metric {
            abbreviation: "PR",
            name: "Privileges Required",
            field: "privileges_required",
            scale: "PrivilegesRequired",
            values: PRIVILEGES_REQUIRED,
        },
        Metric {
            abbreviation: "UI",
            name: "User Interaction",
            field: "user_interaction",
            scale: "UserInteraction",
            values: values![("N", "NONE", 3), ("P", "PASSIVE", 2), ("A", "ACTIVE", 1)],
        },
        Metric {
            abbreviation: "VC",
            name: "Vulnerable System Confidentiality",
            field: "vulnerable_confidentiality",
            scale: "Impact",
            values: IMPACT,
        },
        Metric {
            abbreviation: "VI",
            name: "Vulnerable System Integrity",
            field: "vulnerable_integrity",
            scale: "Impact",
            values: IMPACT,
        },
        Metric {
            abbreviation: "VA",
            name: "Vulnerable System Availability",
            field: "vulnerable_availability",
            scale: "Impact",
            values: IMPACT,
        },
        Metric {
            abbreviation: "SC",
            name: "Subsequent System Confidentiality",
            field: "subsequent_confidentiality",
            scale: "Impact",
            values: IMPACT,
        },
        Metric {
            abbreviation: "SI",
            name: "Subsequent System Integrity",
            field: "subsequent_integrity",
            scale: "Impact",
            values: IMPACT,
        },
        Metric {
            abbreviation: "SA",
            name: "Subsequent System Availability",
            field: "subsequent_availability",
            scale: "Impact",
            values: IMPACT,
        },
    ],
    other_metrics: &[
        "E", "CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC",
        "MSI", "MSA", "S", "AU", "R", "V", "RE", "U",
    ],
};

/// Both versions.
pub const VERSIONS: &[&Version] = &[&V31, &V40];

/// The version of a scheme kind of the IR, if it is a CVSS kind.
pub fn version_of_kind(kind: &str) -> Option<&'static Version> {
    VERSIONS
        .iter()
        .copied()
        .find(|version| version.kind == kind)
}

/// The ID of the level scale of the CVSS schemes.
pub const LEVELS: &str = "threatweaver.rating.RiskLevel";

impl Version {
    /// The ID of the scheme, which is the module.
    pub fn scheme_id(&self) -> String {
        format!("threatweaver.rating.{}", self.module)
    }

    /// The ID of the enum of a scale of this version.
    pub fn scale_id(&self, scale: &str) -> String {
        format!("threatweaver.rating.{}.{scale}", self.module)
    }

    /// The vector string of a rating: the abbreviation of the value of each
    /// metric, `variant_of` names the member of a field. `None` if a field has
    /// no value or a value the table doesn't know.
    pub fn vector<'a>(&self, variant_of: impl Fn(&str) -> Option<&'a str>) -> Option<String> {
        let mut vector = self.prefix.to_owned();
        for metric in self.metrics {
            let member = variant_of(metric.field)?;
            let value = metric.values.iter().find(|value| value.member == member)?;
            write!(vector, "/{}:{}", metric.abbreviation, value.abbreviation).ok()?;
        }
        Some(vector)
    }

    /// The Base score of a vector string, computed by the `cvss` crate.
    pub fn score(&self, vector: &str) -> Option<f64> {
        match self.kind {
            "cvss-3.1" => Some(vector.parse::<cvss::v3::Vector>().ok()?.score().value()),
            "cvss-4.0" => Some(vector.parse::<cvss::v4::Vector>().ok()?.score().value()),
            _ => None,
        }
    }
}

/// The score with its one decimal, and the tenths for the level.
pub fn format_score(score: f64) -> (String, i64) {
    (format!("{score:.1}"), (score * 10.0).round() as i64)
}

/// The qualitative severity rating of a score in tenths (v3.1 Table 14, v4.0
/// Table 22): 0.0 is `NONE`, 0.1 to 3.9 `LOW`, 4.0 to 6.9 `MEDIUM`, 7.0 to 8.9
/// `HIGH` and 9.0 to 10.0 `CRITICAL`.
pub fn level_name(tenths: i64) -> &'static str {
    match tenths {
        ..=0 => "NONE",
        1..=39 => "LOW",
        40..=69 => "MEDIUM",
        70..=89 => "HIGH",
        _ => "CRITICAL",
    }
}

/// The members of the level scale `RiskLevel` with their weights. The CVSS
/// schemes need exactly these.
pub const LEVEL_WEIGHTS: [(&str, i64); 5] = [
    ("NONE", 0),
    ("LOW", 1),
    ("MEDIUM", 2),
    ("HIGH", 3),
    ("CRITICAL", 4),
];

// -- the generated Python module ------------------------------------------------

/// The scales of a version in the order of their first metric, with the
/// metrics that use each.
fn scales(version: &Version) -> Vec<(&'static str, Vec<&'static Metric>)> {
    let mut found: Vec<(&'static str, Vec<&'static Metric>)> = Vec::new();
    for metric in version.metrics {
        match found.iter_mut().find(|(scale, _)| *scale == metric.scale) {
            Some((_, metrics)) => metrics.push(metric),
            None => found.push((metric.scale, vec![metric])),
        }
    }
    found
}

/// The abbreviations as a text: `VC, VI and VA`.
fn join_abbreviations(metrics: &[&Metric]) -> String {
    let names: Vec<&str> = metrics.iter().map(|metric| metric.abbreviation).collect();
    match names.as_slice() {
        [only] => (*only).to_owned(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
        [] => String::new(),
    }
}

/// The Python module of a version, formatted as `ruff format` leaves it.
pub fn render_module(version: &Version) -> String {
    let mut out = String::new();
    let class = version.class_prefix;
    let rating = format!("{class}Rating");
    let residual = format!("{class}Residual");
    let scales = scales(version);
    let _ = write!(
        out,
        "\"\"\"{title} Base metrics: scales, rating classes and scheme (chapter 8.6).\n\
         \n\
         Generated from the table of the core (`src/rating/cvss.rs`), don't edit it. The\n\
         test `tests/integration/cvss_modules.rs` fails if it differs from the table, and\n\
         `UPDATE_GOLDEN=1 cargo test --test integration cvss_modules` writes it again. The\n\
         score is computed by the core, with the `cvss` crate (ADR-0028).\n\
         \"\"\"\n\
         \n\
         from __future__ import annotations\n\
         \n\
         from collections.abc import Mapping\n\
         \n\
         from threatweaver.rating import (\n\
         \x20   Factor,\n\
         \x20   Rating,\n\
         \x20   RatingScheme,\n\
         \x20   Residual,\n\
         \x20   RiskLevel,\n\
         \x20   Scale,\n\
         )\n\
         from threatweaver.rating._cvss import (\n\
         \x20   Metric,\n\
         \x20   Specification,\n\
         \x20   parse_residual,\n\
         \x20   parse_vector,\n\
         )\n\
         \n",
        title = version.title,
    );
    let mut exported: Vec<String> = scales
        .iter()
        .map(|(scale, _)| (*scale).to_owned())
        .collect();
    exported.push(rating.clone());
    exported.push(residual.clone());
    exported.sort();
    exported.push("scheme".to_owned());
    out.push_str("__all__ = [\n");
    for name in &exported {
        let _ = writeln!(out, "    \"{name}\",");
    }
    out.push_str("]\n");
    for (scale, metrics) in &scales {
        let plural = if metrics.len() == 1 {
            "metric"
        } else {
            "metrics"
        };
        let _ = write!(
            out,
            "\n\nclass {scale}(Scale):\n    \"\"\"The values of the {plural} {}. Higher is more severe.\"\"\"\n\n",
            join_abbreviations(metrics)
        );
        for value in metrics[0].values {
            let _ = writeln!(out, "    {} = {}", value.member, value.rank);
        }
    }
    let _ = write!(
        out,
        "\n\nclass {rating}(Rating):\n    \"\"\"A {title} rating: the Base metrics, one factor each.\"\"\"\n\n",
        title = version.title
    );
    for metric in version.metrics {
        let _ = writeln!(out, "    {}: Factor[{}]", metric.field, metric.scale);
    }
    let _ = write!(
        out,
        "\n    @classmethod\n    def residual(\n        cls,\n        *,\n"
    );
    for metric in version.metrics {
        let _ = writeln!(
            out,
            "        {}: Factor[{}] | None = None,",
            metric.field, metric.scale
        );
    }
    let _ = write!(
        out,
        "    ) -> {residual}:\n        \"\"\"The residual: the metrics that change, the others keep their value.\"\"\"\n        return {residual}(\n"
    );
    for metric in version.metrics {
        let _ = writeln!(out, "            {0}={0},", metric.field);
    }
    let _ = write!(
        out,
        "        )\n\n    @classmethod\n    def from_vector(\n        cls, vector: str, *, rationales: Mapping[str, str] | None = None\n    ) -> {rating}:\n        \"\"\"The rating of a vector string, with a rationale per metric abbreviation.\n\n        The vector needs every Base metric. {order} Raises `ModelError` with\n        every problem of the vector.\n        \"\"\"\n        return cls(**parse_vector(_SPECIFICATION, vector, rationales))\n\n    @classmethod\n    def residual_from_vector(\n        cls, vector: str, *, rationales: Mapping[str, str] | None = None\n    ) -> {residual}:\n        \"\"\"The residual of the metrics of a vector string, without the prefix.\n\n        Raises `ModelError` with every problem of the vector.\n        \"\"\"\n        return {residual}(**parse_residual(_SPECIFICATION, vector, rationales))\n",
        order = if version.ordered {
            "The metrics\n        come in the order of the specification."
        } else {
            "The metrics\n        come in any order."
        }
    );
    let _ = write!(
        out,
        "\n\nclass {residual}(Residual[{rating}]):\n    \"\"\"The residual of a {title} rating: the metrics a treatment changes.\"\"\"\n\n",
        title = version.title
    );
    for metric in version.metrics {
        let _ = writeln!(
            out,
            "    {}: Factor[{}] | None = None",
            metric.field, metric.scale
        );
    }
    out.push_str("\n\n_SPECIFICATION = Specification(\n");
    let _ = writeln!(out, "    prefix=\"{}\",", version.prefix);
    let _ = writeln!(
        out,
        "    ordered={},",
        if version.ordered { "True" } else { "False" }
    );
    out.push_str("    metrics=(\n");
    for metric in version.metrics {
        let _ = writeln!(
            out,
            "        Metric(\n            \"{}\",\n            \"{}\",\n            {{",
            metric.abbreviation, metric.field
        );
        for value in metric.values {
            let _ = writeln!(
                out,
                "                \"{}\": {}.{},",
                value.abbreviation, metric.scale, value.member
            );
        }
        out.push_str("            },\n        ),\n");
    }
    out.push_str("    ),\n    other_metrics=(\n");
    for other in version.other_metrics {
        let _ = writeln!(out, "        \"{other}\",");
    }
    out.push_str("    ),\n)\n\n");
    let _ = write!(
        out,
        "scheme = RatingScheme(\n    id=\"{id}\",\n    kind=\"{kind}\",\n    levels=RiskLevel,\n    factors={{\n",
        id = version.scheme_id(),
        kind = version.kind
    );
    for metric in version.metrics {
        let _ = writeln!(out, "        \"{}\": {},", metric.field, metric.scale);
    }
    let _ = write!(
        out,
        "    }},\n    rating={rating},\n    residual={residual},\n)\n"
    );
    out
}
