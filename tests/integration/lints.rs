//! The lints against the golden IR of the web shop. Each test edits the IR
//! to trigger one lint, and checks the level and the IDs the findings name.

use _core::analysis::Analysis;
use _core::lint::{Finding, Level};
use serde_json::{Value, json};

use crate::common::{
    DISCLOSURE, REPUDIATION, RISK_LEVEL, SPOOFING, STORE, TAMPERING, add_assumption, add_entry,
    add_manual, assumption, bare, element, entry, golden, item, manual, minimal, problems, push,
    rating, run,
};

const GONE: &str = "STRIDE.T.flow-tampering@f-gone";
const REMOVED: &str = "STRIDE.T.flow-tampering@f-removed";

/// The golden IR has an assessment entry for a threat the rules don't
/// generate (`STORE`), on purpose. This is the model without it.
fn without_orphan() -> Value {
    let mut ir = golden();
    ir["assessment"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["threat"] != STORE);
    ir
}

fn found<'a>(analysis: &'a Analysis, lint: &str) -> Vec<&'a Finding> {
    analysis
        .lints
        .iter()
        .filter(|finding| finding.lint == lint)
        .collect()
}

/// The lint IDs of all findings, with duplicates.
fn lint_ids(analysis: &Analysis) -> Vec<&str> {
    analysis.lints.iter().map(|finding| finding.lint).collect()
}

fn set_level(ir: &mut Value, lint: &str, name: &str) {
    ir["lints"]["levels"][lint] = json!(name);
}

fn threshold(ir: &mut Value, variant: &str) {
    ir["lints"]["untreated_risk_above"] =
        json!({"id": RISK_LEVEL, "variant": variant, "layer": "model"});
}

/// The first field with this name, made required.
fn require<'a>(ir: &'a mut Value, schema: &str, field: &str) -> &'a mut Value {
    let schema = item(ir, "schemas", schema);
    let field = schema["fields"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|candidate| candidate["name"] == field)
        .unwrap();
    field["required"] = json!(true);
    field
}

fn remove_prop(ir: &mut Value, collection: &str, id: &str, name: &str) {
    item(ir, collection, id)["props"]
        .as_object_mut()
        .unwrap()
        .remove(name);
}

fn add_lonely_element(ir: &mut Value) {
    let mut lonely = element(ir, "customer").clone();
    lonely["id"] = json!("lonely");
    lonely["name"] = json!("Lonely");
    push(ir, "elements", lonely);
}

/// Every finding names its IDs in the message too.
fn assert_message_names(finding: &Finding) {
    for id in finding
        .elements
        .iter()
        .chain(&finding.assets)
        .chain(&finding.assumptions)
        .chain(&finding.threats)
    {
        assert!(
            finding.message.contains(id.as_str()),
            "'{}' doesn't name '{id}'",
            finding.message
        );
    }
}

/// The IDs a finding names: its threats, elements, assets and assumptions.
type Ids = (Vec<String>, Vec<String>, Vec<String>, Vec<String>);
type Expected = Vec<Ids>;

fn owned(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

fn expect(threats: &[&str], elements: &[&str], assets: &[&str]) -> Ids {
    (owned(threats), owned(elements), owned(assets), Vec::new())
}

/// A finding that names assumptions, and no assets.
fn expect_assumptions(threats: &[&str], elements: &[&str], assumptions: &[&str]) -> Ids {
    (
        owned(threats),
        owned(elements),
        Vec::new(),
        owned(assumptions),
    )
}

/// An `Eliminate` entry for `REMOVED`, whose threat isn't generated.
fn elimination(assumptions: &[&str]) -> Value {
    let mut elimination = bare(REMOVED);
    elimination["treatment"] = json!({"kind": "eliminate", "rationale": "Removed.",
        "change_reference": "ADR-12", "residual": null, "references": [],
        "assumptions": assumptions});
    elimination
}

/// A model that triggers one lint, and what the findings are.
struct Case {
    lint: &'static str,
    default: Level,
    trigger: fn(&mut Value),
    expected: Expected,
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            lint: "missing-required-property",
            default: Level::Deny,
            trigger: |ir| {
                require(ir, "webshop.WebAppProps", "audit_logging");
                remove_prop(ir, "elements", "orders/api", "audit_logging");
            },
            expected: vec![expect(&[], &["orders/api"], &[])],
        },
        Case {
            lint: "unassessed-threat",
            default: Level::Warn,
            trigger: |_| {},
            expected: vec![expect(&[REPUDIATION], &["orders/api"], &[])],
        },
        Case {
            lint: "orphaned-assessment",
            default: Level::Warn,
            trigger: |ir| {
                let mut orphan = bare(GONE);
                orphan["rating"] = rating("LOW", Some("Gone."));
                add_entry(ir, orphan);
            },
            expected: vec![expect(&[GONE], &[], &[]), expect(&[STORE], &[], &[])],
        },
        Case {
            lint: "eliminated-threat-still-present",
            default: Level::Warn,
            trigger: |ir| {
                entry(ir, DISCLOSURE)["treatment"] = json!({"kind": "eliminate", "assumptions": [],
                    "rationale": "Use TLS.", "change_reference": "ADR-12",
                    "residual": null, "references": []});
            },
            expected: vec![expect(&[DISCLOSURE], &["f-order"], &[])],
        },
        Case {
            lint: "disconnected-element",
            default: Level::Warn,
            trigger: add_lonely_element,
            expected: vec![expect(&[], &["lonely"], &[])],
        },
        Case {
            lint: "no-threat-sources",
            default: Level::Warn,
            trigger: |ir| ir["rules"] = json!([]),
            expected: vec![expect(&[], &[], &[])],
        },
        Case {
            lint: "data-store-without-data",
            default: Level::Warn,
            trigger: |ir| element(ir, "orders/db")["store"]["data"] = json!([]),
            expected: vec![expect(&[], &["orders/db"], &[])],
        },
        Case {
            lint: "flow-without-data",
            default: Level::Warn,
            trigger: |ir| element(ir, "f-confirm")["flow"]["data"] = json!([]),
            expected: vec![expect(&[], &["f-confirm"], &[])],
        },
        Case {
            lint: "paired-flows-not-opposite",
            default: Level::Warn,
            trigger: |ir| {
                // Both flows now run from the customer to the API.
                element(ir, "f-confirm")["flow"]["source"] = json!("customer");
                element(ir, "f-confirm")["flow"]["destination"] = json!("orders/api");
            },
            expected: vec![expect(&[], &["f-confirm", "f-order"], &[])],
        },
        Case {
            lint: "factor-without-rationale",
            default: Level::Warn,
            trigger: |ir| {
                entry(ir, DISCLOSURE)["rating"] = rating("HIGH", None);
                entry(ir, TAMPERING)["treatment"]["residual"] = rating("LOW", None);
            },
            expected: vec![
                expect(&[DISCLOSURE], &["f-order"], &[]),
                expect(&[TAMPERING], &["f-order"], &[]),
            ],
        },
        Case {
            lint: "lint-config-not-applicable",
            default: Level::Warn,
            trigger: |ir| {
                // The profile's threshold is on another level scale than the
                // scheme the model chose.
                ir["lints"]["untreated_risk_above"] = json!({
                    "id": "threatweaver.props.Level", "variant": "HIGH", "layer": "profile"});
                set_level(ir, "untreated-risk-above", "warn");
            },
            expected: vec![expect(&[], &[], &[])],
        },
        Case {
            lint: "unverified-treatment",
            default: Level::Allow,
            trigger: |ir| entry(ir, TAMPERING)["verification"] = Value::Null,
            expected: vec![expect(&[TAMPERING], &["f-order"], &[])],
        },
        Case {
            lint: "untreated-risk-above",
            default: Level::Allow,
            trigger: |ir| {
                threshold(ir, "MEDIUM");
                let mut rated = bare(REPUDIATION);
                rated["rating"] = rating("MEDIUM", Some("Logs are missing."));
                add_entry(ir, rated);
            },
            expected: vec![
                expect(&[DISCLOSURE], &["f-order"], &[]),
                expect(&[REPUDIATION], &["orders/api"], &[]),
            ],
        },
        Case {
            lint: "residual-above-rating",
            default: Level::Warn,
            trigger: |ir| {
                entry(ir, DISCLOSURE)["treatment"] = json!({"kind": "transfer", "assumptions": [],
                    "rationale": "The supplier takes it.", "references": [],
                    "residual": rating("CRITICAL", Some("The supplier is exposed."))});
            },
            expected: vec![expect(&[DISCLOSURE], &["f-order"], &[])],
        },
        Case {
            lint: "unvalidated-assumption",
            default: Level::Warn,
            trigger: |ir| {
                add_assumption(ir, assumption("vpn", "unvalidated"));
                add_assumption(ir, assumption("pki", "validated"));
                add_assumption(ir, assumption("dns", "invalid"));
                add_assumption(ir, assumption("cdn", "unvalidated"));
            },
            expected: vec![
                expect_assumptions(&[], &[], &["cdn"]),
                expect_assumptions(&[], &[], &["vpn"]),
            ],
        },
        Case {
            lint: "treatment-relies-on-invalid-assumption",
            default: Level::Deny,
            trigger: |ir| {
                add_assumption(ir, assumption("ca", "invalid"));
                add_assumption(ir, assumption("hsm", "invalid"));
                add_assumption(ir, assumption("ntp", "validated"));
                add_assumption(ir, assumption("waf", "unvalidated"));
                entry(ir, TAMPERING)["treatment"]["assumptions"] =
                    json!(["ca", "hsm", "ntp", "waf"]);
                add_entry(ir, elimination(&["hsm"]));
            },
            expected: vec![
                expect_assumptions(&[TAMPERING], &["f-order"], &["ca", "hsm"]),
                expect_assumptions(&[REMOVED], &[], &["hsm"]),
            ],
        },
        Case {
            lint: "mitigation-without-control",
            default: Level::Warn,
            trigger: |ir| entry(ir, TAMPERING)["treatment"]["controls"] = json!([]),
            expected: vec![expect(&[TAMPERING], &["f-order"], &[])],
        },
    ]
}

/// The IR of a case. The lint is at its default level, except for those
/// that are off by default: they are turned on.
fn triggered(case: &Case) -> Value {
    let mut ir = golden();
    if case.lint == "untreated-risk-above" {
        threshold(&mut ir, "MEDIUM");
    }
    (case.trigger)(&mut ir);
    ir
}

fn summary(findings: &[&Finding]) -> Expected {
    findings
        .iter()
        .map(|finding| {
            (
                finding.threats.clone(),
                finding.elements.clone(),
                finding.assets.clone(),
                finding.assumptions.clone(),
            )
        })
        .collect()
}

// -- the registry -----------------------------------------------------------

#[test]
fn the_registry_has_stable_ids_and_the_documented_default_levels() {
    let analysis = run(&golden());
    let settings: Vec<(&str, Level)> = analysis
        .lint_settings
        .iter()
        .map(|setting| (setting.id, setting.default))
        .collect();
    let mut expected: Vec<(&str, Level)> = cases()
        .iter()
        .map(|case| (case.lint, case.default))
        .collect();
    expected.sort();
    assert_eq!(settings, expected);
    assert_eq!(settings.len(), 17);
    for setting in &analysis.lint_settings {
        assert_eq!(setting.level, setting.default, "{}", setting.id);
    }
}

#[test]
fn a_lint_is_evaluated_unless_it_is_off_or_its_threshold_does_not_fit() {
    let evaluated = |ir: &Value| {
        let settings = run(ir).lint_settings;
        let setting = settings
            .iter()
            .find(|setting| setting.id == "untreated-risk-above");
        setting.unwrap().evaluated
    };
    let mut ir = golden();
    for setting in run(&ir).lint_settings {
        let on = setting.level != Level::Allow;
        assert_eq!(setting.evaluated, on, "{}", setting.id);
    }
    threshold(&mut ir, "MEDIUM");
    assert!(!evaluated(&ir));
    set_level(&mut ir, "untreated-risk-above", "warn");
    assert!(evaluated(&ir));
    // The threshold of the profile is on another scale than the scheme.
    ir["lints"]["untreated_risk_above"] =
        json!({"id": "threatweaver.props.Level", "variant": "HIGH", "layer": "profile"});
    assert!(!evaluated(&ir));
}

// -- per lint ---------------------------------------------------------------

#[test]
fn every_lint_finds_what_it_is_for_and_names_the_ids() {
    for case in cases() {
        let mut ir = triggered(&case);
        // Turn the lint on, if it is off by default.
        set_level(&mut ir, case.lint, "warn");
        let analysis = run(&ir);
        let findings = found(&analysis, case.lint);
        assert_eq!(summary(&findings), case.expected, "{}", case.lint);
        for finding in findings {
            assert_message_names(finding);
        }
    }
}

#[test]
fn the_default_level_is_the_level_of_the_findings() {
    for case in cases() {
        if case.default == Level::Allow {
            continue;
        }
        let analysis = run(&triggered(&case));
        let findings = found(&analysis, case.lint);
        assert!(!findings.is_empty(), "{}", case.lint);
        for finding in findings {
            assert_eq!(finding.level, case.default, "{}", case.lint);
        }
    }
}

#[test]
fn a_lint_that_is_off_by_default_finds_nothing_until_configured() {
    for case in cases() {
        if case.default != Level::Allow {
            continue;
        }
        let analysis = run(&triggered(&case));
        assert!(found(&analysis, case.lint).is_empty(), "{}", case.lint);
    }
}

#[test]
fn every_level_can_be_set() {
    for case in cases() {
        for (name, expected) in [
            ("allow", None),
            ("warn", Some(Level::Warn)),
            ("deny", Some(Level::Deny)),
        ] {
            let mut ir = triggered(&case);
            set_level(&mut ir, case.lint, name);
            let analysis = run(&ir);
            let findings = found(&analysis, case.lint);
            match expected {
                None => assert!(findings.is_empty(), "{} at {name}", case.lint),
                Some(expected) => {
                    assert_eq!(findings.len(), case.expected.len(), "{}", case.lint);
                    assert!(
                        findings.iter().all(|finding| finding.level == expected),
                        "{} at {name}",
                        case.lint
                    );
                }
            }
            let setting = analysis
                .lint_settings
                .iter()
                .find(|setting| setting.id == case.lint)
                .unwrap();
            assert_eq!(
                format!("{:?}", setting.level).to_lowercase(),
                name,
                "{}",
                case.lint
            );
        }
    }
}

#[test]
fn a_clean_model_has_no_finding_of_the_other_lints() {
    // The golden model has an unassessed threat and an orphaned entry.
    let analysis = run(&golden());
    assert_eq!(
        lint_ids(&analysis),
        ["orphaned-assessment", "unassessed-threat"]
    );
    let mut ir = without_orphan();
    entry_for_repudiation(&mut ir);
    let analysis = run(&ir);
    assert!(analysis.lints.is_empty(), "{:?}", analysis.lints);
}

fn entry_for_repudiation(ir: &mut Value) {
    let mut triaged = bare(REPUDIATION);
    triaged["triage"] = json!({"kind": "not_applicable", "justification": "Not needed."});
    add_entry(ir, triaged);
}

// -- without an assessment ----------------------------------------------------

/// The golden IR as `analyze(model)` lowers it.
fn unassessed() -> Value {
    let mut ir = golden();
    ir["assessment"] = json!([]);
    ir
}

#[test]
fn without_an_assessment_one_finding_counts_the_threats() {
    let mut ir = unassessed();
    add_manual(&mut ir, manual("supply-chain", "f-order"));
    let analysis = run(&ir);
    assert_eq!(analysis.threats.len(), 5);
    let findings = found(&analysis, "unassessed-threat");
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].message,
        "5 threats are identified: there is no assessment yet"
    );
    assert_eq!(findings[0].level, Level::Warn);
    // It concerns every threat, so it doesn't list them.
    assert!(findings[0].threats.is_empty() && findings[0].elements.is_empty());
}

#[test]
fn the_finding_without_an_assessment_has_a_singular_and_needs_a_threat() {
    let mut ir = minimal();
    assert!(run(&ir).lints.is_empty());
    push(
        &mut ir,
        "elements",
        element(&mut golden(), "customer").clone(),
    );
    let golden = golden();
    for key in ["schemas", "boundaries"] {
        ir[key] = golden[key].clone();
    }
    ir["enums"]
        .as_array_mut()
        .unwrap()
        .extend(golden["enums"].as_array().unwrap().iter().cloned());
    add_manual(&mut ir, manual("phishing", "customer"));
    let analysis = run(&ir);
    let messages: Vec<&str> = found(&analysis, "unassessed-threat")
        .iter()
        .map(|finding| finding.message.as_str())
        .collect();
    assert_eq!(
        messages,
        ["1 threat is identified: there is no assessment yet"]
    );
}

#[test]
fn one_entry_makes_every_unassessed_threat_a_finding() {
    let mut ir = unassessed();
    entry_for_repudiation(&mut ir);
    let findings = |ir: &Value| -> Vec<Vec<String>> {
        found(&run(ir), "unassessed-threat")
            .iter()
            .map(|finding| finding.threats.clone())
            .collect()
    };
    assert_eq!(findings(&ir), [[DISCLOSURE], [SPOOFING], [TAMPERING]]);
    // An entry that names no threat counts: the user has started an assessment.
    let mut ir = unassessed();
    let mut orphan = bare(GONE);
    orphan["rating"] = rating("LOW", Some("Gone."));
    add_entry(&mut ir, orphan);
    assert_eq!(findings(&ir).len(), 4);
}

// -- the edge of each lint ----------------------------------------------------

#[test]
fn a_model_without_rules_and_manual_threats_has_no_threat_sources() {
    let mut ir = golden();
    ir["rules"] = json!([]);
    let analysis = run(&ir);
    let findings = found(&analysis, "no-threat-sources");
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].message,
        "no threats are possible: the model has no rules from a profile and no manual threats"
    );
}

#[test]
fn a_manual_threat_is_a_threat_source() {
    let mut ir = golden();
    ir["rules"] = json!([]);
    add_manual(&mut ir, manual("supply-chain", "f-order"));
    assert!(found(&run(&ir), "no-threat-sources").is_empty());
}

#[test]
fn a_model_without_elements_needs_no_threat_sources() {
    assert!(found(&run(&minimal()), "no-threat-sources").is_empty());
}

#[test]
fn a_required_property_with_a_default_or_a_value_is_not_missing() {
    let mut ir = golden();
    let field = require(&mut ir, "webshop.WebAppProps", "audit_logging");
    field["default"] = json!({"type": "bool", "value": false});
    remove_prop(&mut ir, "elements", "orders/api", "audit_logging");
    assert!(found(&run(&ir), "missing-required-property").is_empty());

    let mut ir = golden();
    require(&mut ir, "webshop.WebAppProps", "audit_logging");
    assert!(found(&run(&ir), "missing-required-property").is_empty());
}

#[test]
fn a_required_property_of_an_asset_names_the_asset() {
    let mut ir = golden();
    require(&mut ir, "threatweaver.model.Asset", "confidentiality");
    remove_prop(&mut ir, "assets", "order-data", "confidentiality");
    let analysis = run(&ir);
    let findings = found(&analysis, "missing-required-property");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].assets, ["order-data"]);
    assert!(findings[0].elements.is_empty());
    assert_message_names(findings[0]);
    assert!(findings[0].message.contains("confidentiality"));
}

#[test]
fn every_missing_property_is_a_finding() {
    let mut ir = golden();
    require(&mut ir, "threatweaver.props.FlowProps", "protocol");
    require(&mut ir, "threatweaver.props.FlowProps", "authenticated");
    // f-confirm has `protocol` and `encrypted`; `authenticated` is unset in
    // all three flows.
    let analysis = run(&ir);
    let findings = found(&analysis, "missing-required-property");
    assert_eq!(findings.len(), 4, "{findings:#?}");
}

#[test]
fn a_duplicate_of_an_unknown_threat_is_an_orphan_finding() {
    let mut ir = without_orphan();
    let mut duplicate = bare(REPUDIATION);
    duplicate["triage"] = json!({"kind": "duplicate", "of": GONE,
                                 "justification": "Same."});
    add_entry(&mut ir, duplicate);
    let analysis = run(&ir);
    let findings = found(&analysis, "orphaned-assessment");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].threats, [REPUDIATION]);
    assert!(
        findings[0].message.contains(GONE),
        "{}",
        findings[0].message
    );
    // The threat has no usable entry, so it is unassessed as well.
    assert_eq!(found(&analysis, "unassessed-threat").len(), 1);
}

#[test]
fn an_elimination_is_no_orphan_and_no_present_threat() {
    let mut ir = without_orphan();
    let mut elimination = bare(GONE);
    elimination["treatment"] = json!({"kind": "eliminate", "assumptions": [], "rationale": "Removed.",
        "change_reference": "ADR-12", "residual": null, "references": []});
    add_entry(&mut ir, elimination);
    let analysis = run(&ir);
    assert!(found(&analysis, "orphaned-assessment").is_empty());
    assert!(found(&analysis, "eliminated-threat-still-present").is_empty());
}

#[test]
fn flows_are_no_disconnected_elements_and_ports_count() {
    // Every element of the golden model has a flow, including `orders/db`.
    assert!(found(&run(&golden()), "disconnected-element").is_empty());
    let mut ir = golden();
    add_lonely_element(&mut ir);
    // A flow from `lonely` connects it.
    let mut flow = element(&mut ir, "f-confirm").clone();
    flow["id"] = json!("f-lonely");
    flow["flow"]["source"] = json!("lonely");
    flow["flow"]["pair"] = Value::Null;
    push(&mut ir, "elements", flow);
    assert!(found(&run(&ir), "disconnected-element").is_empty());
}

#[test]
fn a_pair_has_one_finding_and_names_both_flows() {
    let mut ir = golden();
    element(&mut ir, "f-confirm")["flow"]["source"] = json!("customer");
    element(&mut ir, "f-confirm")["flow"]["destination"] = json!("orders/api");
    let analysis = run(&ir);
    let findings = found(&analysis, "paired-flows-not-opposite");
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].message,
        "flows 'f-confirm' and 'f-order' are paired, but don't run in opposite directions"
    );
}

#[test]
fn a_pair_that_runs_in_opposite_directions_and_unpaired_flows_have_no_finding() {
    // The golden pair runs in opposite directions, `orders/f-store` is unpaired.
    assert!(found(&run(&golden()), "paired-flows-not-opposite").is_empty());
}

#[test]
fn a_pair_that_shares_only_one_endpoint_is_not_opposite() {
    let mut ir = golden();
    // f-confirm: orders/api -> orders/db. It starts where f-order ends, but
    // doesn't end where f-order starts.
    element(&mut ir, "f-confirm")["flow"]["destination"] = json!("orders/db");
    let analysis = run(&ir);
    assert_eq!(found(&analysis, "paired-flows-not-opposite").len(), 1);
}

#[test]
fn a_computed_residual_needs_no_rationale() {
    // An elimination without a residual gets the lowest level, which has no
    // rationale, and the rating has one.
    let mut ir = golden();
    entry(&mut ir, DISCLOSURE)["treatment"] = json!({"kind": "eliminate", "assumptions": [],
        "rationale": "Use TLS.", "change_reference": "ADR-12",
        "residual": null, "references": []});
    assert!(found(&run(&ir), "factor-without-rationale").is_empty());
}

#[test]
fn the_factors_of_an_elimination_without_a_threat_are_checked() {
    let mut ir = golden();
    let mut elimination = bare(GONE);
    elimination["rating"] = rating("HIGH", None);
    elimination["treatment"] = json!({"kind": "eliminate", "assumptions": [], "rationale": "Removed.",
        "change_reference": "ADR-12", "residual": null, "references": []});
    add_entry(&mut ir, elimination);
    let analysis = run(&ir);
    let findings = found(&analysis, "factor-without-rationale");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].threats, [GONE]);
}

#[test]
fn an_accepted_threat_is_never_unverified() {
    let mut ir = golden();
    entry(&mut ir, DISCLOSURE)["treatment"] =
        json!({"kind": "accept", "assumptions": [], "rationale": "Fine.", "references": []});
    set_level(&mut ir, "unverified-treatment", "warn");
    assert!(found(&run(&ir), "unverified-treatment").is_empty());
}

#[test]
fn a_verified_treatment_is_not_reported() {
    let mut ir = golden();
    set_level(&mut ir, "unverified-treatment", "warn");
    assert!(found(&run(&ir), "unverified-treatment").is_empty());
}

#[test]
fn only_rated_threats_at_or_above_the_level_are_untreated() {
    let mut ir = golden();
    let mut rated = bare(REPUDIATION);
    rated["rating"] = rating("MEDIUM", Some("Logs are missing."));
    add_entry(&mut ir, rated);
    threshold(&mut ir, "HIGH");
    set_level(&mut ir, "untreated-risk-above", "warn");
    let analysis = run(&ir);
    let findings = found(&analysis, "untreated-risk-above");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].threats, [DISCLOSURE]);
    // Neither the triaged nor the treated threat, at any level.
    threshold(&mut ir, "NONE");
    let analysis = run(&ir);
    let threats: Vec<&String> = found(&analysis, "untreated-risk-above")
        .iter()
        .flat_map(|finding| &finding.threats)
        .collect();
    assert_eq!(threats, [DISCLOSURE, REPUDIATION]);
    threshold(&mut ir, "MEDIUM");
    let analysis = run(&ir);
    let findings = found(&analysis, "untreated-risk-above");
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[1].threats, [REPUDIATION]);
    threshold(&mut ir, "CRITICAL");
    assert!(found(&run(&ir), "untreated-risk-above").is_empty());
}

#[test]
fn a_residual_equal_to_or_below_the_rating_is_fine() {
    let mut ir = golden();
    entry(&mut ir, DISCLOSURE)["treatment"] = json!({"kind": "transfer", "assumptions": [],
        "rationale": "The supplier takes it.", "references": [],
        "residual": rating("HIGH", Some("Same."))});
    assert!(found(&run(&ir), "residual-above-rating").is_empty());
}

#[test]
fn an_explicit_residual_of_a_transfer_or_an_elimination_needs_a_rationale() {
    // Unlike the computed residual, a residual the user wrote is checked.
    let mut ir = golden();
    entry(&mut ir, DISCLOSURE)["treatment"] = json!({"kind": "transfer", "assumptions": [],
        "rationale": "The supplier takes it.", "references": [],
        "residual": rating("LOW", None)});
    let mut elimination = bare(GONE);
    elimination["rating"] = rating("HIGH", Some("Was exposed."));
    elimination["treatment"] = json!({"kind": "eliminate", "assumptions": [], "rationale": "Removed.",
        "change_reference": "ADR-12", "residual": rating("LOW", None),
        "references": []});
    add_entry(&mut ir, elimination);
    let analysis = run(&ir);
    let findings = found(&analysis, "factor-without-rationale");
    assert_eq!(
        summary(&findings),
        [
            expect(&[DISCLOSURE], &["f-order"], &[]),
            expect(&[GONE], &[], &[]),
        ]
    );
    for finding in findings {
        assert!(finding.message.contains("residual"), "{}", finding.message);
        assert_message_names(finding);
    }
}

#[test]
fn the_residual_of_an_elimination_without_a_threat_is_compared_too() {
    let mut ir = golden();
    let mut elimination = bare(GONE);
    elimination["rating"] = rating("LOW", Some("Hardly exposed."));
    elimination["treatment"] = json!({"kind": "eliminate", "assumptions": [], "rationale": "Removed.",
        "change_reference": "ADR-12",
        "residual": rating("HIGH", Some("The replacement is worse.")),
        "references": []});
    add_entry(&mut ir, elimination);
    let analysis = run(&ir);
    let findings = found(&analysis, "residual-above-rating");
    // The element of an eliminated threat can be gone: the threat only.
    assert_eq!(summary(&findings), [expect(&[GONE], &[], &[])]);
    assert_message_names(findings[0]);
}

#[test]
fn only_a_mitigation_can_lack_a_control() {
    // Neither a transfer nor an acceptance references controls.
    let mut ir = golden();
    entry(&mut ir, DISCLOSURE)["treatment"] = json!({"kind": "transfer", "assumptions": [],
        "rationale": "The supplier takes it.", "references": [], "residual": null});
    let mut accepted = bare(REPUDIATION);
    accepted["rating"] = rating("LOW", Some("Logs are a nice-to-have."));
    accepted["treatment"] =
        json!({"kind": "accept", "assumptions": [], "rationale": "Fine.", "references": []});
    add_entry(&mut ir, accepted);
    let analysis = run(&ir);
    assert!(
        found(&analysis, "mitigation-without-control").is_empty(),
        "{:?}",
        analysis.lints
    );
}

// -- configuration ------------------------------------------------------------

#[test]
fn an_unknown_lint_or_level_is_a_problem() {
    let mut ir = golden();
    set_level(&mut ir, "no-such-lint", "warn");
    set_level(&mut ir, "unassessed-threat", "loud");
    let found = problems(&ir);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found.contains(&"unknown lint 'no-such-lint'".to_owned()));
    assert!(found.contains(
        &"lint 'unassessed-threat': unknown level 'loud', expected allow, warn or deny".to_owned()
    ));
}

#[test]
fn untreated_risk_above_needs_a_risk_level_once_it_is_on() {
    let mut ir = golden();
    set_level(&mut ir, "untreated-risk-above", "warn");
    assert_eq!(
        problems(&ir),
        ["lint 'untreated-risk-above' is enabled, but no risk level is configured"]
    );
    set_level(&mut ir, "untreated-risk-above", "allow");
    run(&ir);
}

#[test]
fn the_risk_level_must_belong_to_the_scheme() {
    let mut ir = golden();
    ir["lints"]["untreated_risk_above"] =
        json!({"id": RISK_LEVEL, "variant": "HUGE", "layer": "model"});
    assert_eq!(
        problems(&ir),
        ["lint 'untreated-risk-above': unknown variant 'HUGE' of 'threatweaver.rating.RiskLevel'"]
    );
    ir["lints"]["untreated_risk_above"] =
        json!({"id": "threatweaver.props.Level", "variant": "HIGH", "layer": "model"});
    assert_eq!(
        problems(&ir),
        [
            "lint 'untreated-risk-above': expected a level of 'threatweaver.rating.RiskLevel', got 'threatweaver.props.Level'"
        ]
    );
}

// -- all together -------------------------------------------------------------

fn everything() -> Value {
    let mut ir = golden();
    for case in cases() {
        // Without rules, most of the other lints find nothing.
        if case.lint != "no-threat-sources" {
            (case.trigger)(&mut ir);
        }
    }
    for lint in ["untreated-risk-above", "unverified-treatment"] {
        set_level(&mut ir, lint, "warn");
    }
    // Several findings of one lint, so that the order matters.
    let mut alone = element(&mut ir, "lonely").clone();
    alone["id"] = json!("alone");
    push(&mut ir, "elements", alone);
    let mut empty = element(&mut ir, "f-confirm").clone();
    empty["id"] = json!("f-empty");
    empty["flow"]["pair"] = Value::Null;
    push(&mut ir, "elements", empty);
    ir
}

#[test]
fn all_findings_are_collected_and_sorted() {
    let analysis = run(&everything());
    let mut lints: Vec<&str> = lint_ids(&analysis);
    lints.dedup();
    // Every lint but `eliminated-threat-still-present`,
    // `lint-config-not-applicable` and `no-threat-sources`, which this model
    // can't trigger together with the others (the second one needs the
    // threshold of another scale, which `untreated-risk-above` needs on the
    // scale of the scheme, and the third one a model without rules).
    assert_eq!(
        lints,
        [
            "data-store-without-data",
            "disconnected-element",
            "factor-without-rationale",
            "flow-without-data",
            "missing-required-property",
            "mitigation-without-control",
            "orphaned-assessment",
            "paired-flows-not-opposite",
            "residual-above-rating",
            "treatment-relies-on-invalid-assumption",
            "unassessed-threat",
            "untreated-risk-above",
            "unvalidated-assumption",
            "unverified-treatment",
        ]
    );
    let keys: Vec<_> = analysis
        .lints
        .iter()
        .map(|finding| {
            (
                finding.lint,
                &finding.threats,
                &finding.assumptions,
                &finding.assets,
                &finding.elements,
                &finding.message,
            )
        })
        .collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
}

#[test]
fn the_order_of_the_ir_does_not_change_the_findings() {
    let ir = everything();
    let expected = run(&ir).lints_json();
    let mut reversed = ir.clone();
    for key in [
        "elements",
        "assets",
        "assessment",
        "controls",
        "rules",
        "schemas",
        "boundaries",
        "components",
        "assumptions",
    ] {
        reversed[key].as_array_mut().unwrap().reverse();
    }
    assert_ne!(reversed, ir);
    assert_eq!(run(&reversed).lints_json(), expected);
    let elements = found(&run(&ir), "disconnected-element")
        .iter()
        .map(|finding| finding.elements[0].clone())
        .collect::<Vec<_>>();
    assert_eq!(elements, ["alone", "lonely"]);
}

#[test]
fn the_findings_are_json() {
    let analysis = run(&without_orphan());
    let parsed: Vec<Value> = serde_json::from_str(&analysis.lints_json()).unwrap();
    assert_eq!(
        parsed,
        [json!({
            "lint": "unassessed-threat",
            "level": "warn",
            "message": parsed[0]["message"],
            "elements": ["orders/api"],
            "assets": [],
            "assumptions": [],
            "threats": [REPUDIATION],
        })]
    );
}

// -- the assumption lints ------------------------------------------------------

#[test]
fn the_assumption_lints_name_the_ids_in_their_messages() {
    let mut ir = golden();
    add_assumption(&mut ir, assumption("vpn", "unvalidated"));
    add_assumption(&mut ir, assumption("pki", "invalid"));
    add_assumption(&mut ir, assumption("dns", "invalid"));
    entry(&mut ir, TAMPERING)["treatment"]["assumptions"] = json!(["pki"]);
    add_entry(&mut ir, elimination(&["dns", "pki"]));
    let analysis = run(&ir);
    let messages = |lint: &str| -> Vec<String> {
        found(&analysis, lint)
            .iter()
            .map(|finding| finding.message.clone())
            .collect()
    };
    assert_eq!(
        messages("unvalidated-assumption"),
        ["assumption 'vpn' is unvalidated"]
    );
    assert_eq!(
        messages("treatment-relies-on-invalid-assumption"),
        [
            format!(
                "threat '{TAMPERING}': the 'mitigate' treatment relies on the invalid \
                 assumption 'pki'"
            ),
            format!(
                "threat '{REMOVED}': the 'eliminate' treatment relies on the invalid \
                 assumptions 'dns', 'pki'"
            ),
        ]
    );
}

#[test]
fn a_treatment_on_valid_or_unvalidated_assumptions_is_not_reported() {
    let mut ir = golden();
    add_assumption(&mut ir, assumption("pki", "validated"));
    add_assumption(&mut ir, assumption("vpn", "unvalidated"));
    entry(&mut ir, TAMPERING)["treatment"]["assumptions"] = json!(["pki", "vpn"]);
    add_entry(&mut ir, elimination(&["pki"]));
    let analysis = run(&ir);
    assert!(found(&analysis, "treatment-relies-on-invalid-assumption").is_empty());
    assert_eq!(found(&analysis, "unvalidated-assumption").len(), 1);
}

#[test]
fn an_orphaned_entry_on_an_invalid_assumption_is_not_reported() {
    let mut ir = golden();
    add_assumption(&mut ir, assumption("pki", "invalid"));
    entry(&mut ir, STORE)["treatment"] = json!({"kind": "accept", "rationale": "Fine.",
        "references": [], "assumptions": ["pki"]});
    entry(&mut ir, STORE)["rating"] = rating("LOW", Some("Low."));
    let analysis = run(&ir);
    assert!(found(&analysis, "treatment-relies-on-invalid-assumption").is_empty());
    assert_eq!(found(&analysis, "orphaned-assessment").len(), 1);
}

#[test]
fn an_invalid_assumption_no_treatment_relies_on_is_not_reported() {
    let mut ir = golden();
    add_assumption(&mut ir, assumption("pki", "invalid"));
    add_assumption(&mut ir, assumption("dns", "validated"));
    let analysis = run(&ir);
    assert!(found(&analysis, "treatment-relies-on-invalid-assumption").is_empty());
    assert!(found(&analysis, "unvalidated-assumption").is_empty());
}

#[test]
fn assumption_findings_do_not_depend_on_the_order_of_the_ir() {
    let mut forward = golden();
    for (id, status) in [("a", "unvalidated"), ("b", "invalid"), ("c", "unvalidated")] {
        add_assumption(&mut forward, assumption(id, status));
    }
    entry(&mut forward, TAMPERING)["treatment"]["assumptions"] = json!(["b"]);
    add_entry(&mut forward, elimination(&["b"]));
    let mut backward = forward.clone();
    for key in ["assumptions", "assessment"] {
        backward[key].as_array_mut().unwrap().reverse();
    }
    assert_eq!(run(&forward).lints, run(&backward).lints);
    let ids: Vec<Vec<String>> = run(&forward)
        .lints
        .iter()
        .filter(|finding| finding.lint == "unvalidated-assumption")
        .map(|finding| finding.assumptions.clone())
        .collect();
    assert_eq!(ids, [vec!["a".to_owned()], vec!["c".to_owned()]]);
}

// -- manual threats ------------------------------------------------------------

const SUPPLY_CHAIN: &str = "supply-chain@f-order";

fn rated(threat: &str, variant: &str) -> Value {
    let mut entry = bare(threat);
    entry["rating"] = rating(variant, Some("Rated."));
    entry
}

#[test]
fn an_unassessed_manual_threat_is_reported_like_any_other() {
    let mut ir = golden();
    add_manual(&mut ir, manual("supply-chain", "f-order"));
    let analysis = run(&ir);
    let findings = found(&analysis, "unassessed-threat");
    assert_eq!(findings.len(), 2);
    let finding = findings
        .iter()
        .find(|finding| finding.threats == [SUPPLY_CHAIN])
        .expect("a finding for the manual threat");
    assert_eq!(finding.elements, ["f-order"]);
    assert_eq!(finding.level, Level::Warn);
    assert_message_names(finding);
}

#[test]
fn an_assessed_manual_threat_is_not_unassessed() {
    let mut ir = golden();
    add_manual(&mut ir, manual("supply-chain", "f-order"));
    let mut triaged = bare(SUPPLY_CHAIN);
    triaged["triage"] = json!({"kind": "not_applicable", "justification": "No dependencies."});
    add_entry(&mut ir, triaged);
    let analysis = run(&ir);
    assert!(
        found(&analysis, "unassessed-threat")
            .iter()
            .all(|finding| finding.threats != [SUPPLY_CHAIN])
    );
}

#[test]
fn the_entry_of_a_removed_manual_threat_is_an_orphan_finding_naming_the_threat_only() {
    let mut ir = without_orphan();
    add_entry(&mut ir, rated(SUPPLY_CHAIN, "LOW"));
    let analysis = run(&ir);
    let findings = found(&analysis, "orphaned-assessment");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].threats, [SUPPLY_CHAIN]);
    assert!(findings[0].elements.is_empty());
    assert!(findings[0].message.contains("manual threat 'supply-chain'"));
}

#[test]
fn eliminating_a_manual_threat_that_is_still_there_is_reported() {
    let mut ir = without_orphan();
    add_manual(&mut ir, manual("supply-chain", "f-order"));
    let mut elimination = bare(SUPPLY_CHAIN);
    elimination["treatment"] = json!({"kind": "eliminate", "assumptions": [],
        "rationale": "Vendored.", "change_reference": "ADR-12", "residual": null,
        "references": []});
    add_entry(&mut ir, elimination);
    let analysis = run(&ir);
    let findings = found(&analysis, "eliminated-threat-still-present");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].threats, [SUPPLY_CHAIN]);
    assert_eq!(findings[0].elements, ["f-order"]);
}

#[test]
fn a_manual_threat_whose_treatment_relies_on_an_invalid_assumption_is_denied() {
    let mut ir = golden();
    add_assumption(&mut ir, assumption("pki", "invalid"));
    add_manual(&mut ir, manual("supply-chain", "f-order"));
    let mut accepted = rated(SUPPLY_CHAIN, "LOW");
    accepted["treatment"] = json!({"kind": "accept", "assumptions": ["pki"],
        "rationale": "Fine.", "references": []});
    add_entry(&mut ir, accepted);
    let analysis = run(&ir);
    let findings = found(&analysis, "treatment-relies-on-invalid-assumption");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].level, Level::Deny);
    assert_eq!(findings[0].threats, [SUPPLY_CHAIN]);
    assert_eq!(findings[0].elements, ["f-order"]);
    assert_eq!(findings[0].assumptions, ["pki"]);
}

#[test]
fn findings_on_manual_threats_do_not_depend_on_the_order_of_the_ir() {
    let mut forward = golden();
    add_manual(&mut forward, manual("supply-chain", "f-order"));
    add_manual(&mut forward, manual("aa", "customer"));
    add_entry(&mut forward, rated("gone@f-order", "LOW"));
    let mut backward = forward.clone();
    for key in ["manual_threats", "assessment"] {
        backward[key].as_array_mut().unwrap().reverse();
    }
    let analysis = run(&forward);
    assert_eq!(analysis.lints, run(&backward).lints);
    let threats: Vec<&str> = found(&analysis, "unassessed-threat")
        .iter()
        .map(|finding| finding.threats[0].as_str())
        .collect();
    let mut sorted = threats.clone();
    sorted.sort();
    assert_eq!(threats, sorted);
    assert!(threats.contains(&"aa@customer") && threats.contains(&SUPPLY_CHAIN));
}
