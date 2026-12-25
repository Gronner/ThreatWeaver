//! The report end to end: data, Typst compile and PDF.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use typst::World;
use typst::layout::{Frame, FrameItem, Point};
use typst::visualize::{Geometry, ImageKind, Paint};

use super::testing::{analysis_of, generated, locker_shop, with_assumptions, with_manual_threats};
use super::world::{Environment, ReportWorld};
use super::*;
use crate::testing::golden;

mod blocks;
mod diagram;

fn options() -> Options {
    Options {
        template_dir: None,
        font_paths: Vec::new(),
        creation_date: (2027, 1, 15),
        language: "en".into(),
        pdf_ua: true,
        diagram_risk_colors: false,
    }
}

fn collect_text(frame: &Frame, out: &mut Vec<String>) {
    for (_, item) in frame.items() {
        match item {
            FrameItem::Text(text) => out.push(text.text.to_string()),
            FrameItem::Group(group) => collect_text(&group.frame, out),
            _ => {}
        }
    }
}

/// The text of each page, runs separated by a space and white space
/// collapsed. (Text inside the diagram is an image here. The Python tests
/// read it from the PDF.)
fn pages_text(document: &PagedDocument) -> Vec<String> {
    document
        .pages()
        .iter()
        .map(|page| {
            let mut runs = Vec::new();
            collect_text(&page.frame, &mut runs);
            runs.join(" ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

fn world_of(analysis: &Analysis, options: &Options) -> Result<ReportWorld, Vec<String>> {
    ReportWorld::new(
        serde_json::to_vec(&data::build(analysis)).unwrap(),
        &Environment {
            template_dir: options.template_dir.clone(),
            font_paths: options.font_paths.clone(),
            date: options.creation_date,
            language: options.language.clone(),
            diagram_risk_colors: options.diagram_risk_colors,
        },
    )
}

fn document_of(ir: &Value, options: &Options) -> PagedDocument {
    let analysis = analysis_of(ir);
    let world = world_of(&analysis, options).unwrap_or_else(|problems| panic!("{problems:?}"));
    layout(&world).unwrap_or_else(|problems| panic!("{problems:#?}"))
}

/// The text of the report of `ir`, one string per page.
fn pages_of(ir: &Value, options: &Options) -> Vec<String> {
    pages_text(&document_of(ir, options))
}

fn pdf_of(ir: &Value, options: &Options) -> Vec<u8> {
    generate(&analysis_of(ir), options).unwrap_or_else(|problems| panic!("{problems:#?}"))
}

/// A directory that is removed when it goes out of scope.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("threatweaver-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.0.join(name), text).unwrap();
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn with_template(directory: &Scratch) -> Options {
    Options {
        template_dir: Some(directory.path().to_owned()),
        ..options()
    }
}

#[test]
fn the_web_shop_report_is_a_pdf_with_every_section() {
    let pdf = pdf_of(&golden(), &options());
    assert!(pdf.starts_with(b"%PDF-"));
    let pages = pages_of(&golden(), &options());
    let text = pages.join("\n");
    let headings = [
        "Scope",
        "System overview",
        "Elements and assets",
        "Mitigation status",
        "Threats per element",
        "Threat details",
        "Controls",
        "Lint summary",
        "Eliminated threats",
        "Rules used",
    ];
    // Every chapter starts on a page of its own, in this order. The first page
    // has the title above the heading.
    assert_eq!(pages.len(), headings.len(), "{pages:#?}");
    for (index, (page, heading)) in pages.iter().zip(headings).enumerate() {
        let numbered = format!("{} {heading}", index + 1);
        assert!(
            page.starts_with(&numbered) || index == 0 && page.contains(&numbered),
            "no {numbered}: {page}"
        );
    }
    // The status section says where to find the orphaned entry.
    assert!(
        pages[3].contains("are listed in the section “Eliminated threats”."),
        "{}",
        pages[3]
    );
    assert!(pages[0].contains("Web shop"));
    assert!(text.contains("STRIDE.T.flow-tampering@f-order"));
    assert!(text.contains("HIGH → LOW"));
    assert!(text.contains("Card data, Order data"));
    // The orphaned entry of the example, with its suggestion.
    assert!(compact(&text).contains("@orders/f-store"), "{text}");
}

/// The text of the lint summary of the report of `ir`.
fn lint_summary_of(ir: &Value) -> String {
    let text = pages_of(ir, &options()).join(" ");
    let start = text.find("Lint summary").expect("a lint summary");
    let end = start
        + text[start..]
            .find("Eliminated threats")
            .expect("a next chapter");
    text[start..end].to_owned()
}

/// Without spaces: IDs are wrapped inside the PDF.
fn compact(text: &str) -> String {
    text.replace(' ', "")
}

/// The golden IR without its orphaned entry, and with the one unassessed
/// threat triaged: no finding at the default levels.
fn without_findings() -> Value {
    let mut ir = golden();
    let entries = ir["assessment"].as_array_mut().unwrap();
    entries.retain(|entry| entry["threat"] != "STRIDE.T.flow-tampering@orders/f-store");
    entries.push(json!({"threat": "STRIDE.R.no-audit-logging@orders/api",
        "triage": {"kind": "not_applicable", "justification": "Not needed."},
        "rating": null, "treatment": null, "verification": null}));
    ir
}

#[test]
fn the_lint_summary_without_findings_says_so_and_lists_the_lints() {
    let ir = without_findings();
    let summary = lint_summary_of(&ir);
    assert!(summary.contains("No lint finding."), "{summary}");
    assert!(summary.contains("found nothing"), "{summary}");
    // Every lint is listed, and those at level allow weren't evaluated.
    for id in [
        "unassessed-threat",
        "missing-required-property",
        "flow-without-data",
    ] {
        assert!(summary.contains(id), "{id}: {summary}");
    }
    assert_eq!(summary.matches("not evaluated").count(), 2, "{summary}");
    assert!(!summary.contains("Concerns"), "{summary}");
    // The PDF/UA check is on in `options`.
    assert!(pdf_of(&ir, &options()).starts_with(b"%PDF-"));
}

#[test]
fn the_lint_summary_counts_in_singular_and_plural() {
    let mut one = golden();
    one["assessment"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["threat"] != "STRIDE.T.flow-tampering@orders/f-store");
    let summary = lint_summary_of(&one);
    assert!(
        summary.contains("1 finding: 0 at level deny, 1 at level warn."),
        "{summary}"
    );
    assert!(
        compact(&summary).contains("STRIDE.R.no-audit-logging@orders/api"),
        "{summary}"
    );
    let summary = lint_summary_of(&golden());
    assert!(
        summary.contains("2 findings: 0 at level deny, 2 at level warn."),
        "{summary}"
    );
    assert!(summary.contains("orphaned-assessment"), "{summary}");
    assert!(
        compact(&summary).contains("STRIDE.T.flow-tampering@orders/f-store"),
        "{summary}"
    );
    assert!(pdf_of(&golden(), &options()).starts_with(b"%PDF-"));
}

#[test]
fn the_lint_summary_with_findings_at_level_deny() {
    let mut ir = golden();
    ir["lints"]["levels"] = json!({"unassessed-threat": "deny",
                                    "orphaned-assessment": "allow"});
    let summary = lint_summary_of(&ir);
    assert!(
        summary.contains("1 finding: 1 at level deny, 0 at level warn."),
        "{summary}"
    );
    assert!(summary.contains("deny"), "{summary}");
    assert!(compact(&summary).contains(",orders/api"), "{summary}");
    assert!(pdf_of(&ir, &options()).starts_with(b"%PDF-"));
}

#[test]
fn the_lint_summary_lists_denied_findings_first() {
    let mut ir = golden();
    // `orphaned-assessment` sorts before `unassessed-threat`.
    ir["lints"]["levels"] = json!({"unassessed-threat": "deny"});
    let summary = lint_summary_of(&ir);
    assert!(
        summary.contains("2 findings: 1 at level deny, 1 at level warn."),
        "{summary}"
    );
    let table = summary
        .split_once("Concerns")
        .expect("a table of findings")
        .1;
    let denied = table
        .find("no valid entry for it")
        .expect("the denied finding");
    let warned = table.find("is orphaned").expect("the warned finding");
    assert!(denied < warned, "{table}");
    let bytes = pdf_of(&ir, &options());
    assert_eq!(bytes, pdf_of(&ir, &options()));
}

#[test]
fn the_same_input_gives_the_same_bytes() {
    let first = pdf_of(&golden(), &options());
    let second = pdf_of(&golden(), &options());
    assert_eq!(first, second);
    // On another thread, with a cold cache.
    let third = std::thread::spawn(|| pdf_of(&golden(), &options()))
        .join()
        .unwrap();
    assert_eq!(first, third);
}

#[test]
fn the_same_input_with_assumptions_gives_the_same_bytes() {
    assert_eq!(
        pdf_of(&with_assumptions(), &options()),
        pdf_of(&with_assumptions(), &options())
    );
}

#[test]
fn the_same_input_with_manual_threats_gives_the_same_bytes() {
    assert_eq!(
        pdf_of(&with_manual_threats(), &options()),
        pdf_of(&with_manual_threats(), &options())
    );
}

/// The text of the scope section of the report of `ir`.
fn scope_of(ir: &Value) -> String {
    let text = pages_of(ir, &options()).join(" ");
    let end = text.find("System overview").expect("a next chapter");
    text[..end].to_owned()
}

#[test]
fn without_assumptions_the_scope_says_so() {
    let scope = scope_of(&golden());
    assert!(compact(&scope).contains("Assumptions:none"), "{scope}");
    assert!(!scope.contains("Relied on by"), "{scope}");
}

#[test]
fn the_scope_lists_the_assumptions() {
    let scope = scope_of(&with_assumptions());
    assert!(
        compact(&scope).contains("Assumptions:3assumptions:1unvalidated,1validated,1invalid"),
        "{scope}"
    );
    for expected in [
        "Relied on by",
        "Orders only come through the VPN",
        "The shop isn't reachable from the internet.",
        "Evidence: PKI-1, AUDIT-7",
        "unvalidated",
    ] {
        assert!(scope.contains(expected), "no {expected}: {scope}");
    }
    let squeezed = compact(&scope);
    for id in [
        "vpn-only",
        "orders/api",
        "internet",
        "order-signing",
        "order-data",
        "STRIDE.I.unencrypted-flow@f-debug-port",
    ] {
        assert!(squeezed.contains(id), "no {id}: {scope}");
    }
}

#[test]
fn one_assumption_is_counted_in_the_singular() {
    let mut ir = with_assumptions();
    ir["assumptions"].as_array_mut().unwrap().truncate(1);
    for entry in ir["assessment"].as_array_mut().unwrap() {
        if let Some(treatment) = entry.get_mut("treatment")
            && treatment.is_object()
        {
            treatment["assumptions"] = json!([]);
        }
    }
    let scope = scope_of(&ir);
    assert!(
        compact(&scope).contains("Assumptions:1assumption:0unvalidated,0validated,1invalid"),
        "{scope}"
    );
}

#[test]
fn the_scope_counts_the_manual_threats() {
    let scope = scope_of(&with_manual_threats());
    assert!(
        compact(&scope).contains("Threats:6threats:4identifiedby4rules,2addedmanually"),
        "{scope}"
    );
}

#[test]
fn one_manual_threat_is_counted_in_the_singular() {
    let mut ir = with_manual_threats();
    ir["manual_threats"].as_array_mut().unwrap().remove(0);
    let scope = scope_of(&ir);
    assert!(
        compact(&scope).contains("Threats:5threats:4identifiedby4rules,1addedmanually"),
        "{scope}"
    );
}

#[test]
fn without_manual_threats_the_scope_doesnt_mention_them() {
    let scope = scope_of(&golden());
    assert!(
        compact(&scope).contains("Threats:4threatsidentifiedby4rules"),
        "{scope}"
    );
    assert!(!scope.contains("manually"), "{scope}");
    let mut ir = golden();
    ir["rules"] = json!([]);
    ir["assessment"] = json!([]);
    ir["manual_threats"] = json!([{"id": "only", "element": "f-order", "title": "Only",
        "description": "", "category": null, "addressed_by": [], "references": []}]);
    let scope = scope_of(&ir);
    assert!(
        compact(&scope).contains("Threats:1threat:0identifiedby0rules,1addedmanually"),
        "{scope}"
    );
}

/// The text between two chapters of the report of `ir`.
fn between(ir: &Value, start: &str, end: &str) -> String {
    let text = pages_of(ir, &options()).join(" ");
    let from = text.find(start).expect("a chapter");
    let to = from + text[from..].find(end).expect("a next chapter");
    text[from..to].to_owned()
}

#[test]
fn the_threats_of_an_element_mark_manual_threats() {
    let text = between(
        &with_manual_threats(),
        "Threats per element",
        "Threat details",
    );
    let squeezed = compact(&text);
    for expected in [
        "supply-chain",
        "audit-trail",
        "Compromised{{dependency}}intheorderservice",
        "Audittrailcanberewritten",
    ] {
        assert!(squeezed.contains(expected), "no {expected}: {text}");
    }
    // The two manual threats are marked, the others aren't.
    assert_eq!(text.matches("manual").count(), 2, "{text}");
}

#[test]
fn the_details_show_a_manual_threat_as_written() {
    let text = between(&with_manual_threats(), "Threat details", "Controls ID");
    let squeezed = compact(&text);
    for expected in [
        "Compromised{{dependency}}intheorderservice",
        "Amaliciousupdateof{%apackageendsupinthebuild.",
        "Addedmanually",
        "Tampering",
        "CAPEC-538,CWE-1357",
        "Affectedassets",
        "Dependenciesarepinned.",
    ] {
        assert!(squeezed.contains(expected), "no {expected}: {text}");
    }
    assert_eq!(text.matches("Added manually").count(), 2, "{text}");
}

#[test]
fn without_manual_threats_the_report_doesnt_mention_them() {
    let text = pages_of(&golden(), &options()).join(" ");
    assert!(!text.contains("manual"), "{text}");
    assert!(!text.contains("Added manually"), "{text}");
}

#[test]
fn the_rules_section_lists_rules_only() {
    let text = pages_of(&with_manual_threats(), &options()).join(" ");
    let rules = &text[text.find("Rules used").expect("the rules section")..];
    assert!(!rules.contains("supply-chain"), "{rules}");
    assert!(!rules.contains("audit-trail"), "{rules}");
}

#[test]
fn the_details_name_the_assumptions_a_treatment_relies_on() {
    let text = pages_of(&with_assumptions(), &options()).join(" ");
    let start = text.find("Threat details").expect("details");
    let end = text.find("Controls ID").expect("the controls chapter");
    let details = &text[start..end];
    // Bold text is a run of its own, so spaces are compared away.
    assert!(
        compact(details).contains(&compact(
            "Relies on: The PKI is managed (validated), Orders only come through the VPN (invalid)"
        )),
        "{details}"
    );
    assert!(
        details.contains("(relies on an invalid assumption)"),
        "{details}"
    );
    let eliminated = &text[text.rfind("Eliminated threats").expect("eliminated")..];
    assert!(
        compact(eliminated).contains(&compact(
            "Relies on: Orders only come through the VPN (invalid)"
        )),
        "{eliminated}"
    );
}

#[test]
fn the_lint_summary_names_the_assumptions_of_a_finding() {
    let summary = lint_summary_of(&with_assumptions());
    let squeezed = compact(&summary);
    assert!(squeezed.contains("unvalidated-assumption"), "{summary}");
    assert!(
        squeezed.contains("treatment-relies-on-invalid-assumption"),
        "{summary}"
    );
    // The message, then the IDs the finding concerns.
    assert!(
        squeezed.contains("assumption'dns-secure'isunvalidateddns-secure"),
        "{summary}"
    );
    assert!(squeezed.contains("2atleveldeny"), "{summary}");
}

#[test]
fn the_creation_date_comes_from_the_options() {
    let other = Options {
        creation_date: (2028, 2, 3),
        ..options()
    };
    assert_ne!(pdf_of(&golden(), &options()), pdf_of(&golden(), &other));
    let text = pages_of(&golden(), &other).join("\n");
    assert!(text.contains("2028-02-03"), "{text}");
}

#[test]
fn the_default_template_conforms_to_pdf_ua() {
    // `generate` fails with PDF/UA-1 errors otherwise. Cover the other
    // branches of the template, too: an empty model and one above the limit.
    for ir in [
        golden(),
        with_assumptions(),
        with_manual_threats(),
        generated(0, &[], json!([]), |_| None),
        generated(101, &[(0, 1)], json!([]), |_| None),
    ] {
        pdf_of(&ir, &options());
    }
}

#[test]
fn a_template_without_a_title_fails_the_pdf_ua_check_unless_it_is_off() {
    let directory = Scratch::new("no-title");
    directory.write("main.typ", "= Hello\n");
    let analysis = analysis_of(&golden());
    let problems = generate(&analysis, &with_template(&directory)).unwrap_err();
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("PDF/UA-1") && problem.contains("title")),
        "{problems:?}"
    );
    let relaxed = Options {
        pdf_ua: false,
        ..with_template(&directory)
    };
    assert!(generate(&analysis, &relaxed).unwrap().starts_with(b"%PDF-"));
}

const HOSTILE: [&str; 3] = ["a*b_c #x $", "#panic(\"injected\")", "$#panic(\"x\")$"];

/// The golden IR with `text` in the name of an element, a boundary and a
/// flow, and in the title of a rule, and in a manual threat.
fn hostile(text: &str) -> Value {
    let mut ir = golden();
    ir["boundaries"][0]["name"] = json!(format!("B {text}"));
    for element in ir["elements"].as_array_mut().unwrap() {
        match element["id"].as_str().unwrap() {
            "customer" => element["name"] = json!(format!("E {text}")),
            "f-order" => element["name"] = json!(format!("F {text}")),
            _ => {}
        }
    }
    ir["rules"][1]["title"] = json!(format!("R {text} {{{{ target.name }}}}"));
    ir["manual_threats"] = json!([{"id": "manual", "element": "customer",
        "title": format!("M {text}"), "description": format!("D {text}"),
        "category": null, "addressed_by": [], "references": [format!("X {text}")]}]);
    ir
}

#[test]
fn hostile_names_appear_verbatim_and_run_nothing() {
    for text in HOSTILE {
        let pages = pages_of(&hostile(text), &options()).join("\n");
        for prefix in ["B", "E", "F"] {
            assert!(
                pages.contains(&format!("{prefix} {text}")),
                "'{prefix} {text}' is missing in: {pages}"
            );
        }
        assert!(pages.contains(&format!("R {text} Orders API")), "{pages}");
        for prefix in ["M", "D", "X"] {
            assert!(
                pages.contains(&format!("{prefix} {text}")),
                "'{prefix} {text}' is missing in: {pages}"
            );
        }
        assert!(pdf_of(&hostile(text), &options()).starts_with(b"%PDF-"));
    }
}

/// A model with 64 leaf boundaries three levels deep and flows between
/// random elements of different boundaries, as in the spike.
fn crowded(nodes: usize, flows: usize) -> Value {
    let mut boundaries = Vec::new();
    let boundary = |id: &str, name: &str, parent: Option<&str>| json!({"id": id, "name": name, "description": "", "parent": parent});
    for top in 0..4 {
        boundaries.push(boundary(&format!("t{top}"), &format!("Top {top}"), None));
        for middle in 0..4 {
            let middle_id = format!("t{top}-m{middle}");
            boundaries.push(boundary(&middle_id, &middle_id, Some(&format!("t{top}"))));
            for leaf in 0..4 {
                let leaf_id = format!("{middle_id}-l{leaf}");
                boundaries.push(boundary(&leaf_id, &leaf_id, Some(&middle_id)));
            }
        }
    }
    let leaf_of = |index: usize| {
        let leaf = index % 64;
        format!("t{}-m{}-l{}", leaf / 16, (leaf / 4) % 4, leaf % 4)
    };
    // A fixed pseudo random sequence.
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = |bound: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((state >> 33) as usize) % bound
    };
    let mut pairs = Vec::new();
    while pairs.len() < flows {
        let (source, destination) = (next(nodes), next(nodes));
        if leaf_of(source) != leaf_of(destination) {
            pairs.push((source, destination));
        }
    }
    generated(nodes, &pairs, Value::Array(boundaries), |index| {
        Some(leaf_of(index))
    })
}

#[test]
fn a_diagram_at_the_limit_lays_out() {
    // 100 elements and 200 flows, all crossing boundaries: the heaviest
    // graph the diagram draws. diagraph runs with `fail-on: "error"`, so a
    // failed layout fails the compile.
    let ir = crowded(100, 200);
    let diagram = data::build(&analysis_of(&ir)).diagram;
    assert_eq!(diagram.status, dot::DiagramStatus::Drawn);
    assert_eq!((diagram.elements, diagram.flows), (100, 200));
    assert!(pdf_of(&ir, &options()).starts_with(b"%PDF-"));
}

#[test]
fn above_the_limit_the_report_has_a_notice_and_no_diagram() {
    let text = pages_of(&crowded(101, 150), &options()).join("\n");
    assert!(
        text.contains("The model has 101 elements and 150 flows"),
        "{text}"
    );
    assert!(text.contains("up to 100 elements and 200 flows"), "{text}");
    let text = pages_of(&crowded(50, 201), &options()).join("\n");
    assert!(
        text.contains("The model has 50 elements and 201 flows"),
        "{text}"
    );
    let at_limit = pages_of(&crowded(100, 50), &options()).join("\n");
    assert!(!at_limit.contains("The diagram is left out"));
}

#[test]
fn an_empty_model_has_a_report() {
    let text = pages_of(&generated(0, &[], json!([]), |_| None), &options()).join("\n");
    assert!(text.contains("The model has no elements, so there is no diagram."));
    assert!(text.contains("No threats were identified."));
}

#[test]
fn a_custom_template_reads_the_data_and_the_sections() {
    let directory = Scratch::new("custom");
    directory.write(
        "main.typ",
        r#"#import "@threatweaver/default-report:1.0.0": *
#let data = json("data.json")
#show: report-style.with(data)
= Custom #data.model.name
#rules-section(data)
#include "extra.typ"
"#,
    );
    directory.write("extra.typ", "Extra file.\n");
    let text = pages_of(&golden(), &with_template(&directory)).join("\n");
    assert!(text.contains("Custom Web shop"), "{text}");
    assert!(text.contains("Rules used"));
    assert!(text.contains("Extra file."));
    assert!(!text.contains("Threat details"));
}

#[test]
fn template_errors_are_collected_with_their_place() {
    let directory = Scratch::new("broken");
    directory.write("main.typ", "= Title\n#let a = )\n#let b = ]\n");
    let problems = generate(&analysis_of(&golden()), &with_template(&directory)).unwrap_err();
    // The errors of both lines are reported, not only the first.
    for line in ["main.typ:2:", "main.typ:3:"] {
        assert!(
            problems.iter().any(|problem| problem.starts_with(line)),
            "{problems:#?}"
        );
    }
}

#[test]
fn an_unknown_variable_is_reported_with_its_hint() {
    let directory = Scratch::new("unknown");
    directory.write("main.typ", "#let a = missing-one\n");
    let problems = generate(&analysis_of(&golden()), &with_template(&directory)).unwrap_err();
    assert_eq!(problems.len(), 1, "{problems:#?}");
    assert!(
        problems[0].starts_with("main.typ:1:10: unknown variable: missing-one"),
        "{problems:#?}"
    );
}

#[test]
fn a_package_that_isnt_bundled_is_named() {
    let directory = Scratch::new("package");
    for (import, problem) in [
        // Not bundled, and another version of a bundled one.
        (
            "@preview/cetz:0.3.0",
            "package not found (searched for @preview/cetz:0.3.0)",
        ),
        (
            "@preview/diagraph:0.3.0",
            "package not found (searched for @preview/diagraph:0.3.0)",
        ),
    ] {
        directory.write("main.typ", &format!("#import \"{import}\"\n"));
        let problems = generate(&analysis_of(&golden()), &with_template(&directory)).unwrap_err();
        assert_eq!(problems, [format!("main.typ:1:9: {problem}")]);
    }
}

#[test]
fn a_syntax_error_in_an_included_file_names_the_file() {
    let directory = Scratch::new("include");
    directory.write("main.typ", "#include \"part.typ\"\n");
    directory.write("part.typ", "#let x = (1, 2\n");
    let problems = generate(&analysis_of(&golden()), &with_template(&directory)).unwrap_err();
    assert!(
        problems
            .iter()
            .any(|problem| problem.starts_with("part.typ:")),
        "{problems:#?}"
    );
}

#[test]
fn a_template_without_an_entry_point_or_a_directory_is_a_problem() {
    let directory = Scratch::new("empty");
    let analysis = analysis_of(&golden());
    let problems = generate(&analysis, &with_template(&directory)).unwrap_err();
    assert_eq!(
        problems,
        [format!(
            "template directory '{}' has no 'main.typ'",
            directory.path().display()
        )]
    );
    let missing = Options {
        template_dir: Some(directory.path().join("nowhere")),
        ..options()
    };
    let problems = generate(&analysis, &missing).unwrap_err();
    assert!(problems[0].contains("is not a directory"), "{problems:?}");
}

#[test]
fn a_template_can_only_read_its_own_directory() {
    let directory = Scratch::new("sandbox");
    let outside = Scratch::new("sandbox-outside");
    outside.write("secret.txt", "secret");
    for path in [
        format!(
            "../threatweaver-test-{}-sandbox-outside/secret.txt",
            std::process::id()
        ),
        outside.path().join("secret.txt").display().to_string(),
    ] {
        directory.write("main.typ", &format!("#read(\"{path}\")\n"));
        let problems = generate(&analysis_of(&golden()), &with_template(&directory)).unwrap_err();
        assert!(
            problems
                .iter()
                .any(|problem| problem.starts_with("main.typ:1:")),
            "{path}: {problems:#?}"
        );
    }
}

/// `..` is rejected by Typst's path handling, but a symbolic link inside the
/// template directory can lead anywhere: it has to be resolved and checked.
#[cfg(unix)]
#[test]
fn a_symlink_cannot_lead_out_of_the_template_directory() {
    let directory = Scratch::new("symlink");
    let outside = Scratch::new("symlink-outside");
    outside.write("secret.txt", "outside");
    directory.write("inside.txt", "inside");
    std::os::unix::fs::symlink(
        outside.path().join("secret.txt"),
        directory.path().join("out.txt"),
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.path(), directory.path().join("outdir")).unwrap();
    std::os::unix::fs::symlink(
        directory.path().join("inside.txt"),
        directory.path().join("in.txt"),
    )
    .unwrap();

    for path in ["out.txt", "outdir/secret.txt", "outdir"] {
        directory.write(
            "main.typ",
            &format!("#set document(title: \"x\")\n#read(\"{path}\")\n"),
        );
        let problems = generate(&analysis_of(&golden()), &with_template(&directory)).unwrap_err();
        assert!(
            problems
                .iter()
                .any(|problem| problem.starts_with("main.typ:2:")
                    && problem.contains("access denied")),
            "{path}: {problems:#?}"
        );
    }
    // A link to a file inside the directory is fine.
    directory.write(
        "main.typ",
        "#set document(title: \"x\")\n#read(\"in.txt\")\n",
    );
    generate(&analysis_of(&golden()), &with_template(&directory)).unwrap();
}

#[test]
fn the_default_template_has_no_file_system() {
    // Without a template directory, only the virtual files exist.
    let analysis = analysis_of(&golden());
    let world = world_of(&analysis, &options()).unwrap();
    assert!(typst::syntax::VirtualPath::new("../secret.txt").is_err());
    for name in ["secret.txt", "Cargo.toml"] {
        let id = typst::syntax::RootedPath::new(
            typst::syntax::VirtualRoot::Project,
            typst::syntax::VirtualPath::new(name).unwrap(),
        )
        .intern();
        assert!(world.file(id).is_err(), "{name}");
    }
}

#[test]
fn extra_fonts_are_loaded_and_unusable_ones_are_reported() {
    let analysis = analysis_of(&golden());
    let fonts = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/fonts");
    let with_fonts = Options {
        font_paths: vec![fonts],
        ..options()
    };
    let plain = world_of(&analysis, &options()).unwrap();
    let extended = world_of(&analysis, &with_fonts).unwrap();
    assert!(plain.font(9).is_some() && plain.font(10).is_none());
    assert!(extended.font(19).is_some() && extended.font(20).is_none());
    assert!(
        generate(&analysis, &with_fonts)
            .unwrap()
            .starts_with(b"%PDF-")
    );

    let directory = Scratch::new("fonts");
    directory.write("not-a-font.ttf", "text");
    let broken = Options {
        font_paths: vec![
            directory.path().join("not-a-font.ttf"),
            directory.path().join("missing.otf"),
        ],
        ..options()
    };
    let problems = generate(&analysis, &broken).unwrap_err();
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(problems[0].contains("contains no font"));
    assert!(problems[1].contains("missing.otf"));
}

/// The golden IR with `text` as the name of an element and a flow, which are in
/// the diagram and in several tables.
fn named(text: &str) -> Value {
    let mut ir = golden();
    for element in ir["elements"].as_array_mut().unwrap() {
        if element["id"] == "customer" || element["id"] == "f-order" {
            element["name"] = json!(text);
        }
    }
    ir
}

/// The web shop example, with its assessment in CVSS v4.0.
fn web_shop_cvss() -> Value {
    serde_json::from_str(include_str!("../../tests/data/web_shop_cvss.ir.json")).unwrap()
}

#[test]
fn the_note_about_cvss_is_a_sentence_of_its_own() {
    let scope = scope_of(&web_shop_cvss());
    assert!(
        scope.contains("have a risk value. CVSS is owned by"),
        "{scope}"
    );
}

#[test]
fn the_vector_follows_the_factors_without_an_empty_line() {
    let ir = web_shop_cvss();
    let calls = "#set page(height: auto)\n= Alone\n#threat-details(data)";
    let (_, runs) = marks_of(&section_of("vector", &ir, calls));
    let vectors: Vec<usize> = (0..runs.len())
        .filter(|index| runs[*index].content.starts_with("Vector:"))
        .collect();
    assert!(!vectors.is_empty(), "{runs:#?}");
    for index in vectors {
        let above = runs[..index]
            .iter()
            .map(|run| run.y)
            .filter(|y| *y < runs[index].y - 1.0)
            .fold(0.0, f64::max);
        // A line is about 13 pt high, and the space around a list about 6 pt.
        let distance = runs[index].y - above;
        assert!((10.0..22.0).contains(&distance), "{distance}");
    }
}

/// The problem of characters that the fonts can't show.
fn missing(characters: &str) -> String {
    format!(
        "the fonts of the report can't show these characters: {characters} (hint: pass a \
         font that has them with fonts=, or use pdf_ua=False, which shows a box in their place)"
    )
}

/// The same for a custom template.
fn missing_in_a_template(characters: &str) -> String {
    format!(
        "{} (hint: if the template sets fonts with fallback: false, it must name that font)",
        missing(characters)
    )
}

#[test]
fn characters_without_a_font_are_one_problem() {
    for (name, characters) in [
        ("Pay 💳", "💳"),
        ("支付 and 支付服务", "支 付 服 务"),
        // Marks and joiners are written as an escape, or they couldn't be seen.
        ("Team 👩\u{200d}💻", "👩 \\u{200d} 💻"),
    ] {
        let analysis = analysis_of(&named(name));
        let problems = generate(&analysis, &options()).unwrap_err();
        assert_eq!(problems, [missing(characters)], "{name}");
        // The hint is true.
        let relaxed = Options {
            pdf_ua: false,
            ..options()
        };
        assert!(generate(&analysis, &relaxed).is_ok(), "{name}");
    }
    // The bundled fonts have these.
    pdf_of(&named("Zażółć Ελλάδα Привет → ≥ ✓"), &options());
}

#[test]
fn a_long_list_of_characters_without_a_font_is_cut() {
    let name: String = ('\u{4e00}'..'\u{4e17}').collect();
    let problems = generate(&analysis_of(&named(&name)), &options()).unwrap_err();
    let shown: Vec<String> = name.chars().take(20).map(String::from).collect();
    assert_eq!(
        problems,
        [missing(&format!("{} and 3 more", shown.join(" ")))]
    );
}

#[test]
fn characters_without_a_font_hide_no_other_problem() {
    // A custom template with a font of its own and without a title.
    let directory = Scratch::new("missing-characters");
    directory.write(
        "main.typ",
        "#set text(font: \"DejaVu Sans Mono\")\n= Hello 💳\n💳\n",
    );
    let problems = generate(&analysis_of(&golden()), &with_template(&directory)).unwrap_err();
    assert_eq!(problems.len(), 2, "{problems:#?}");
    assert_eq!(problems[0], missing_in_a_template("💳"));
    assert!(
        problems[1].contains("missing document title"),
        "{problems:#?}"
    );
}

#[test]
fn missing_characters_in_a_pattern_are_in_the_list() {
    let directory = Scratch::new("missing-pattern");
    directory.write(
        "main.typ",
        "#set document(title: \"T\")\n💳\n\
         #rect(width: 40pt, height: 40pt, fill: tiling(size: (20pt, 20pt))[支])\n",
    );
    let problems = generate(&analysis_of(&golden()), &with_template(&directory)).unwrap_err();
    assert_eq!(problems, [missing_in_a_template("💳 支")]);
}

#[test]
fn a_template_without_fallback_must_name_the_font() {
    // Libertinus Serif has Hebrew letters, Source Sans 3 doesn't.
    let directory = Scratch::new("fallback");
    let write = |fonts: &str| {
        directory.write(
            "main.typ",
            &format!("#set document(title: \"T\")\n#set text(font: {fonts}, fallback: false)\nש\n"),
        );
    };
    let analysis = analysis_of(&golden());
    write("\"Source Sans 3\"");
    let problems = generate(&analysis, &with_template(&directory)).unwrap_err();
    assert_eq!(problems, [missing_in_a_template("ש")]);
    // The hint is true.
    write("(\"Source Sans 3\", \"Libertinus Serif\")");
    assert!(generate(&analysis, &with_template(&directory)).is_ok());
}

#[test]
fn bad_options_are_all_reported() {
    let analysis = analysis_of(&golden());
    let problems = generate(
        &analysis,
        &Options {
            language: "English".into(),
            template_dir: Some("/nonexistent".into()),
            font_paths: vec!["/nonexistent.ttf".into()],
            ..options()
        },
    )
    .unwrap_err();
    assert_eq!(problems.len(), 3, "{problems:?}");
    assert!(problems[0].contains("language 'English'"));
}

// ------------------------------------------------------------------- colors

/// The colors of the filled shapes of a frame, as hex codes.
fn collect_fills(frame: &Frame, out: &mut Vec<String>) {
    for (_, item) in frame.items() {
        match item {
            FrameItem::Shape(shape, _) => {
                if let Some(Paint::Solid(color)) = &shape.fill {
                    out.push(color.to_hex().to_string());
                }
            }
            FrameItem::Group(group) => collect_fills(&group.frame, out),
            _ => {}
        }
    }
}

fn fills_of(document: &PagedDocument) -> Vec<String> {
    let mut fills = Vec::new();
    for page in document.pages() {
        collect_fills(&page.frame, &mut fills);
    }
    fills
}

/// A template in a directory of its own that only calls some sections.
fn template_of(name: &str, calls: &str) -> Scratch {
    let directory = Scratch::new(name);
    directory.write(
        "main.typ",
        &format!(
            r#"#import "@threatweaver/default-report:1.0.0": *
#let data = json("data.json")
#show: report-style.with(data)
{calls}
"#
        ),
    );
    directory
}

/// The laid out `calls` (Typst markup) on the data of `ir`.
fn section_of(name: &str, ir: &Value, calls: &str) -> PagedDocument {
    let directory = template_of(name, calls);
    document_of(ir, &with_template(&directory))
}

/// The golden IR with a finding at level `deny` and one at level `warn`.
fn golden_with_a_denied_finding() -> Value {
    let mut ir = golden();
    ir["lints"]["levels"] = json!({"unassessed-threat": "deny"});
    ir
}

/// The stops of the color palette, which are the levels of a scale of four.
const RAMP: [&str; 4] = ["#fff1bf", "#f7a144", "#c43c2e", "#5e1030"];
const ACCENT: &str = "#2f6594";
const PALE_ACCENT: &str = "#dce8f3";

fn has(fills: &[String], color: &str) -> bool {
    fills.iter().any(|fill| fill == color)
}

#[test]
fn the_ramp_gets_darker_with_every_level_and_text_on_it_is_readable() {
    // The template fails to compile if an assertion fails.
    let directory = Scratch::new("ramp");
    directory.write(
        "color.typ",
        include_str!("../../resources/packages/threatweaver-default-report-1.0.0/color.typ"),
    );
    directory.write(
        "main.typ",
        r##"#import "color.typ": *
#let luminance(fill) = {
  let (red, green, blue) = rgb(fill).components(alpha: false).map(part => {
    let value = part / 100%
    if value <= 0.04045 { value / 12.92 } else { calc.pow((value + 0.055) / 1.055, 2.4) }
  })
  0.2126 * red + 0.7152 * green + 0.0722 * blue
}
#let contrast(one, other) = {
  let (low, high) = (luminance(one), luminance(other)).sorted()
  (high + 0.05) / (low + 0.05)
}
#assert(calc.abs(contrast(black, white) - 21) < 0.01)
#for palette in (color-palette, gray-palette) {
  for number in range(1, 31) {
    let levels = range(number).map(rank => (variant: "L" + str(rank)))
    let color = level-colors((rating_scheme: (levels: levels)), palette)
    let colors = levels.map(level => color(level.variant))
    for (lower, higher) in colors.zip(colors.slice(1)) {
      assert(luminance(lower) > luminance(higher), message: "not darker")
    }
    for fill in colors {
      assert(ink(fill) in (black, white))
      assert(contrast(fill, ink(fill)) >= 4.5, message: "not readable")
      // Lines on paper need less contrast than text, but pale yellow is lost.
      // The DOT has the color as a hex code, which rounds it.
      let line = line-color(fill)
      assert(contrast(rgb(line.to-hex()), white) >= 3, message: "a pale line")
      if contrast(rgb(fill.to-hex()), white) >= 3 { assert(line == fill, message: "changed a dark line") }
    }
  }
  for fill in (palette.bar, palette.deny, palette.warn) {
    assert(contrast(fill, ink(fill)) >= 4.5, message: "not readable")
  }
}
Checked.
"##,
    );
    let text = pages_of(&golden(), &with_template(&directory)).join("\n");
    assert_eq!(text, "Checked.");
}

#[test]
fn the_matrix_of_the_scope_has_the_colors_of_its_levels() {
    let fills = fills_of(&section_of(
        "scope-color",
        &locker_shop(),
        "#scope-section(data)",
    ));
    // The cells of the 4x4 matrix of the example, by level.
    let matrix = &locker_shop()["rating_scheme"]["level"]["cells"];
    for (rank, level) in ["LOW", "MEDIUM", "HIGH", "CRITICAL"].iter().enumerate() {
        let cells = matrix.to_string().matches(&format!("\"{level}\"")).count();
        assert!(cells > 0);
        let colored = fills.iter().filter(|fill| *fill == RAMP[rank]).count();
        assert_eq!(colored, cells, "{level}: {fills:?}");
    }
}

#[test]
fn risk_levels_are_colored_by_their_rank() {
    // f-order has HIGH, and CRITICAL that is MEDIUM after treatment, the lock
    // CRITICAL and the API MEDIUM. Nothing is LOW.
    let threats = section_of("threats-color", &locker_shop(), "#threats-section(data)");
    let details = section_of("details-color", &locker_shop(), "#details-section(data)");
    for document in [threats, details] {
        let fills = fills_of(&document);
        let counts = RAMP.map(|color| fills.iter().filter(|fill| *fill == color).count());
        assert_eq!(counts[0], 0, "{fills:?}");
        assert_eq!(counts[2], 1, "{fills:?}");
        assert!(counts[1] >= 2 && counts[3] >= 2, "{fills:?}");
    }
}

#[test]
fn lint_levels_have_the_accent_color_and_not_the_ramp() {
    let fills = fills_of(&section_of(
        "lints-color",
        &golden_with_a_denied_finding(),
        "#lints-section(data)",
    ));
    assert!(has(&fills, ACCENT) && has(&fills, PALE_ACCENT), "{fills:?}");
    assert!(RAMP.iter().all(|color| !has(&fills, color)), "{fills:?}");
}

const SECTIONS: [&str; 10] = [
    "scope",
    "diagram",
    "elements",
    "status",
    "threats",
    "details",
    "controls",
    "lints",
    "eliminated",
    "rules",
];
/// The sections with a `palette` argument.
const COLORED: [&str; 5] = ["scope", "threats", "details", "status", "lints"];

/// Every section, the ones with colors with this palette.
fn all_sections(palette: &str) -> String {
    SECTIONS
        .iter()
        .map(|name| {
            if COLORED.contains(name) {
                format!("#{name}-section(data, palette: {palette})\n")
            } else {
                format!("#{name}-section(data)\n")
            }
        })
        .collect()
}

#[test]
fn the_gray_palette_leaves_no_hue_and_conforms_to_pdf_ua() {
    let directory = template_of("gray", &all_sections("gray-palette"));
    for ir in [locker_shop(), golden_with_a_denied_finding()] {
        let fills = fills_of(&document_of(&ir, &with_template(&directory)));
        assert!(!fills.is_empty());
        assert_gray(&fills);
        pdf_of(&ir, &with_template(&directory));
    }
}

#[test]
fn a_template_can_change_a_single_color() {
    let fills = fills_of(&section_of(
        "one-color",
        &golden_with_a_denied_finding(),
        "#lints-section(data, palette: (..color-palette, deny: rgb(\"#00594f\")))",
    ));
    assert!(
        has(&fills, "#00594f") && has(&fills, PALE_ACCENT),
        "{fills:?}"
    );
    assert!(!has(&fills, ACCENT), "{fills:?}");
}

// ------------------------------------------------------------ status section

/// A filled rectangle or a run of text on a page, in points.
#[derive(Debug, Clone)]
struct Mark {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    /// The fill of a rectangle, the text of a run.
    content: String,
}

fn collect_marks(frame: &Frame, origin: Point, boxes: &mut Vec<Mark>, runs: &mut Vec<Mark>) {
    for (position, item) in frame.items() {
        let at = origin + *position;
        let mark = |width: f64, height: f64, content: String| Mark {
            x: at.x.to_pt(),
            y: at.y.to_pt(),
            width,
            height,
            content,
        };
        match item {
            FrameItem::Shape(shape, _) => {
                if let (Some(Paint::Solid(color)), Geometry::Rect(size)) =
                    (&shape.fill, &shape.geometry)
                {
                    boxes.push(mark(
                        size.x.to_pt(),
                        size.y.to_pt(),
                        color.to_hex().to_string(),
                    ));
                }
            }
            FrameItem::Text(text) => {
                runs.push(mark(text.width().to_pt(), 0.0, text.text.to_string()));
            }
            FrameItem::Group(group) => collect_marks(&group.frame, at, boxes, runs),
            _ => {}
        }
    }
}

/// The filled rectangles and the text runs of a document of one page.
fn marks_of(document: &PagedDocument) -> (Vec<Mark>, Vec<Mark>) {
    assert_eq!(document.pages().len(), 1);
    let (mut boxes, mut runs) = (Vec::new(), Vec::new());
    collect_marks(
        &document.pages()[0].frame,
        Point::zero(),
        &mut boxes,
        &mut runs,
    );
    (boxes, runs)
}

/// The status section on one long page.
fn status_of(name: &str, ir: &Value) -> PagedDocument {
    section_of(name, ir, "#set page(height: auto)\n#status-section(data)")
}

fn status_text(name: &str, ir: &Value) -> String {
    pages_text(&status_of(name, ir)).join(" ")
}

/// The locker shop, with one more entry: tampering with the paired response is
/// rated and eliminated, but the threat is still there.
fn with_an_elimination() -> Value {
    let mut ir = locker_shop();
    let mut entry = ir["assessment"][0].clone();
    entry["threat"] = json!("STRIDE.T.flow@sync-berlin-response");
    entry["treatment"] = json!({"kind": "eliminate", "rationale": "Encrypted.",
        "change_reference": "ADR-14", "residual": null, "references": [], "assumptions": []});
    ir["assessment"].as_array_mut().unwrap().push(entry);
    ir
}

/// The locker shop with a square matrix over scales of `size` values. The
/// names of the factor values end in `suffix`. Every rating is the highest cell.
fn with_a_matrix(size: usize, suffix: &str) -> Value {
    let mut ir = locker_shop();
    let names = |prefix: &str| -> Vec<String> {
        (1..=size)
            .map(|rank| format!("{prefix}{rank}{suffix}"))
            .collect()
    };
    let (rows, columns) = (names("LIKELY"), names("SEVERE"));
    for (scale, names) in [("Likelihood", &rows), ("Impact", &columns)] {
        let id = format!("locker_shop.{scale}");
        let scale = ir["enums"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|candidate| candidate["id"] == *id)
            .unwrap();
        scale["variants"] = names
            .iter()
            .enumerate()
            .map(|(rank, name)| json!({"name": name, "value": rank + 1}))
            .collect();
    }
    let levels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
    ir["rating_scheme"]["level"]["cells"] = rows
        .iter()
        .enumerate()
        .map(|(row, name)| {
            let results: Vec<Value> = (0..size)
                .map(|column| {
                    let level = levels[(row + column) * 3 / (2 * size - 2)];
                    json!({"type": "enum", "id": "locker_shop.AcmeLevel", "variant": level})
                })
                .collect();
            json!({"variant": name, "results": results})
        })
        .collect();
    let mut entry = ir["assessment"][0].clone();
    entry["rating"]["factors"]["likelihood"]["value"]["variant"] = json!(rows.last());
    entry["rating"]["factors"]["impact"]["value"]["variant"] = json!(columns.last());
    ir["assessment"] = json!([entry]);
    ir
}

#[test]
fn the_progress_bar_has_a_legend_with_the_numbers() {
    let text = status_text("progress", &locker_shop());
    assert!(
        text.contains("Complete: 2 Closed by triage: 1 Open: 35"),
        "{text}"
    );
}

#[test]
fn bars_are_as_long_as_their_part_of_all_threats() {
    let (boxes, _) = marks_of(&status_of("bars", &locker_shop()));
    // 38 threats, by status: 33 identified, 1 triaged, 1 rated, 2 treated and 1
    // verified. By treatment: 1 accept, 1 mitigate, 1 transfer, 0 eliminate,
    // which has no bar. The progress bar and its legend come first.
    let bars: Vec<f64> = boxes
        .iter()
        .filter(|mark| mark.content == ACCENT)
        .skip(2)
        .map(|mark| mark.width)
        .collect();
    let full = bars[0] / 33.0;
    let numbers: Vec<f64> = bars.iter().map(|width| (width / full).round()).collect();
    assert_eq!(numbers, [33.0, 1.0, 1.0, 2.0, 1.0, 1.0, 1.0, 1.0]);
    for (bar, number) in bars.iter().zip(&numbers) {
        assert!((bar / full - number).abs() < 0.01, "{bars:?}");
    }
    // The row with all threats would fill its column: 38 parts are less than
    // the 1.2 of 2.2 parts of the table, and more than half of it.
    let page = 595.28 - 2.0 * 56.69;
    assert!(full * 38.0 < page * 1.2 / 2.2 && full * 38.0 > page * 0.4);
}

#[test]
fn the_risk_table_has_a_bar_per_level_in_its_color() {
    let ir = locker_shop();
    let (boxes, _) = marks_of(&status_of("risk-bars", &ir));
    // Before: MEDIUM 1, HIGH 1, CRITICAL 2. After: MEDIUM 2, HIGH 1, CRITICAL 1.
    // Bars are flat, the cells of the heat maps are high, chips aren't
    // rectangles.
    let widths = |color: &str| -> Vec<f64> {
        boxes
            .iter()
            .filter(|mark| mark.content == color && mark.height < 10.0)
            .map(|mark| mark.width)
            .collect()
    };
    assert!(widths(RAMP[0]).is_empty());
    let one = widths(RAMP[2])[0];
    // A full bar stands for all 38 threats, not for the 4 rated ones. The column
    // is 1.5 of 4 parts of the table, less the insets of the cell, the number
    // (three digits of 0.55em) and the gap.
    let column = (595.28 - 2.0 * 56.69) * 1.5 / 4.0 - 2.0 * 5.0 - 3.0 * 5.5 - 6.0;
    assert!((one * 38.0 - column).abs() < 0.5, "{one} of {column}");
    for (color, expected) in [
        (RAMP[1], [1.0, 2.0]),
        (RAMP[2], [1.0, 1.0]),
        (RAMP[3], [2.0, 1.0]),
    ] {
        let numbers: Vec<f64> = widths(color)
            .iter()
            .map(|width| (width / one * 100.0).round() / 100.0)
            .collect();
        assert_eq!(numbers, expected, "{color}");
    }
}

#[test]
fn the_heat_maps_count_the_threats_per_cell_before_and_after_treatment() {
    let text = status_text("heat-maps", &locker_shop());
    let before = "MINOR MODERATE MAJOR SEVERE \
        RARE – LOW – LOW – MEDIUM – MEDIUM \
        UNLIKELY – LOW 1 MEDIUM – MEDIUM – HIGH \
        POSSIBLE – MEDIUM – MEDIUM 1 HIGH 1 CRITICAL \
        LIKELY – MEDIUM – HIGH 1 CRITICAL – CRITICAL";
    // The mitigated threat moves from LIKELY to UNLIKELY.
    let after = "MINOR MODERATE MAJOR SEVERE \
        RARE – LOW – LOW – MEDIUM – MEDIUM \
        UNLIKELY – LOW 1 MEDIUM 1 MEDIUM – HIGH \
        POSSIBLE – MEDIUM – MEDIUM 1 HIGH 1 CRITICAL \
        LIKELY – MEDIUM – HIGH – CRITICAL – CRITICAL";
    let first = text.find(before).unwrap_or_else(|| panic!("{text}"));
    let second = text.find(after).unwrap_or_else(|| panic!("{text}"));
    assert!(first < second, "{text}");
    assert!(
        text.contains("Rows: Likelihood, columns: Impact."),
        "{text}"
    );
    assert!(!text.contains("no cell"), "{text}");
}

#[test]
fn an_elimination_has_no_cell_and_the_report_says_so() {
    let text = status_text("elimination", &with_an_elimination());
    assert!(
        text.contains(
            "1 threat has no cell after treatment, since an elimination has no factors. \
             The risk table counts it."
        ),
        "{text}"
    );
    // POSSIBLE and MAJOR: two before, one after.
    assert!(
        text.contains("POSSIBLE – MEDIUM – MEDIUM 2 HIGH 1 CRITICAL"),
        "{text}"
    );
    assert!(
        text.contains("POSSIBLE – MEDIUM – MEDIUM 1 HIGH 1 CRITICAL"),
        "{text}"
    );
}

#[test]
fn without_ratings_a_sentence_replaces_the_heat_maps() {
    let mut ir = locker_shop();
    ir["assessment"] = json!([]);
    let text = status_text("unrated", &ir);
    assert!(
        text.contains("Threats in the risk matrix No threat is rated yet."),
        "{text}"
    );
    assert!(!text.contains("Before treatment"), "{text}");
    pdf_of(&ir, &options());
}

#[test]
fn a_scheme_without_a_matrix_has_no_heat_maps() {
    let text = status_text("no-matrix", &golden());
    assert!(text.contains("Risk before and after treatment"), "{text}");
    assert!(!text.contains("risk matrix"), "{text}");
}

/// Fails if text starts in a colored cell or a cell of a header and leaves it,
/// or leaves the page.
fn assert_text_stays_in_its_cells(boxes: &[Mark], runs: &[Mark]) {
    let cells: Vec<&Mark> = boxes
        .iter()
        .filter(|mark| {
            (RAMP.contains(&mark.content.as_str()) || mark.content == "#e6e6e6")
                && mark.height > 12.0
        })
        .collect();
    assert!(!cells.is_empty());
    for run in runs {
        for cell in &cells {
            if (cell.x..cell.x + cell.width).contains(&(run.x + 0.01))
                && (cell.y + 0.01..cell.y + cell.height + 0.01).contains(&run.y)
            {
                assert!(
                    run.x + run.width <= cell.x + cell.width + 0.01,
                    "{run:?} leaves {cell:?}"
                );
            }
        }
        assert!(
            run.x + run.width <= 595.28 - 56.0,
            "{run:?} leaves the page"
        );
    }
}

/// Fill ordinary cells too, so we can check their edges in the frame.
fn check_table(name: &str, ir: &Value, call: &str) {
    let calls = format!("#set page(height: auto)\n#set table(fill: luma(230))\n{call}");
    let (boxes, runs) = marks_of(&section_of(name, ir, &calls));
    assert_text_stays_in_its_cells(&boxes, &runs);
    assert_no_text_overlaps(&runs);
}

#[test]
fn control_details_fit_alongside_their_component_ids() {
    check_table("control-width", &locker_shop(), "#control-table(data)");
}

#[test]
fn long_component_ids_leave_room_for_the_elements_and_paired_flows() {
    let text = locker_shop()
        .to_string()
        .replace("locker-berlin", "reconciliation-service-berlin")
        .replace("controller\"", "notification-dispatcher\"")
        .replace(
            "sync-berlin-request",
            "write-reconciliation-entry-to-the-ledger",
        );
    let ir = serde_json::from_str(&text).unwrap();
    check_table("element-width", &ir, "#elements-section(data)");
}

#[test]
fn long_rule_ids_fit_in_the_tables_that_refer_to_them() {
    let ir = with_rule_and_level(
        "CustomerPaymentReconciliationAuthorizationPolicy",
        "HIGH",
        "HIGH",
    );
    for (name, call) in [
        ("rule-width", "#rule-table(data)"),
        ("threat-width", "#threats-by-element(data)"),
        ("finding-width", "#lint-findings(data)"),
    ] {
        check_table(name, &ir, call);
    }
}

#[test]
fn ids_with_digits_after_their_hyphens_fit_in_their_columns() {
    // A line doesn't break between a hyphen or a slash and a digit.
    let text = locker_shop()
        .to_string()
        .replace(
            "sync-berlin-request",
            "sync-2026-12-24-2027-01-31-2027-02-28-2",
        )
        .replace("locker-berlin", "locker-2026-12-24-2027-01-31-02")
        .replace("order-signing", "signing-2026-12-24-2027-01-31-2027-02-28");
    let ir = serde_json::from_str(&text).unwrap();
    check_table("digits-elements", &ir, "#elements-section(data)");
    check_table("digits-controls", &ir, "#control-table(data)");
}

#[test]
fn names_and_links_without_spaces_or_hyphens_fit_in_their_columns() {
    let mut ir = locker_shop();
    let link = format!("https://ci.example.com/run?{}", "stage=release&".repeat(12));
    for element in ir["elements"].as_array_mut().unwrap() {
        element["name"] = json!("arn:aws:s3:::payments,exports;archive");
        element["description"] = json!(link);
    }
    for control in ir["controls"].as_array_mut().unwrap() {
        control["evidence"] = json!([link]);
    }
    check_table("joined-elements", &ir, "#elements-section(data)");
    check_table("joined-controls", &ir, "#control-table(data)");
}

#[test]
fn a_page_doesnt_start_with_the_details_of_an_entry_on_the_page_before() {
    // Move the table down line by line, so that every row meets the page end.
    let call = |space: usize, table: &str| {
        format!("#set page(height: 420pt, header: none, footer: none)\n#v({space}pt)\n{table}")
    };
    for space in (0..80).step_by(8) {
        for (table, header, details) in [
            ("control-table", "Attached to ", "Kinds:"),
            ("flow-table", "Crosses boundary ", "Data:"),
        ] {
            let calls = call(space, &format!("#{table}(data)"));
            let pages = pages_text(&section_of("rows", &locker_shop(), &calls));
            for page in &pages {
                let body = page.split(header).nth(1).unwrap_or(page);
                assert!(!body.starts_with(details), "{table}, {space}: {page}");
            }
        }
    }
}

/// The page of each entry's ID and of its details in a table of `count` controls
/// with up to 16 words of description, on pages of this height.
fn pages_of_controls(count: usize, height: usize) -> Vec<(usize, usize)> {
    let calls = format!(
        r#"
#set page(height: {height}pt, header: none, footer: none)
#let controls = range({count}).map(i => (
  ..data.controls.first(), id: "control-" + str(i), evidence: ("proof-" + str(i),),
  description: "word " * calc.rem(i, 17),
))
#control-table((..data, controls: controls))
"#
    );
    let name = format!("controls-{count}-{height}");
    let pages = pages_text(&section_of(&name, &locker_shop(), &calls));
    let page_of = |word: String| {
        pages
            .iter()
            .position(|page| page.split_whitespace().any(|item| item == word))
            .unwrap_or_else(|| panic!("missing {word}"))
    };
    (0..count)
        .map(|index| {
            (
                page_of(format!("control-{index}")),
                page_of(format!("proof-{index}")),
            )
        })
        .collect()
}

#[test]
fn short_entries_stay_on_one_page_in_tables_of_any_size() {
    for count in [200, 201, 400] {
        for (index, (summary, details)) in pages_of_controls(count, 842).into_iter().enumerate() {
            assert_eq!(summary, details, "entry {index} of {count}");
        }
    }
}

#[test]
fn only_large_tables_can_split_longer_entries() {
    // Longer than a third of the page by the estimate. Tables of up to 200
    // entries measure it then.
    for (count, splits) in [(200, false), (201, true)] {
        let pages = pages_of_controls(count, 420);
        assert_eq!(
            pages.iter().any(|(summary, details)| summary != details),
            splits,
            "{count}"
        );
    }
}

/// Words from narrow to very wide letters, of lengths around the point where
/// they stop to fit into a column. Every one is different, as IDs are.
fn words_near_the_column_width() -> Vec<String> {
    let mut words = Vec::new();
    for letters in [
        "i", "m", "W", "@", "0", "G", "\u{42e}", "-1", "--1", "aB_", "x/9", "\u{152}",
    ] {
        for length in (8..=20).chain([24, 30, 40, 70, 90]) {
            words.push(letters.chars().cycle().take(length).collect());
        }
    }
    words
}

/// Every table with cells that wrap: its name, and an entry for a `word` (Typst
/// code). The flow table shows an ID once. Fields that share a cell have an entry each, since a word in one of
/// them would hide that another isn't checked.
const TABLES: &[(&str, &[&str])] = &[
    (
        "boundary",
        &[
            "(..first, id: word, name: word, parent: word, elements: (word,))",
            "(..first, description: word)",
        ],
    ),
    (
        "element",
        &[
            "(..first, id: word, name: word, types: (word,), boundary: word, props: (key: word))",
            "(..first, description: word, props: (key: (\"a\", word)))",
        ],
    ),
    (
        "flow",
        &[
            "(..first, id: str(index), name: word, flow: (..first.flow, source: word, destination: word))",
            "(..first, id: word)",
            "(..first, id: str(index), description: word)",
            "(..first, id: str(index), props: (key: word))",
            "(..first, id: str(index), flow: (..first.flow, data: (word,)))",
            "(..first, id: str(index), flow: (..first.flow, pair: word))",
        ],
    ),
    (
        "asset",
        &[
            "(..first, id: word, name: word, elements: (word,), props: (key: word))",
            "(..first, description: word)",
        ],
    ),
    (
        "control",
        &[
            "(..first, id: word, name: word, elements: (word,), evidence: (word,))",
            "(..first, description: word, mitigates: (word,))",
            "(..first, kinds: ((variant: word),))",
        ],
    ),
    (
        "assumption",
        &[
            "(..first, id: word, name: word, elements: (word,), threats: (word,))",
            "(..first, description: word, controls: (word,))",
            "(..first, evidence: (word,))",
        ],
    ),
    ("threat", &["(..first, rule_id: word, title: word)"]),
    (
        "finding",
        &[
            "(..first, lint: word, message: word, threats: (word,))",
            "(..first, assets: (word,))",
        ],
    ),
    (
        "rule",
        &["(..first, id: word, target: word, references: (word,), category: (variant: word))"],
    ),
    (
        "eliminated",
        &[
            "(..first, id: word, treatment: (..first.treatment, rationale: word, change_reference: word))",
            "(..first, treatment: (..first.treatment, assumptions: (word,)))",
        ],
    ),
    (
        "orphan",
        &["(..first, threat_id: word, message: word, suggestions: (word,))"],
    ),
];

/// The table with an entry for each of `words`, a list as Typst code.
fn table_of(table: &str, entry: &str, words: &str) -> String {
    let (first, call) = match table {
        "boundary" => (
            "data.boundaries.first()",
            "boundary-table((..data, boundaries: entries))",
        ),
        "element" => (
            "data.elements.find(element => element.kind != \"flow\")",
            "element-table((..data, elements: entries))",
        ),
        "flow" => (
            "data.elements.find(element => element.flow != none and element.flow.pair != none)",
            "flow-table((..data, elements: entries))",
        ),
        "asset" => (
            "data.assets.first()",
            "asset-table((..data, assets: entries))",
        ),
        "control" => (
            "data.controls.first()",
            "control-table((..data, controls: entries))",
        ),
        "assumption" => (
            "data.assumptions.first()",
            "assumption-table((..data, assumptions: entries))",
        ),
        "threat" => (
            "data.threats.first()",
            "threats-by-element((..data, threats: entries))",
        ),
        "finding" => (
            "data.lints.findings.first()",
            "lint-findings((..data, lints: (..data.lints, findings: entries)))",
        ),
        "rule" => ("data.rules.first()", "rule-table((..data, rules: entries))"),
        // Its assumptions are looked up by their ID.
        "eliminated" => (
            "data.eliminated.first()",
            "eliminated-table((..data, eliminated: entries, assumptions: WORDS.map(word => \
             (..data.assumptions.first(), id: word, name: word))))",
        ),
        "orphan" => (
            "data.orphans.first()",
            "orphan-table((..data, orphans: entries))",
        ),
        _ => unreachable!("{table}"),
    };
    let call = call.replace("WORDS", words);
    format!(
        "#{{ let first = {first}\nlet entries = {words}.enumerate().map(((index, word)) => {entry})\n{call} }}"
    )
}

/// A model that has an entry for each of `TABLES`.
fn with_every_table() -> Value {
    let mut ir = with_an_elimination();
    ir["assumptions"] = with_assumptions()["assumptions"].clone();
    let gone = "STRIDE.T.flow@orders/gone";
    let entries = ir["assessment"].as_array_mut().unwrap();
    entries.last_mut().unwrap()["threat"] = json!(gone);
    entries[0]["threat"] = json!("STRIDE.T.flow@orders/renamed");
    ir
}

/// Check a table with all of the words, and tables with a single one, since a
/// column with a longer word doesn't show that a shorter one is found, too.
fn check_words(name: &str, ir: &Value, style: &str, table: &str, entry: &str) {
    let words = words_near_the_column_width();
    let list = |words: &[String]| -> String {
        let quoted: String = words.iter().map(|word| format!("{word:?}, ")).collect();
        format!("({quoted})")
    };
    let mut calls = vec![style.to_owned(), table_of(table, entry, &list(&words))];
    let short = |word: &&String| word.chars().count() <= 20;
    // A usual, a wide and a joined word are enough here.
    let kinds = |word: &&String| ["0", "W", "-1"].iter().any(|start| word.starts_with(start));
    for word in words.iter().filter(short).filter(kinds) {
        calls.push(table_of(table, entry, &list(std::slice::from_ref(word))));
    }
    check_table(name, ir, &calls.join("\n"));
}

#[test]
fn words_near_the_width_of_a_column_stay_in_every_table() {
    let ir = with_every_table();
    for (table, entries) in TABLES {
        for (index, entry) in entries.iter().enumerate() {
            check_words(&format!("words-{table}-{index}"), &ir, "", table, entry);
        }
    }
}

/// Check the tables of elements and controls with each style, which is set after
/// the one of the report.
fn check_styles(styles: &[(&str, &str)]) {
    let ir = with_every_table();
    for (style, set) in styles {
        for (table, entries) in TABLES {
            if ["element", "control"].contains(table) {
                for (index, entry) in entries.iter().enumerate() {
                    check_words(&format!("{style}-{table}-{index}"), &ir, set, table, entry);
                }
            }
        }
    }
}

#[test]
fn words_stay_in_their_cells_with_the_text_style_of_a_template() {
    check_styles(&[
        ("font", "#set text(font: \"DejaVu Sans Mono\")"),
        ("size", "#set text(size: 14pt)"),
        ("small", "#set text(size: 6pt)"),
        ("tracking", "#set text(tracking: 2pt)"),
    ]);
}

#[test]
fn words_stay_in_their_cells_with_the_insets_of_a_template() {
    check_styles(&[
        ("inset", "#set table(inset: 12pt)"),
        ("inset-x", "#set table(inset: (x: 12pt))"),
        ("inset-columns", "#set table(inset: (2pt, 12pt))"),
        (
            "inset-function",
            "#set table(inset: (x, _) => if x == 0 { 2pt } else { 12pt })",
        ),
        ("inset-empty", "#set table(inset: ())"),
        (
            "inset-rows",
            "#set table(inset: (_, y) => if calc.even(y) { 14pt } else { 2pt })",
        ),
    ]);
}

#[test]
fn words_stay_in_their_cells_with_the_gutters_of_a_template() {
    check_styles(&[
        ("gutter", "#set table(column-gutter: 15pt)"),
        ("gutters", "#set table(column-gutter: (5pt, 20pt))"),
        ("gutter-auto", "#set table(column-gutter: auto)"),
        ("gutter-fraction", "#set table(column-gutter: 1fr)"),
        ("gutter-ratio", "#set table(column-gutter: 5%)"),
    ]);
}

#[test]
fn words_stay_in_their_cells_with_rules_for_cells_in_a_template() {
    check_styles(&[
        ("cell-set", "#set table.cell(inset: 14pt)"),
        ("cell-size", "#show table.cell: set text(size: 16pt)"),
        (
            "cell-font",
            "#show table.cell: set text(font: \"DejaVu Sans Mono\")",
        ),
        (
            "cell-inset",
            "#show table.cell: set table.cell(inset: 14pt)",
        ),
        (
            "cell-column",
            "#show table.cell.where(x: 1): set text(size: 16pt)",
        ),
        (
            "cell-row",
            "#show table.cell.where(y: 2): set text(size: 16pt)",
        ),
    ]);
}

#[test]
fn words_stay_in_their_cells_with_rules_for_tables_in_a_template() {
    check_styles(&[
        ("table-size", "#show table: set text(size: 16pt)"),
        ("table-narrow", "#show table: it => block(width: 60%, it)"),
        ("table-padding", "#show table: it => pad(x: 60pt, it)"),
    ]);
}

#[test]
fn a_table_can_be_on_a_page_that_is_as_wide_as_its_content() {
    let words = "(\"short\", \"averylongwordwithoutanyplacetobreak\")";
    let calls: Vec<String> = TABLES
        .iter()
        .map(|(table, entries)| table_of(table, entries[0], words))
        .collect();
    let calls = format!("#set page(width: auto, height: auto)\n{}", calls.join("\n"));
    let text = pages_text(&section_of("auto-width", &with_every_table(), &calls)).join(" ");
    let letters = text.replace([' ', '\u{200b}'], "");
    assert!(letters.contains("averylongword"), "{text}");
}

#[test]
fn a_table_in_a_figure_is_counted_as_a_table() {
    for table in ["element", "flow", "control", "rule"] {
        let calls = format!("= Tables\n#figure({table}-table(data), caption: [Shown])");
        let directory = template_of(&format!("figure-{table}"), &calls);
        let ir = locker_shop();
        let text = pages_of(&ir, &with_template(&directory)).join(" ");
        assert!(text.contains("Table 1"), "{table}: {text}");
        pdf_of(&ir, &with_template(&directory));
    }
}

#[test]
fn details_that_are_longer_than_a_page_are_complete() {
    let words = |prefix: &str| -> Vec<String> {
        (0..2000).map(|index| format!("{prefix}{index}")).collect()
    };
    let mut ir = locker_shop();
    ir["controls"][0]["evidence"] = json!(words("e"));
    ir["controls"][1]["description"] = json!(words("d").join(" "));
    for element in ir["elements"].as_array_mut().unwrap() {
        if element["id"] == "f-order" {
            element["description"] = json!(words("f").join(" "));
        }
    }
    let document = section_of(
        "long-details",
        &ir,
        "#set page(height: 600pt)\n#flow-table(data)\n#control-table(data)",
    );
    let mut runs = Vec::new();
    for page in document.pages() {
        collect_marks(&page.frame, Point::zero(), &mut Vec::new(), &mut runs);
    }
    // The text of a page also has what lies below its end.
    let shown: String = runs
        .iter()
        .filter(|run| run.y < 600.0)
        .map(|run| format!("{} ", run.content))
        .collect();
    let shown: std::collections::HashSet<&str> = shown.split([' ', ',']).collect();
    for word in ["e", "d", "f"].iter().flat_map(|prefix| words(prefix)) {
        assert!(shown.contains(word.as_str()), "{word} is cut off");
    }
}

/// The words that are on a page, and not below its end.
fn words_on_pages(document: &PagedDocument, height: f64) -> std::collections::HashSet<String> {
    let mut runs = Vec::new();
    for page in document.pages() {
        collect_marks(&page.frame, Point::zero(), &mut Vec::new(), &mut runs);
    }
    runs.iter()
        .filter(|run| run.y < height)
        .flat_map(|run| run.content.split([' ', ',', ';']))
        .map(str::to_owned)
        .collect()
}

#[test]
fn details_with_many_lines_are_complete_whatever_separates_the_lines() {
    // The entries are short in letters. Only their lines make them longer than
    // the page.
    for (name, separator) in [
        ("lf", "\n"),
        ("crlf", "\r\n"),
        ("cr", "\r"),
        ("vt", "\u{b}"),
        ("ff", "\u{c}"),
        ("nel", "\u{85}"),
        ("ls", "\u{2028}"),
        ("ps", "\u{2029}"),
    ] {
        let text = (0..65)
            .map(|index| format!("e{index}"))
            .collect::<Vec<_>>()
            .join(separator);
        for count in [1, 20, 201] {
            for (field, table) in [
                ("evidence: (text,)", "control"),
                ("description: text", "control"),
                ("description: text", "flow"),
                ("props: (key: text)", "flow"),
                ("name: text", "flow"),
            ] {
                let calls = format!(
                    "#let text = {text:?}\n\
                     #let flow = data.elements.find(element => element.kind == \"flow\")\n\
                     #let short = if \"{table}\" == \"flow\" {{ (..flow, name: \"F\", description: \"\", props: (:)) }} \
                     else {{ (..data.controls.first(), name: \"C\", description: \"\", kinds: (), evidence: (\"E\",), mitigates: ()) }}\n\
                     #let entries = range({count}).map(i => (..short, id: \"i\" + str(i)))\n\
                     #let _ = entries.insert(0, (..short, id: \"long\", {field}))\n\
                     #{table}-table((..data, controls: entries, elements: entries))"
                );
                // The names of the elements aren't there, so their IDs show.
                let document = section_of(&format!("lines-{name}"), &locker_shop(), &calls);
                let shown = words_on_pages(&document, 842.0 - 2.4 * 28.35);
                for index in 0..65 {
                    let word = format!("e{index}");
                    assert!(
                        shown.contains(&word),
                        "{table} of {count} with {field}, {name}: {word} is cut off"
                    );
                }
            }
        }
    }
}

#[test]
fn details_are_complete_with_the_style_of_a_custom_template() {
    let words = (0..100)
        .map(|index| format!("d{index}"))
        .collect::<Vec<_>>()
        .join(" ");
    for (name, style) in [
        ("size", "#set text(size: 30pt)"),
        ("leading", "#set par(leading: 4em)"),
        ("cell-size", "#show table.cell: set text(size: 30pt)"),
        ("cell-leading", "#show table.cell: set par(leading: 4em)"),
        ("tracking", "#set text(tracking: 15pt)"),
        ("spacing", "#set text(spacing: 60pt)"),
    ] {
        for count in [1, 20, 201] {
            let calls = format!(
                "#set page(height: 700pt)\n{style}\n\
                 #let controls = range({count}).map(i => (..data.controls.first(), id: \"c\" + str(i), \
                 evidence: if i == 0 {{ ({words:?},) }} else {{ () }}))\n\
                 #control-table((..data, controls: controls))"
            );
            let document = section_of(&format!("long-{name}-{count}"), &locker_shop(), &calls);
            let shown = words_on_pages(&document, 700.0);
            for index in 0..100 {
                assert!(
                    shown.contains(&format!("d{index}")),
                    "{name}, {count}: d{index} is cut off"
                );
            }
        }
    }
}

#[test]
fn long_words_of_latin_greek_and_cyrillic_letters_stay_in_their_cells() {
    let words = [
        "MəlumatTəhlükəsizliyiXidməti",
        "Mə\u{301}lumatTə\u{301}hlükə\u{301}sizliyiXidmə\u{301}ti",
        "e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}",
        "ΥπηρεσίαΑσφάλειαςΠληροφοριών",
        "СлужбаИнформационнойБезопасности",
        "ŠifrovanáSlužbaBezpečnostiInformácií",
    ];
    let list = format!("{words:?}").replace('[', "(").replace(']', ",)");
    let list = list.replace("\\u{301}", "\u{301}");
    for (table, entries) in TABLES {
        let calls: Vec<String> = entries
            .iter()
            .map(|entry| table_of(table, entry, &list))
            .collect();
        check_table(
            &format!("scripts-{table}"),
            &with_every_table(),
            &calls.join("\n"),
        );
    }
}

#[test]
fn long_ids_fit_in_the_tables_of_eliminated_threats_and_orphans() {
    let gone = "CustomerPaymentReconciliationAuthorizationPolicy@reconciliation-service/ledger";
    let mut ir = with_an_elimination();
    let entries = ir["assessment"].as_array_mut().unwrap();
    let eliminated = entries.last_mut().unwrap();
    eliminated["threat"] = json!(gone);
    eliminated["treatment"]["change_reference"] = json!("PaymentReconciliationRedesign2026");
    entries[0]["threat"] = json!(gone.replace("ledger", "archive"));
    check_table("eliminated-ids", &ir, "#eliminated-table(data)");
    check_table("orphan-ids", &ir, "#orphan-table(data)");
}

#[test]
fn long_assumption_ids_leave_room_for_the_related_ids() {
    let text = with_assumptions()
        .to_string()
        .replace("vpn-only", "centralizedidentitymanagement");
    let ir = serde_json::from_str(&text).unwrap();
    check_table("assumption-width", &ir, "#assumption-table(data)");
}

/// Whether the two heat maps are next to each other, after checking that no
/// text leaves its cell.
fn side_by_side(name: &str, ir: &Value) -> bool {
    let (boxes, runs) = marks_of(&status_of(name, ir));
    let cells: Vec<&Mark> = boxes
        .iter()
        .filter(|mark| RAMP.contains(&mark.content.as_str()) && mark.height > 15.0)
        .collect();
    assert!(!cells.is_empty());
    assert_text_stays_in_its_cells(&boxes, &runs);
    let mut inside = 0;
    for run in &runs {
        for cell in &cells {
            if (cell.x..cell.x + cell.width).contains(&(run.x + 0.01))
                && (cell.y..cell.y + cell.height).contains(&run.y)
            {
                inside += 1;
            }
        }
    }
    assert!(inside >= 2 * cells.len(), "a number and a level per cell");
    let top = |title: &str| {
        // The last one, since the risk table has a column "After treatment".
        let run = runs.iter().rev().find(|run| run.content == title);
        run.unwrap_or_else(|| panic!("no {title}: {runs:?}")).y
    };
    (top("Before treatment") - top("After treatment")).abs() < 0.01
}

#[test]
fn heat_maps_are_next_to_each_other_if_the_names_fit() {
    assert!(side_by_side("matrix-4", &locker_shop()));
    assert!(!side_by_side("matrix-6", &with_a_matrix(6, "")));
    assert!(!side_by_side("matrix-10", &with_a_matrix(10, "")));
}

#[test]
fn long_names_in_a_heat_map_wrap_inside_their_cells() {
    let ir = with_a_matrix(6, "_AND_EXTRAORDINARILYLONGWITHOUTABREAK");
    assert!(!side_by_side("long-names", &ir));
    pdf_of(&ir, &options());
    // The names of the levels can be long, too.
    let text = with_a_matrix(6, "").to_string().replace(
        "\"CRITICAL\"",
        "\"CRITICAL_ANDEXTRAORDINARILYLONGWITHOUTABREAK\"",
    );
    let ir: Value = serde_json::from_str(&text).unwrap();
    assert!(!side_by_side("long-levels", &ir));
    pdf_of(&ir, &options());
}

#[test]
fn the_names_in_the_matrix_of_the_scope_stay_in_their_cells() {
    for (name, ir) in [
        ("scope-4", locker_shop()),
        ("scope-10", with_a_matrix(10, "")),
        (
            "scope-long",
            with_a_matrix(6, "_AND_EXTRAORDINARILYLONGWITHOUTABREAK"),
        ),
    ] {
        let calls = "#set page(height: auto)\n#scope-section(data)";
        let (boxes, runs) = marks_of(&section_of(name, &ir, calls));
        assert_text_stays_in_its_cells(&boxes, &runs);
    }
}

// ------------------------------------------------- risk colors in the diagram

const OVERVIEW: &str = "#set page(height: auto)\n#diagram-section(data)";

fn colored_options() -> Options {
    Options {
        diagram_risk_colors: true,
        ..options()
    }
}

/// The page with `calls`, with the option on or off.
fn overview(name: &str, ir: &Value, calls: &str, option: bool) -> PagedDocument {
    let directory = template_of(name, calls);
    document_of(
        ir,
        &Options {
            diagram_risk_colors: option,
            ..with_template(&directory)
        },
    )
}

/// The SVG of the diagram, which Graphviz draws without the labels.
fn diagram_svg(document: &PagedDocument) -> String {
    fn find(frame: &Frame, out: &mut String) {
        for (_, item) in frame.items() {
            match item {
                FrameItem::Image(image, _, _) => {
                    if let ImageKind::Svg(svg) = image.kind() {
                        out.push_str(std::str::from_utf8(svg.data()).unwrap());
                    }
                }
                FrameItem::Group(group) => find(&group.frame, out),
                _ => {}
            }
        }
    }
    let mut svg = String::new();
    for page in document.pages() {
        find(&page.frame, &mut svg);
    }
    svg
}

/// Every color in the `fill` and `stroke` attributes of an SVG that is written
/// as a hex code. Fails for a named one other than black, white and none.
fn svg_colors(svg: &str) -> Vec<String> {
    let mut colors = Vec::new();
    for attribute in [" fill=\"", " stroke=\""] {
        for rest in svg.split(attribute).skip(1) {
            let color = rest.split('"').next().unwrap();
            if color.starts_with('#') {
                colors.push(color.to_owned());
            } else {
                let plain = ["black", "white", "none", "transparent"];
                assert!(plain.contains(&color), "unexpected color {color}");
            }
        }
    }
    colors
}

/// Fails if a color isn't gray. Sampling the ramp may round one channel
/// differently.
fn assert_gray(colors: &[String]) {
    for color in colors {
        let parts = [1, 3, 5].map(|at| i32::from_str_radix(&color[at..at + 2], 16).unwrap());
        let spread = parts.iter().max().unwrap() - parts.iter().min().unwrap();
        assert!(spread <= 1, "{color} isn't gray");
    }
}

const LEGEND: &str = "White elements and black arrows have no rated threat. \
    This means not rated, not safe.";
const RATED_ONLY: &str = "The color counts rated threats only. \
    An element can have others that are not rated yet.";

#[test]
fn the_diagram_has_no_risk_colors_unless_asked() {
    let document = overview("diagram-off", &locker_shop(), OVERVIEW, false);
    let text = pages_text(&document).join(" ");
    assert!(!text.contains("not rated"), "{text}");
    assert!(!text.contains("CRITICAL"), "{text}");
    let svg = diagram_svg(&document);
    assert!(svg.contains("<svg"), "{svg}");
    for color in RAMP {
        assert!(!svg.contains(color), "{svg}");
    }
}

#[test]
fn the_diagram_shows_the_highest_level_in_color_and_as_text() {
    let document = overview("diagram-on", &locker_shop(), OVERVIEW, true);
    let svg = diagram_svg(&document);
    // The lock is CRITICAL, the API MEDIUM. The flow f-order is HIGH: its line
    // and its arrowhead.
    assert_eq!(svg.matches(&format!("fill=\"{}\"", RAMP[3])).count(), 1);
    assert!(svg.contains(&format!("fill=\"{}\"", RAMP[1])), "{svg}");
    assert!(svg.contains(&format!("stroke=\"{}\"", RAMP[2])), "{svg}");
    assert!(!svg.contains(RAMP[0]), "{svg}");
    let text = pages_text(&document).join(" ");
    for (name, level) in [
        // There are two door locks, so the ID is between the name and the level.
        ("Door lock locker-berlin/lock", "CRITICAL"),
        ("Orders API", "MEDIUM"),
        ("Place order", "HIGH"),
    ] {
        assert!(text.contains(&format!("{name} {level}")), "{name}: {text}");
    }
    assert!(text.contains("LOW MEDIUM HIGH CRITICAL"), "{text}");
    assert!(text.contains(LEGEND), "{text}");
    assert!(text.contains(RATED_ONLY), "{text}");
}

#[test]
fn the_argument_of_the_section_wins_over_the_option() {
    let call = |value: &str| {
        format!("#set page(height: auto)\n#diagram-section(data, risk-colors: {value})")
    };
    let on = overview("argument-on", &locker_shop(), &call("true"), false);
    assert!(diagram_svg(&on).contains(RAMP[3]));
    let off = overview("argument-off", &locker_shop(), &call("false"), true);
    assert!(!diagram_svg(&off).contains(RAMP[3]));
    assert!(!pages_text(&off).join(" ").contains("not rated"));
}

#[test]
fn the_diagram_takes_a_palette() {
    let calls = "#set page(height: auto)\n#diagram-section(data, palette: gray-palette)";
    let svg = diagram_svg(&overview("diagram-gray", &locker_shop(), calls, true));
    assert!(svg.contains("fill=\"#282828\""), "{svg}");
    assert_gray(&svg_colors(&svg));
}

#[test]
fn without_ratings_the_diagram_stays_white_and_says_so() {
    let mut ir = locker_shop();
    ir["assessment"] = json!([]);
    let off = overview("unrated-off", &ir, OVERVIEW, false);
    let on = overview("unrated-on", &ir, OVERVIEW, true);
    assert_eq!(diagram_svg(&off), diagram_svg(&on));
    let text = pages_text(&on).join(" ");
    assert!(
        text.contains("No threat is rated yet. White means not rated, not safe."),
        "{text}"
    );
    assert!(!text.contains(RATED_ONLY), "{text}");
    assert!(!text.contains("CRITICAL"), "{text}");
}

#[test]
fn without_a_diagram_the_option_changes_nothing() {
    for (name, ir) in [
        ("large", generated(101, &[(0, 1)], json!([]), |_| None)),
        ("empty", generated(0, &[], json!([]), |_| None)),
    ] {
        let text = |option| pages_text(&overview(name, &ir, OVERVIEW, option));
        assert_eq!(text(true), text(false));
        pdf_of(&ir, &colored_options());
    }
}

#[test]
fn a_colored_diagram_conforms_to_pdf_ua_and_is_the_same_twice() {
    // `generate` checks PDF/UA-1.
    let first = pdf_of(&locker_shop(), &colored_options());
    assert_eq!(first, pdf_of(&locker_shop(), &colored_options()));
    assert_ne!(first, pdf_of(&locker_shop(), &options()));
    let directory = template_of(
        "diagram-gray-ua",
        &all_sections("gray-palette").replace(
            "#diagram-section(data)",
            "#diagram-section(data, palette: gray-palette)",
        ),
    );
    pdf_of(
        &locker_shop(),
        &Options {
            diagram_risk_colors: true,
            ..with_template(&directory)
        },
    );
}

#[test]
fn a_colored_diagram_at_the_limit_lays_out() {
    // The levels make every label higher. 100 elements and 200 flows are the
    // heaviest diagram.
    let ir = rated(crowded(100, 200));
    let svg = diagram_svg(&overview("colored-limit", &ir, OVERVIEW, true));
    // Every fifth element is CRITICAL.
    assert_eq!(svg.matches("fill=\"#5e1030\" stroke=\"black\"").count(), 20);
}

/// The model with a rated threat on each element and flow, the levels in turn.
fn rated(mut ir: Value) -> Value {
    let ids: Vec<String> = ir["elements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|element| element["id"].as_str().unwrap().to_owned())
        .collect();
    let levels = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
    ir["manual_threats"] = ids
        .iter()
        .map(|id| {
            json!({"id": format!("m-{id}"), "element": id, "title": "Manual",
                   "description": "", "category": null, "addressed_by": [], "references": []})
        })
        .collect();
    ir["assessment"] = ids
        .iter()
        .enumerate()
        .map(|(index, id)| {
            json!({"threat": format!("m-{id}@{id}"), "triage": null, "treatment": null,
                "verification": null, "rating": {"factors": {"level": {
                    "value": {"type": "enum", "id": "threatweaver.rating.RiskLevel",
                              "variant": levels[index % 5]},
                    "rationale": "Because."}}}})
        })
        .collect();
    ir
}

/// Fails if two runs of text on the same line overlap.
fn assert_no_text_overlaps(runs: &[Mark]) {
    for (index, left) in runs.iter().enumerate() {
        for right in &runs[index + 1..] {
            let apart = left.x + left.width <= right.x + 0.1
                || right.x + right.width <= left.x + 0.1
                || (left.y - right.y).abs() > 4.0;
            assert!(apart, "{left:?} overlaps {right:?}");
        }
    }
}

/// The locker shop with `new` for a name in the rating scheme.
fn renamed(old: &str, new: &str) -> Value {
    let text = locker_shop()
        .to_string()
        .replace(&format!("\"{old}\""), &format!("\"{new}\""));
    serde_json::from_str(&text).unwrap()
}

#[test]
fn long_names_of_levels_and_factors_dont_run_into_other_text() {
    for (case, ir) in [
        ("short", locker_shop()),
        (
            "level",
            renamed("CRITICAL", "UNACCEPTABLE_WITHOUT_EXECUTIVE_APPROVAL"),
        ),
        (
            "level-word",
            renamed(
                "CRITICAL",
                "UNACCEPTABLEWITHOUTTHEEXECUTIVEAPPROVALOFTHEBOARD",
            ),
        ),
        (
            "row",
            renamed("likelihood", "likelihoodofsuccessfulcompromise"),
        ),
        (
            "column",
            renamed("impact", "impact_on_everything_that_the_company_does"),
        ),
    ] {
        for section in ["scope", "status", "threats", "details"] {
            let calls = format!("#set page(height: auto)\n#{section}-section(data)");
            let (_, runs) = marks_of(&section_of(&format!("{case}-{section}"), &ir, &calls));
            println!("{case}, {section}");
            assert_no_text_overlaps(&runs);
            for run in &runs {
                assert!(
                    run.x + run.width <= 595.28 - 56.0,
                    "{run:?} leaves the page"
                );
            }
        }
    }
}

/// The locker shop, in which STRIDE.I.flow is called `rule` and `level` has
/// another name. The threat of the rule on f-order is HIGH.
fn with_rule_and_level(rule: &str, level: &str, name: &str) -> Value {
    let text = renamed(level, name)
        .to_string()
        .replace("STRIDE.I.flow", rule);
    serde_json::from_str(&text).unwrap()
}

fn threats_runs(name: &str, ir: &Value) -> Vec<Mark> {
    let calls = "#set page(height: auto)\n#threats-section(data)";
    marks_of(&section_of(name, ir, calls)).1
}

#[test]
fn a_long_level_that_isnt_shown_doesnt_change_the_threats() {
    // Nothing is LOW.
    let rule = "ACME.DataExposure";
    let long = with_rule_and_level(rule, "LOW", "BELOW_ACCEPTABLE_LIMIT");
    let runs = threats_runs("unused-level", &long);
    assert_no_text_overlaps(&runs);
    let short = with_rule_and_level(rule, "LOW", "LOW");
    let places = |runs: &[Mark]| -> Vec<(String, String)> {
        runs.iter()
            .map(|run| (run.content.clone(), format!("{:.2}", run.x)))
            .collect()
    };
    assert_eq!(places(&runs), places(&threats_runs("short-level", &short)));
}

#[test]
fn a_long_rule_id_next_to_a_long_level_wraps() {
    for rule in [
        "ACME.DataExposure",
        "ACME.DataExposureOverEveryChannelOfTheCompany",
        "ACME.exposure-over-unauthenticatedchannels-of-the-company",
    ] {
        // HIGH is the rating of a threat on f-order, MEDIUM only a residual.
        for level in ["HIGH", "MEDIUM"] {
            let ir = with_rule_and_level(rule, level, "BARELY_ACCEPTABLE_WITH_APPROVAL");
            assert_no_text_overlaps(&threats_runs("long-rule", &ir));
        }
    }
}
