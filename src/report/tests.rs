//! The report end to end: data, Typst compile and PDF.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use typst::World;
use typst::layout::{Frame, FrameItem};
use typst::visualize::Paint;

use super::testing::{
    analysis_of, generated, golden, locker_shop, with_assumptions, with_manual_threats,
};
use super::world::{Environment, ReportWorld};
use super::*;

fn options() -> Options {
    Options {
        template_dir: None,
        font_paths: Vec::new(),
        creation_date: (2027, 1, 15),
        language: "en".into(),
        pdf_ua: true,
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
    for heading in [
        "Scope",
        "System overview",
        "Elements and assets",
        "Threats per element",
        "Threat details",
        "Controls",
        "Mitigation status",
        "Lint summary",
        "Eliminated threats",
        "Rules used",
    ] {
        assert!(text.contains(heading), "no section {heading}: {text}");
    }
    // Every chapter starts on a page of its own.
    assert_eq!(pages.len(), 10, "{pages:#?}");
    assert!(pages[0].contains("Web shop"));
    assert!(text.contains("STRIDE.T.flow-tampering@f-order"));
    assert!(text.contains("HIGH → LOW"));
    assert!(text.contains("Card data, Order data"));
    // The orphaned entry of the example, with its suggestion.
    assert!(text.contains("@orders/f-store"), "{text}");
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
        "description": "", "category": null, "references": []}]);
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
    let text = between(
        &with_manual_threats(),
        "Threat details",
        "Mitigation status",
    );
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
    let end = text.find("Mitigation status").expect("the status chapter");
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
    let eliminated = &text[text.find("Eliminated threats").expect("eliminated")..];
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
        "category": null, "references": [format!("X {text}")]}]);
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
        r#"#import "@threatweaver/default-report:0.1.0": *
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
            r#"#import "@threatweaver/default-report:0.1.0": *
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
        include_str!("../../resources/packages/threatweaver-default-report-0.1.0/color.typ"),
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
  for number in range(1, 11) {
    let levels = range(number).map(rank => (variant: "L" + str(rank)))
    let color = level-colors((rating_scheme: (levels: levels)), palette)
    let colors = levels.map(level => color(level.variant))
    for (lower, higher) in colors.zip(colors.slice(1)) {
      assert(luminance(lower) > luminance(higher), message: "not darker")
    }
    for fill in colors {
      assert(ink(fill) in (black, white))
      assert(contrast(fill, ink(fill)) >= 4.5, message: "not readable")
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
    "threats",
    "details",
    "controls",
    "status",
    "lints",
    "eliminated",
    "rules",
];
/// The sections with a `palette` argument.
const COLORED: [&str; 4] = ["scope", "threats", "details", "lints"];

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
        for fill in &fills {
            // Sampling the ramp may round one channel differently.
            let parts = [1, 3, 5].map(|at| i32::from_str_radix(&fill[at..at + 2], 16).unwrap());
            let spread = parts.iter().max().unwrap() - parts.iter().min().unwrap();
            assert!(spread <= 1, "{fill} isn't gray");
        }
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
