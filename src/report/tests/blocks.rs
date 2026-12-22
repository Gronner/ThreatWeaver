//! The building blocks for custom templates (chapter 8.9, "Building blocks").

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

/// A block and how its text starts on the data of the locker shop.
struct Block {
    name: &'static str,
    /// Whether it takes a `palette`.
    colored: bool,
    starts_with: &'static str,
}

const fn block(name: &'static str, colored: bool, starts_with: &'static str) -> Block {
    Block {
        name,
        colored,
        starts_with,
    }
}

const BLOCKS: &[Block] = &[
    block(
        "scope-facts",
        false,
        "Model : pickup Report date : 2027-01-15",
    ),
    block(
        "rating-scheme",
        true,
        "Factor Values, lowest first Likelihood RARE, UNLIKELY, POSSIBLE, LIKELY",
    ),
    block(
        "assumption-table",
        false,
        "ID Assumption Status Relates to Relied on by brand-trust Customers trust the shop",
    ),
    block("overview-diagram", true, ""),
    block(
        "boundary-table",
        false,
        "ID Name Inside Elements cloud Cloud – Orders API, Orders database",
    ),
    block(
        "element-table",
        false,
        "ID Name Type Boundary Properties customer Customer ExternalEntity Internet –",
    ),
    block("flow-table", false, "ID Name From To Data Paired with"),
    block(
        "asset-table",
        false,
        "ID Name Carried, held or named by Properties card-data Card data",
    ),
    block(
        "progress",
        true,
        "3 of 37 threats (8 %) are settled. 2 are complete:",
    ),
    block(
        "status-chart",
        true,
        "Status Threats Identified, no decision yet 32",
    ),
    block("treatment-chart", true, "Treatment Threats Accept 1"),
    block(
        "risk-chart",
        true,
        "Risk level Rated After treatment LOW 0 0",
    ),
    block(
        "risk-heat-maps",
        true,
        "The number of threats per cell. Rows: Likelihood, columns: Impact.",
    ),
    block("control-table", false, "ID Name Kinds"),
    block(
        "lint-summary",
        false,
        "34 findings: 0 at level deny, 34 at level warn.",
    ),
    block("lint-table", false, "Lint Level Findings"),
    block("lint-findings", true, "Level Lint Finding Concerns warn"),
    block("eliminated-table", false, "No threat was eliminated."),
    block(
        "orphan-table",
        false,
        "Every assessment entry names a threat.",
    ),
    block(
        "rule-table",
        false,
        "Rule Category Target Threats References",
    ),
];

/// Numbers the directories, since tests run in parallel.
static DIRECTORIES: AtomicUsize = AtomicUsize::new(0);

/// The laid out `calls` below a heading of level 1, on one long page. The
/// template fails if there are more than `headings` other headings.
fn alone(name: &str, calls: &str, headings: usize) -> Scratch {
    template_of(
        &format!(
            "alone-{}-{name}",
            DIRECTORIES.fetch_add(1, Ordering::Relaxed)
        ),
        &format!(
            "#set page(height: auto)\n= Alone\n{calls}\n\
             #context assert.eq(query(heading).len(), {})",
            headings + 1
        ),
    )
}

/// The text between the heading and the footer of [`alone`]. Fails if there is
/// a page break, a heading or a violation of PDF/UA-1.
fn text_alone(name: &str, ir: &Value, calls: &str) -> String {
    let directory = alone(name, calls, 0);
    pdf_of(ir, &with_template(&directory));
    body_of(&document_of(ir, &with_template(&directory)), ir)
}

fn body_of(document: &PagedDocument, ir: &Value) -> String {
    let pages = pages_text(document);
    assert_eq!(pages.len(), 1, "{pages:#?}");
    let footer = format!("{} 1 / 1", ir["model"]["name"].as_str().unwrap());
    pages[0]
        .strip_prefix("1 Alone")
        .and_then(|text| text.strip_suffix(&footer))
        .unwrap_or_else(|| panic!("no heading or footer: {}", pages[0]))
        .trim()
        .to_owned()
}

/// A model without anything a block could show.
fn nothing() -> Value {
    let mut ir = generated(0, &[], json!([]), |_| None);
    ir["assets"] = json!([]);
    ir["rules"] = json!([]);
    ir
}

/// The names in the package, by asking Typst.
fn exported_names() -> Vec<String> {
    let directory = Scratch::new("exports");
    directory.write(
        "main.typ",
        "#import \"@threatweaver/default-report:0.1.0\" as package\n\
         #set page(width: auto, height: auto)\n\
         #for name in dictionary(package).keys() [#raw(name) #parbreak()]\n",
    );
    let mut names: Vec<String> = pages_of(&golden(), &with_template(&directory))[0]
        .split(' ')
        .map(str::to_owned)
        .collect();
    names.sort();
    names
}

#[test]
fn the_package_exports_the_blocks_the_sections_and_the_style_only() {
    let mut expected: Vec<String> = BLOCKS.iter().map(|block| block.name.to_owned()).collect();
    expected.extend(SECTIONS.iter().map(|name| format!("{name}-section")));
    expected.extend(["color-palette", "gray-palette", "report-style"].map(str::to_owned));
    expected.sort();
    assert_eq!(exported_names(), expected);
}

#[test]
fn a_block_alone_has_no_heading_and_no_page_break() {
    for block in BLOCKS {
        let calls = format!("#{}(data)", block.name);
        let text = text_alone(block.name, &locker_shop(), &calls);
        assert!(!text.is_empty(), "{}", block.name);
        assert!(
            text.starts_with(block.starts_with),
            "{}: {text}",
            block.name
        );
    }
}

#[test]
fn without_data_a_block_has_a_sentence() {
    for (block, sentence) in [
        ("assumption-table", "The model has no assumptions."),
        (
            "overview-diagram",
            "The model has no elements, so there is no diagram.",
        ),
        ("boundary-table", "The model has no trust boundaries."),
        ("element-table", "The model has no elements."),
        ("flow-table", "The model has no data flows."),
        ("asset-table", "The model has no data assets."),
        ("progress", "No threats were identified."),
        ("status-chart", "No threats were identified."),
        ("treatment-chart", "No threats were identified."),
        ("risk-chart", "No threats were identified."),
        ("control-table", "The model has no controls."),
        ("lint-summary", "No lint finding."),
        (
            "lint-findings",
            "Every lint that was evaluated found nothing.",
        ),
        ("eliminated-table", "No threat was eliminated."),
        ("orphan-table", "Every assessment entry names a threat."),
        ("rule-table", "The model has no rules."),
    ] {
        let text = text_alone(block, &nothing(), &format!("#{block}(data)"));
        assert_eq!(text, sentence, "{block}");
    }
    let text = text_alone("lint-table", &nothing(), "#lint-table(data)");
    assert!(text.starts_with("Lint Level Findings"), "{text}");
    let text = text_alone("scope-facts", &nothing(), "#scope-facts(data)");
    assert!(text.ends_with("Assumptions : none"), "{text}");
}

#[test]
fn eliminated_threats_and_orphans_have_their_tables() {
    let mut ir = with_assumptions();
    let text = text_alone("eliminated", &ir, "#eliminated-table(data)");
    assert!(
        text.starts_with("Threat Rationale Change Verified"),
        "{text}"
    );
    assert!(
        text.contains("Relies on: Orders only come through the VPN"),
        "{text}"
    );
    let text = text_alone("orphans", &ir, "#orphan-table(data)");
    assert!(text.starts_with("Entry Reason Did you mean"), "{text}");
    ir["assessment"] = json!([]);
    let text = text_alone("no-orphans", &ir, "#orphan-table(data)");
    assert_eq!(text, "Every assessment entry names a threat.");
}

#[test]
fn the_rating_scheme_block_says_what_a_simple_scheme_has() {
    // The simple scheme: a single factor without a value.
    let text = text_alone("simple", &golden(), "#rating-scheme(data)");
    assert_eq!(
        text,
        "A rating of this scheme is the risk level itself: NONE, LOW, MEDIUM, HIGH, CRITICAL."
    );
    // The section doesn't repeat what the facts say already.
    let scope = pages_text(&section_of("scope", &golden(), "#scope-section(data)")).join(" ");
    assert!(!scope.contains("Rating scheme Factor"), "{scope}");
    assert!(!scope.contains("is the risk level itself"), "{scope}");
}

#[test]
fn a_single_factor_that_isnt_the_level_is_listed() {
    // The level is looked up from a factor with a scale of its own.
    let mut ir = golden();
    ir["assessment"] = json!([]);
    let risk = |variant: &str| json!({"type": "enum", "id": "threatweaver.rating.RiskLevel", "variant": variant});
    ir["rating_scheme"]["factors"] =
        json!([{"name": "exposure", "scale": "threatweaver.props.Level"}]);
    ir["rating_scheme"]["level"] = json!({"op": "lookup",
        "arg": {"op": "factor", "name": "exposure"},
        "table": [{"variant": "LOW", "result": risk("LOW")},
                  {"variant": "MEDIUM", "result": risk("HIGH")},
                  {"variant": "HIGH", "result": risk("CRITICAL")}]});
    let text = text_alone("lookup", &ir, "#rating-scheme(data)");
    assert_eq!(
        text,
        "Factor Values, lowest first Exposure LOW, MEDIUM, HIGH"
    );
}

const LISTED: &str = "The tables in the next sections list everything.";

#[test]
fn a_block_doesnt_refer_to_the_sections_around_it() {
    let large = generated(101, &[(0, 1)], json!([]), |_| None);
    let block = text_alone("large-block", &large, "#overview-diagram(data)");
    assert!(
        block.contains("The model has 101 elements and 1 flow"),
        "{block}"
    );
    assert!(!block.contains(LISTED), "{block}");
    let section = pages_text(&section_of("large", &large, "#diagram-section(data)")).join(" ");
    assert!(section.contains(LISTED), "{section}");
}

#[test]
fn the_overview_block_takes_risk_colors_and_the_option() {
    let call = |arguments: &str| {
        format!("#set page(height: auto)\n= Alone\n#overview-diagram(data{arguments})")
    };
    for (name, arguments, option, colored) in [
        ("option-on", "", true, true),
        ("option-off", "", false, false),
        ("argument-wins-on", ", risk-colors: true", false, true),
        ("argument-wins-off", ", risk-colors: false", true, false),
    ] {
        let document = overview(name, &locker_shop(), &call(arguments), option);
        assert_eq!(diagram_svg(&document).contains(RAMP[3]), colored, "{name}");
        let text = pages_text(&document).join(" ");
        assert_eq!(text.contains(LEGEND), colored, "{name}: {text}");
    }
}

/// Fails if a color isn't gray. Sampling the ramp may round one channel
/// differently.
fn assert_gray(fills: &[String]) {
    for fill in fills {
        let parts = [1, 3, 5].map(|at| i32::from_str_radix(&fill[at..at + 2], 16).unwrap());
        let spread = parts.iter().max().unwrap() - parts.iter().min().unwrap();
        assert!(spread <= 1, "{fill} isn't gray");
    }
}

#[test]
fn the_blocks_with_colors_take_a_palette() {
    for block in BLOCKS.iter().filter(|block| block.colored) {
        for (palette, gray) in [("color-palette", false), ("gray-palette", true)] {
            let arguments = if block.name == "overview-diagram" {
                format!("data, risk-colors: true, palette: {palette}")
            } else {
                format!("data, palette: {palette}")
            };
            let calls = format!("= Alone\n#{}({arguments})", block.name);
            let document = section_of(&format!("{palette}-{}", block.name), &locker_shop(), &calls);
            let fills = fills_of(&document);
            // The diagram itself is an SVG, the chips of its legend are fills.
            assert!(!fills.is_empty(), "{}", block.name);
            if gray {
                assert_gray(&fills);
                assert!(!diagram_svg(&document).contains(RAMP[3]));
            } else {
                let hue = RAMP.iter().chain([&ACCENT, &PALE_ACCENT]);
                assert!(
                    hue.into_iter().any(|color| has(&fills, color)),
                    "{}: {fills:?}",
                    block.name
                );
            }
        }
    }
}

const FULL_BAR: &str = "A full bar stands for the number of all threats (37).";

#[test]
fn a_chart_says_what_a_full_bar_stands_for_unless_told_not_to() {
    for chart in ["status-chart", "treatment-chart", "risk-chart"] {
        let with = text_alone(chart, &locker_shop(), &format!("#{chart}(data)"));
        assert!(with.ends_with(FULL_BAR), "{with}");
        let without = text_alone(
            chart,
            &locker_shop(),
            &format!("#{chart}(data, legend: false)"),
        );
        assert_eq!(with.strip_suffix(FULL_BAR).unwrap().trim(), without);
    }
    // The section says it once, for all of its tables.
    let text = status_text("bar-legend", &locker_shop());
    assert!(!text.contains(FULL_BAR), "{text}");
    let sentence =
        "In every table of this section, a full bar stands for the number of all threats (37).";
    assert_eq!(text.matches(sentence).count(), 1, "{text}");
}

#[test]
fn the_risk_chart_explains_what_it_counts_with_and_without_the_legend() {
    for arguments in ["", ", legend: false"] {
        let text = text_alone(
            "risk-notes",
            &locker_shop(),
            &format!("#risk-chart(data{arguments})"),
        );
        assert!(
            text.contains(
                "A threat without a treatment keeps its rating. \
                 Threats that are not rated are not counted."
            ),
            "{text}"
        );
    }
}

#[test]
fn the_heat_maps_say_why_there_are_none() {
    let calls = "#risk-heat-maps(data)";
    let mut unassessed = locker_shop();
    unassessed["assessment"] = json!([]);
    for (name, ir, sentence) in [
        ("unrated", unassessed, "No threat is rated yet."),
        (
            "matrixless",
            golden(),
            "The rating scheme has no risk matrix.",
        ),
        // Neither ratings nor a matrix.
        (
            "matrixless-unrated",
            nothing(),
            "The rating scheme has no risk matrix.",
        ),
    ] {
        assert_eq!(text_alone(name, &ir, calls), sentence);
    }
}

#[test]
fn the_heat_maps_count_an_elimination_without_naming_another_table() {
    let ir = with_an_elimination();
    let text = text_alone("elimination-block", &ir, "#risk-heat-maps(data)");
    let sentence = "1 threat has no cell after treatment, since an elimination has no factors.";
    assert!(text.ends_with(sentence), "{text}");
    let section = status_text("elimination-section", &ir);
    assert!(
        section.contains(&format!("{sentence} The risk table counts it.")),
        "{section}"
    );
}
