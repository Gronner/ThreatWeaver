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
    block("flow-table", false, "Name and ID From To Crosses boundary"),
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
    block(
        "threats-by-element",
        true,
        "1.1 Customer customer Rule or threat Threat Status Risk",
    ),
    block("threat-table", true, "Rule or threat Threat Status Risk"),
    block("threat-details", true, "1.1 "),
    block("control-table", false, "ID Name State Attached to"),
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

impl Block {
    /// The arguments it needs. The other ones have a default.
    fn arguments(&self) -> &'static str {
        if self.name == "threat-table" {
            "data, \"f-order\""
        } else {
            "data"
        }
    }

    /// How many headings it draws for the locker shop: one per element with
    /// threats, or one per threat.
    fn headings(&self) -> usize {
        match self.name {
            "threats-by-element" => elements_with_threats().len(),
            "threat-details" => 37,
            _ => 0,
        }
    }
}

/// The IDs of the elements of the locker shop that have threats.
fn elements_with_threats() -> Vec<String> {
    data::build(&analysis_of(&locker_shop()))
        .elements
        .into_iter()
        .filter(|element| !element.threats.is_empty())
        .map(|element| element.id)
        .collect()
}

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
    text_with_headings(name, ir, calls, 0)
}

/// The same for `calls` that draw this many headings.
fn text_with_headings(name: &str, ir: &Value, calls: &str, headings: usize) -> String {
    let directory = alone(name, calls, headings);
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
fn a_block_alone_has_no_other_heading_and_no_page_break() {
    for block in BLOCKS {
        let calls = format!("#{}({})", block.name, block.arguments());
        let text = text_with_headings(block.name, &locker_shop(), &calls, block.headings());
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
        ("asset-table", "The model has no assets."),
        ("threats-by-element", "No threats were identified."),
        ("threat-details", "No threats were identified."),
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

/// The IR with an elimination of a threat that isn't generated any more, on a
/// flow that is gone. The entry has the rating `rating`.
fn with_a_gone_threat(mut ir: Value, rating: Value, residual: Value, details: bool) -> Value {
    let (references, verification) = if details {
        (
            json!(["SHOP-481", "PENTEST-4"]),
            json!({"evidence": ["PENTEST-11", "TEST-201"], "date": "2026-11-20", "by": "Red team"}),
        )
    } else {
        (json!([]), Value::Null)
    };
    ir["assessment"] = json!([{
        "threat": "STRIDE.I.unencrypted-flow@f-debug-port", "triage": null, "rating": rating,
        "treatment": {"kind": "eliminate", "rationale": "Removed the debug port.",
                      "change_reference": "ADR-13", "residual": residual,
                      "references": references, "assumptions": []},
        "verification": verification}]);
    ir
}

/// The value of a factor of the simple scheme.
fn simple_level(variant: &str, rationale: &str) -> Value {
    json!({"factors": {"level": {
        "value": {"type": "enum", "id": "threatweaver.rating.RiskLevel", "variant": variant},
        "rationale": rationale}}})
}

const GONE: &str = "Threat Rationale Change Verified STRIDE.I.unencrypted-flow@f-debug-port \
                    Removed the debug port.";

#[test]
fn the_details_of_an_eliminated_threat_have_the_full_width() {
    let shop = web_shop_cvss();
    let entry = shop["assessment"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["rating"].is_object())
        .expect("a rated threat");
    let rating = entry["rating"].clone();
    let ir = with_a_gone_threat(shop, rating, Value::Null, true);
    let directory = alone("eliminated-width", "#eliminated-table(data)", 0);
    let (_, runs) = marks_of(&document_of(&ir, &with_template(&directory)));
    let start_of = |text: &str| {
        runs.iter()
            .find(|run| run.content.starts_with(text))
            .unwrap_or_else(|| panic!("no {text}: {runs:#?}"))
    };
    // Below the ID and not in the column of the rationale.
    let id = start_of("STRIDE.I.unencrypted-");
    for detail in ["References", "Rating", "Residual risk", "Verification"] {
        assert!((start_of(detail).x - id.x).abs() < 0.5, "{detail}");
        assert!(start_of(detail).y > id.y, "{detail}");
    }
    // A factor per line.
    let (vector, complexity) = (start_of("Attack vector"), start_of("Attack complexity"));
    assert!((vector.x - complexity.x).abs() < 0.5);
    assert!(complexity.y > vector.y + 8.0);
}

#[test]
fn an_eliminated_threat_has_the_details_of_its_entry() {
    let ir = with_a_gone_threat(
        golden(),
        simple_level("HIGH", "Anyone in the office could read it."),
        simple_level("LOW", "Nothing listens there."),
        true,
    );
    let text = text_alone("eliminated-details", &ir, "#eliminated-table(data)");
    let expected = format!(
        "{GONE} ADR-13 yes References: SHOP-481, PENTEST-4 \
         Rating: HIGH: Anyone in the office could read it. \
         Residual risk: LOW: Nothing listens there. \
         Verification: Evidence: PENTEST-11, TEST-201 Date: 2026-11-20 By: Red team"
    );
    assert_eq!(compact(&text), compact(&expected), "{text}");
}

#[test]
fn an_eliminated_threat_without_details_has_no_empty_lines() {
    // Without a residual of its own, an elimination has the lowest level.
    let ir = with_a_gone_threat(golden(), Value::Null, Value::Null, false);
    let text = text_alone("eliminated-bare", &ir, "#eliminated-table(data)");
    let expected = format!("{GONE} ADR-13 no Residual risk: NONE");
    assert_eq!(compact(&text), compact(&expected), "{text}");
}

#[test]
fn an_eliminated_threat_lists_the_factors_the_value_and_the_vector() {
    // The locker shop has a matrix. Its first entry is rated.
    let shop = locker_shop();
    let rating = shop["assessment"][0]["rating"].clone();
    let ir = with_a_gone_threat(shop, rating, Value::Null, false);
    let text = text_alone("eliminated-matrix", &ir, "#eliminated-table(data)");
    assert!(text.contains("• Likelihood: "), "{text}");
    assert!(text.contains("• Impact: "), "{text}");

    let shop = web_shop_cvss();
    let entry = shop["assessment"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["treatment"]["residual"].is_object())
        .expect("a treated threat");
    let (rating, residual) = (
        entry["rating"].clone(),
        entry["treatment"]["residual"].clone(),
    );
    let ir = with_a_gone_threat(shop, rating, residual, false);
    let text = text_alone("eliminated-cvss", &ir, "#eliminated-table(data)");
    assert_eq!(text.matches("Vector: ").count(), 2, "{text}");
    // The factors the treatment changed are marked, as in the details.
    let (rating, residual) = text.split_once("Residual risk").expect("a residual");
    assert!(residual.contains("(changed)"), "{text}");
    assert!(!rating.contains("(changed)"), "{text}");
    // The risk value.
    assert!(compact(rating).contains("Rating:HIGH(8.7)"), "{text}");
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

/// The golden IR, without its assessment, with a scheme that looks up the level
/// from the only factor. `table` pairs the variants of its scale with levels.
fn with_a_lookup(scale: &str, table: &[(&str, &str)]) -> Value {
    let mut ir = golden();
    ir["assessment"] = json!([]);
    ir["rating_scheme"]["factors"] = json!([{"name": "exposure", "scale": scale}]);
    let entries: Vec<Value> = table
        .iter()
        .map(|(variant, level)| {
            json!({"variant": variant, "result": {
                "type": "enum", "id": "threatweaver.rating.RiskLevel", "variant": level}})
        })
        .collect();
    ir["rating_scheme"]["level"] = json!({"op": "lookup",
        "arg": {"op": "factor", "name": "exposure"}, "table": entries});
    ir
}

#[test]
fn a_single_factor_that_isnt_the_level_is_listed() {
    let own_scale = with_a_lookup(
        "threatweaver.props.Level",
        &[("LOW", "LOW"), ("MEDIUM", "HIGH"), ("HIGH", "CRITICAL")],
    );
    assert_eq!(
        text_alone("lookup", &own_scale, "#rating-scheme(data)"),
        "Factor Values, lowest first Exposure LOW, MEDIUM, HIGH"
    );
    // On the scale of the levels, the factor still isn't the level.
    let same_scale = with_a_lookup(
        "threatweaver.rating.RiskLevel",
        &[
            ("NONE", "NONE"),
            ("LOW", "HIGH"),
            ("MEDIUM", "HIGH"),
            ("HIGH", "CRITICAL"),
            ("CRITICAL", "CRITICAL"),
        ],
    );
    assert_eq!(
        text_alone("lookup-same-scale", &same_scale, "#rating-scheme(data)"),
        "Factor Values, lowest first Exposure NONE, LOW, MEDIUM, HIGH, CRITICAL"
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

#[test]
fn the_blocks_with_colors_take_a_palette() {
    for block in BLOCKS.iter().filter(|block| block.colored) {
        for (palette, gray) in [("color-palette", false), ("gray-palette", true)] {
            let arguments = if block.name == "overview-diagram" {
                format!("data, risk-colors: true, palette: {palette}")
            } else {
                format!("{}, palette: {palette}", block.arguments())
            };
            let calls = format!("= Alone\n#{}({arguments})", block.name);
            let document = section_of(&format!("{palette}-{}", block.name), &locker_shop(), &calls);
            let fills = fills_of(&document);
            // The diagram itself is an SVG, the chips of its legend are fills.
            assert!(!fills.is_empty(), "{}", block.name);
            if gray {
                assert_gray(&fills);
                let colors = svg_colors(&diagram_svg(&document));
                assert_eq!(colors.is_empty(), block.name != "overview-diagram");
                assert_gray(&colors);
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

#[test]
fn progress_reserves_zero_and_a_hundred_percent_for_the_endpoints() {
    for (settled, percent) in [(0, "0"), (1, "<1"), (249, ">99"), (250, "100")] {
        let calls = format!(
            "#progress((statistics: (threats: 250, complete: {settled}, \
             closed_by_triage: 0, open: 250 - {settled})))"
        );
        let text = text_alone("progress", &nothing(), &calls);
        assert!(
            text.contains(&format!("{settled} of 250 threats ({percent} %)")),
            "{text}"
        );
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

#[test]
fn all_blocks_together_conform_to_pdf_ua_and_are_the_same_twice() {
    let calls: String = BLOCKS
        .iter()
        .map(|block| format!("#{}({})\n", block.name, block.arguments()))
        .collect();
    let headings = BLOCKS.iter().map(Block::headings).sum();
    let directory = alone("all", &calls, headings);
    let first = pdf_of(&locker_shop(), &with_template(&directory));
    assert_eq!(first, pdf_of(&locker_shop(), &with_template(&directory)));
}

#[test]
fn the_table_of_one_element_is_the_one_below_its_heading() {
    // The headings of `threats-by-element`, each with the table of its element.
    let one_by_one: String = elements_with_threats()
        .iter()
        .map(|id| {
            format!(
                "#{{\n\
                 let element = data.elements.find(element => element.id == \"{id}\")\n\
                 heading(level: 2)[#element.name #h(0.4em) \
                 #text(font: \"DejaVu Sans Mono\", size: 0.88em, element.id)]\n\
                 threat-table(data, element.id)\n\
                 }}\n"
            )
        })
        .collect();
    let long = with_rule_and_level(
        "ACME.DataExposure",
        "HIGH",
        "BARELY_ACCEPTABLE_WITH_APPROVAL",
    );
    // The long level is on f-order, whose table has another layout.
    for (name, ir) in [("one-of-all", locker_shop()), ("one-of-all-long", long)] {
        // The text with its place on the page.
        let places = |name: String, calls: &str| -> Vec<(String, String)> {
            let calls = format!("#set page(height: auto)\n{calls}");
            marks_of(&section_of(&name, &ir, &calls))
                .1
                .into_iter()
                .map(|run| (run.content, format!("{:.2} {:.2}", run.x, run.y)))
                .collect()
        };
        let all = places(format!("{name}-all"), "#threats-by-element(data)");
        assert_eq!(places(name.to_owned(), &one_by_one), all, "{name}");
    }
}

#[test]
fn the_threats_by_element_name_every_element_with_threats_once() {
    let ir = locker_shop();
    let expected = elements_with_threats();
    let text = text_with_headings(
        "by-element",
        &ir,
        "#threats-by-element(data)",
        expected.len(),
    );
    assert_eq!(
        text.matches("Rule or threat Threat Status Risk").count(),
        expected.len()
    );
    // orders/api has the only threat of this rule.
    assert_eq!(text.matches("SHOP.no-audit-logging").count(), 1, "{text}");
    // Nothing is known about the confirmation, so it is left out.
    assert!(!text.contains("f-confirm"), "{text}");
}

#[test]
fn the_table_of_an_element_without_threats_says_so() {
    let text = text_alone(
        "no-threats",
        &locker_shop(),
        "#threat-table(data, \"f-confirm\")",
    );
    assert_eq!(text, "No threat was identified for this element.");
}

#[test]
fn the_table_of_an_unknown_element_is_an_error_that_names_it() {
    let directory = alone("unknown-element", "#threat-table(data, \"orders/ap\")", 0);
    let problems = generate(&analysis_of(&locker_shop()), &with_template(&directory)).unwrap_err();
    assert_eq!(problems.len(), 1, "{problems:#?}");
    assert!(
        problems[0].contains("threat-table: the model has no element 'orders/ap'"),
        "{problems:#?}"
    );
}

/// The IDs of the threats in the text of `threat-details`.
fn detailed(text: &str) -> usize {
    text.matches(" ID : ").count()
}

#[test]
fn the_details_show_the_threats_the_filter_selects() {
    let ir = locker_shop();
    let text = |filter: &str, headings| {
        let calls = format!("#threat-details(data{filter})");
        text_with_headings("details", &ir, &calls, headings)
    };
    assert_eq!(detailed(&text("", 37)), 37);
    assert_eq!(detailed(&text(", filter: threat => threat.open", 34)), 34);
    let some = text(", filter: threat => threat.element_id == \"orders/db\"", 1);
    assert_eq!(detailed(&some), 1);
    assert!(
        compact(&some).contains("STRIDE.T.data-store@orders/db"),
        "{some}"
    );
    assert_eq!(
        text(", filter: threat => false", 0),
        "No threat matches the filter."
    );
    // Without threats, the filter isn't the reason.
    let none = text_alone(
        "details-none",
        &nothing(),
        "#threat-details(data, filter: threat => false)",
    );
    assert_eq!(none, "No threats were identified.");
}

#[test]
fn the_headings_of_the_threats_have_the_level_of_the_argument() {
    for block in ["threats-by-element", "threat-details"] {
        // Level 2 by default, and 3 below a heading of level 2.
        for (before, arguments, level) in [("", "", 2), ("== Below", ", level: 3", 3)] {
            let calls = format!(
                "= Alone\n{before}\n#{block}(data{arguments})\n\
                 #context {{\n\
                   let levels = query(heading).map(it => it.level).filter(it => it > 1)\n\
                   let below = if levels.len() > 0 and \"{before}\" != \"\" {{ levels.slice(1) }} else {{ levels }}\n\
                   assert(below.len() > 10)\n\
                   assert(below.all(it => it == {level}), message: repr(levels))\n\
                 }}"
            );
            let directory = template_of(&format!("level-{block}-{level}"), &calls);
            // `generate` checks PDF/UA-1.
            pdf_of(&locker_shop(), &with_template(&directory));
        }
    }
}

/// The names in the table of the blocks in chapter 8.9, and whether they are
/// marked with a "P" for `palette`.
fn documented_blocks() -> Vec<(String, bool)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/design/08_09_reporting.md");
    let text = fs::read_to_string(path).unwrap();
    let table = text
        .split_once("| Block | | Content | Without data |")
        .expect("the table of the blocks")
        .1;
    table
        .lines()
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .map(|line| {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            (cells[1].trim_matches('`').to_owned(), cells[2] == "P")
        })
        .collect()
}

#[test]
fn the_blocks_are_the_ones_of_the_design() {
    let mut documented = documented_blocks();
    let mut blocks: Vec<(String, bool)> = BLOCKS
        .iter()
        .map(|block| (block.name.to_owned(), block.colored))
        .collect();
    documented.sort();
    blocks.sort();
    assert_eq!(blocks, documented);
    assert_eq!(blocks.len(), 23);
}

#[test]
fn text_after_a_block_starts_a_new_paragraph() {
    // With and without data, since most blocks end with text only without.
    for ir in [locker_shop(), nothing()] {
        for block in BLOCKS {
            if block.name == "threat-table" && ir["elements"] == json!([]) {
                continue; // It needs an element.
            }
            // The places of the text if more follows the block right away.
            let places = |between: &str| -> Vec<(String, String)> {
                let call = format!("#{}({})", block.name, block.arguments());
                let calls = format!("#set page(height: auto)\n= Alone\n{call}{between}Afterwards.");
                let name = format!("paragraph-{}-{}", block.name, between.len());
                marks_of(&section_of(&name, &ir, &calls))
                    .1
                    .into_iter()
                    .map(|run| (run.content, format!("{:.2} {:.2}", run.x, run.y)))
                    .collect()
            };
            assert_eq!(places(" "), places("\n\n"), "{}", block.name);
        }
    }
}

/// A scheme that looks up the level from the exposure. A threat on f-order is
/// HIGH before and LOW after treatment, the other one has no rationale.
fn rated_by_exposure() -> Value {
    let mut ir = with_a_lookup(
        "threatweaver.props.Level",
        &[("LOW", "LOW"), ("MEDIUM", "HIGH"), ("HIGH", "CRITICAL")],
    );
    let rating = |variant: &str, rationale: Value| {
        json!({"factors": {"exposure": {"rationale": rationale, "value": {
            "type": "enum", "id": "threatweaver.props.Level", "variant": variant}}}})
    };
    ir["assessment"] = json!([
        {"threat": "STRIDE.T.flow-tampering@f-order", "triage": null, "verification": null,
         "rating": rating("MEDIUM", json!("Partners reach it.")),
         "treatment": {"kind": "mitigate", "rationale": "Signed.",
                       "residual": rating("LOW", json!("Only we do.")),
                       "controls": ["order-signing"], "references": [], "assumptions": []}},
        {"threat": "STRIDE.I.unencrypted-confidential-flow@f-order", "triage": null,
         "verification": null, "treatment": null, "rating": rating("HIGH", Value::Null)},
    ]);
    ir
}

#[test]
fn the_details_show_the_factor_a_level_is_looked_up_from() {
    let calls = "#threat-details(data, filter: threat => threat.rating != none)";
    let text = text_with_headings("exposure", &rated_by_exposure(), calls, 2);
    for expected in [
        "Rating : HIGH • Exposure: MEDIUM – Partners reach it.",
        "Residual risk : LOW • Exposure: LOW (changed) – Only we do.",
        // Without a rationale, the value stands alone.
        "Rating : CRITICAL • Exposure: HIGH Controls",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    // If the factor is the level, it isn't repeated.
    let text = text_with_headings("simple-details", &golden(), calls, 2);
    assert!(
        text.contains("Rating : HIGH : Card data is readable on the way."),
        "{text}"
    );
    assert!(!text.contains("Level:"), "{text}");
}

#[test]
fn the_scope_lists_a_factor_the_level_is_looked_up_from() {
    let text = pages_text(&section_of(
        "exposure-scope",
        &rated_by_exposure(),
        "#scope-section(data)",
    ))
    .join(" ");
    assert!(
        text.contains("Rating scheme Factor Values, lowest first Exposure LOW, MEDIUM, HIGH"),
        "{text}"
    );
    pdf_of(&rated_by_exposure(), &options());
}
