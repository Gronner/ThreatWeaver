//! The size of the overview diagram, and where its labels are on the page.
//!
//! The text of a PDF also contains what lies outside of the page, so these tests
//! check positions.

use typst::layout::Transform;

use super::*;

/// A label of the diagram as it is on the page, in points.
#[derive(Debug)]
struct Label {
    left: f64,
    right: f64,
    /// The base line.
    y: f64,
    /// The size of the font.
    size: f64,
    text: String,
}

/// Collects the runs of text, with the scale of the diagram applied.
fn collect_labels(frame: &Frame, at: Transform, out: &mut Vec<Label>) {
    for (position, item) in frame.items() {
        let at = at.pre_concat(Transform::translate(position.x, position.y));
        match item {
            FrameItem::Text(text) => {
                let start = Point::zero().transform(at);
                let end = Point::with_x(text.width()).transform(at);
                out.push(Label {
                    left: start.x.to_pt(),
                    right: end.x.to_pt(),
                    y: start.y.to_pt(),
                    size: text.size.to_pt() * at.sy.get(),
                    text: text.text.to_string(),
                });
            }
            FrameItem::Group(group) => {
                collect_labels(&group.frame, at.pre_concat(group.transform), out);
            }
            _ => {}
        }
    }
}

/// The labels of the elements and flows of [`generated`] in the document.
fn labels_of(document: &PagedDocument) -> Vec<Label> {
    let mut labels = Vec::new();
    for page in document.pages() {
        collect_labels(&page.frame, Transform::identity(), &mut labels);
    }
    labels.retain(|label| label.text.starts_with("Node ") || label.text.starts_with("Flow "));
    labels
}

/// One element with a flow to each of the others.
fn hub(services: usize) -> Value {
    let flows: Vec<(usize, usize)> = (1..=services).map(|index| (0, index)).collect();
    generated(services + 1, &flows, json!([]), |_| None)
}

fn chain(nodes: usize) -> Value {
    let flows: Vec<(usize, usize)> = (1..nodes).map(|index| (index - 1, index)).collect();
    generated(nodes, &flows, json!([]), |_| None)
}

fn loose(nodes: usize) -> Value {
    generated(nodes, &[], json!([]), |_| None)
}

/// Fails unless the section is a single page with `count` labels inside its
/// margins.
fn assert_on_one_page(case: &str, document: &PagedDocument, count: usize) {
    assert_eq!(document.pages().len(), 1, "{case}");
    let size = document.pages()[0].frame.size();
    let labels = labels_of(document);
    assert_eq!(labels.len(), count, "{case}: {labels:#?}");
    for label in labels {
        assert!(
            label.left > 56.0
                && label.right < size.x.to_pt() - 56.0
                && label.y > 62.0
                && label.y < size.y.to_pt() - 68.0,
            "{case}: {label:?}"
        );
    }
}

#[test]
fn every_label_of_the_diagram_is_on_the_page_of_its_heading() {
    let parallel: Vec<(usize, usize)> = vec![(0, 1); 12];
    for (case, ir, count) in [
        ("hub-6", hub(6), 13),
        ("hub-20", hub(20), 41),
        ("loose", loose(4), 4),
        ("parallel", generated(2, &parallel, json!([]), |_| None), 14),
        ("chain", chain(12), 23),
        // With risk colors, the labels are higher and the legend is longer.
        ("rated", rated(hub(20)), 41),
    ] {
        for option in [false, true] {
            let name = format!("fits-{case}-{option}");
            let document = overview(&name, &ir, "#diagram-section(data)", option);
            assert_on_one_page(&name, &document, count);
        }
    }
}

#[test]
fn a_small_diagram_is_enlarged_to_one_and_a_half_times_at_most() {
    // The labels have a size of 10 pt before the diagram is scaled.
    let document = overview("small", &loose(1), "#diagram-section(data)", false);
    let labels = labels_of(&document);
    assert_eq!(labels.len(), 1);
    assert!((labels[0].size - 15.0).abs() < 0.01, "{labels:?}");
    // A small diagram is centered.
    let middle = document.pages()[0].frame.width().to_pt() / 2.0;
    let center = (labels[0].left + labels[0].right) / 2.0;
    assert!((center - middle).abs() < 0.5, "{labels:?}");
}

#[test]
fn a_wide_diagram_uses_the_width_of_the_text() {
    let document = overview("wide", &chain(12), "#diagram-section(data)", false);
    let labels = labels_of(&document);
    let left = labels
        .iter()
        .map(|label| label.left)
        .fold(f64::MAX, f64::min);
    let right = labels.iter().map(|label| label.right).fold(0.0, f64::max);
    // The text is 482 pt wide, and the shapes are wider than their labels.
    assert!(right - left > 460.0, "{left} {right}");
}

#[test]
fn the_diagram_block_fits_other_pages_and_containers() {
    let ir = hub(12);
    let fits = |name: &str, calls: &str| {
        let directory = template_of(name, calls);
        pdf_of(&ir, &with_template(&directory));
        assert_on_one_page(name, &document_of(&ir, &with_template(&directory)), 25);
    };
    fits(
        "landscape",
        "#set page(paper: \"a5\", flipped: true)\n= Alone\n#overview-diagram(data)",
    );
    fits("columns", "= Alone\n#columns(2)[#overview-diagram(data)]");
    fits(
        "grid",
        "= Alone\n#grid(columns: (1fr, 1fr), [Text], overview-diagram(data))",
    );
    // Without a limit for the height or the width, the diagram has its own size.
    fits(
        "endless",
        "#set page(height: auto)\n= Alone\n#overview-diagram(data)",
    );
    fits(
        "own-size",
        "#set page(width: auto, height: auto)\n= Alone\n#overview-diagram(data)",
    );
}
