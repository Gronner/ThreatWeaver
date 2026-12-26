//! The DOT text of the overview diagram (chapter 8.9).
//!
//! Boundaries become nested clusters, element types shapes and flows edges.
//! The DOT holds only generated text: element IDs (whose syntax validation
//! checked), flow IDs as edge labels and generated cluster names. The names of
//! elements, flows and boundaries are user text and stay out of it. They go to
//! the diagram as JSON, and the template hands them to diagraph as labels
//! (`Diagram::node_labels`, `cluster_labels` and `edge_labels`).
//!
//! The DOT also comes in pieces that a template can color by risk level
//! (`Diagram::colored_dot`). The core knows the levels, the template their
//! colors, so the pieces name a level wherever a color belongs.
//!
//! Layout runs in WebAssembly and fails for large graphs, so the diagram has a
//! size limit: [`MAX_ELEMENTS`] elements or [`MAX_FLOWS`] flows, whichever is
//! reached first. Above it, the diagram has no DOT and the report says so.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;

use crate::ir::ElementDefinition;
use crate::model::{ElementKind, Model};

/// The most elements (everything except flows) the diagram shows.
pub const MAX_ELEMENTS: usize = 100;
/// The most flows the diagram shows.
pub const MAX_FLOWS: usize = 200;

/// Whether the report draws the diagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagramStatus {
    Drawn,
    /// The model has no elements.
    Empty,
    /// The model is above the limit.
    TooLarge,
}

/// A piece of the DOT that is colored by risk level. The template replaces
/// `Fill` and `Line` by a color such as `#c43c2e` and joins the pieces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", untagged)]
pub enum DotPart {
    Text(String),
    /// The fill of an element with this level.
    Fill {
        fill: String,
    },
    /// The line of a flow with this level.
    Line {
        line: String,
    },
}

/// The overview diagram: the counts, the limit, and, if the diagram is drawn,
/// the DOT with the texts the template hands to diagraph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Diagram {
    pub status: DiagramStatus,
    /// The number of elements, flows not included.
    pub elements: usize,
    pub flows: usize,
    pub max_elements: usize,
    pub max_flows: usize,
    pub dot: Option<String>,
    /// The same DOT, in which the elements and flows with a level are colored.
    /// Empty if the diagram isn't drawn.
    pub colored_dot: Vec<DotPart>,
    /// Node name (the element ID) to the name of the element.
    pub node_labels: BTreeMap<String, String>,
    /// Cluster name to the name of the boundary.
    pub cluster_labels: BTreeMap<String, String>,
    /// Source element ID, then destination element ID, to the names of the
    /// flows between them, in the order of the edges in the DOT. diagraph
    /// addresses an edge by its endpoints and its index among them.
    pub edge_labels: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    /// The levels of the flows, `None` without a rated threat, in the shape and
    /// order of `edge_labels`.
    pub edge_levels: BTreeMap<String, BTreeMap<String, Vec<Option<String>>>>,
}

/// Collects the DOT and its colored version side by side, so that they can't
/// differ in anything but the colors.
#[derive(Default)]
struct Dot {
    plain: String,
    colored: Vec<DotPart>,
}

impl Dot {
    /// Add text to both versions.
    fn push(&mut self, text: &str) {
        self.plain.push_str(text);
        self.push_colored(text);
    }

    /// Add text to the colored version only.
    fn push_colored(&mut self, text: &str) {
        if let Some(DotPart::Text(last)) = self.colored.last_mut() {
            last.push_str(text);
        } else {
            self.colored.push(DotPart::Text(text.to_owned()));
        }
    }

    /// Attributes that are only in the colored version, with the color of a
    /// level as the last value.
    fn push_color(&mut self, attributes: &str, color: DotPart) {
        self.push_colored(&format!(", {attributes}=\""));
        self.colored.push(color);
        self.push_colored("\"");
    }
}

/// A DOT string: quoted, with `\` and `"` escaped.
fn quote(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The Graphviz shape of an element.
fn shape(kind: ElementKind) -> &'static str {
    match kind {
        ElementKind::ExternalEntity => "box",
        ElementKind::Process => "ellipse",
        ElementKind::DataStore => "cylinder",
        ElementKind::Flow | ElementKind::Other => "hexagon",
    }
}

/// Build the diagram of a model. `levels` holds the risk level of each element
/// and flow to color. Deterministic: the order of the IR doesn't matter.
pub fn diagram(model: &Model, levels: &HashMap<&str, &str>) -> Diagram {
    let mut nodes: Vec<&ElementDefinition> = Vec::new();
    let mut flows: Vec<&ElementDefinition> = Vec::new();
    for element in &model.ir.elements {
        if ElementKind::of(element) == ElementKind::Flow {
            flows.push(element);
        } else {
            nodes.push(element);
        }
    }
    nodes.sort_by(|left, right| left.id.cmp(&right.id));
    flows.sort_by(|left, right| left.id.cmp(&right.id));

    let status = if nodes.is_empty() {
        DiagramStatus::Empty
    } else if nodes.len() > MAX_ELEMENTS || flows.len() > MAX_FLOWS {
        DiagramStatus::TooLarge
    } else {
        DiagramStatus::Drawn
    };
    let mut diagram = Diagram {
        status,
        elements: nodes.len(),
        flows: flows.len(),
        max_elements: MAX_ELEMENTS,
        max_flows: MAX_FLOWS,
        dot: None,
        colored_dot: Vec::new(),
        node_labels: BTreeMap::new(),
        cluster_labels: BTreeMap::new(),
        edge_labels: BTreeMap::new(),
        edge_levels: BTreeMap::new(),
    };
    if status != DiagramStatus::Drawn {
        return diagram;
    }

    let mut writer = Writer::new(model, &nodes, levels);
    let mut dot = Dot::default();
    dot.push("digraph {\n  newrank=true;\n  rankdir=LR;\n");
    writer.top_level(&mut dot, &mut diagram);
    for flow in &flows {
        let Some(endpoints) = &flow.flow else {
            continue;
        };
        let known = |id: &String| nodes.iter().any(|node| &node.id == id);
        if !(known(&endpoints.source) && known(&endpoints.destination)) {
            continue;
        }
        let level = levels.get(flow.id.as_str()).map(|level| level.to_string());
        dot.push(&format!(
            "  {} -> {} [label={}",
            quote(&endpoints.source),
            quote(&endpoints.destination),
            quote(&flow.id)
        ));
        if let Some(line) = level.clone() {
            // A bit thicker, so that the color shows. Much thicker lines hide
            // the arrowheads of other flows.
            dot.push_color("penwidth=1.6, color", DotPart::Line { line });
        }
        dot.push("];\n");
        diagram
            .edge_levels
            .entry(endpoints.source.clone())
            .or_default()
            .entry(endpoints.destination.clone())
            .or_default()
            .push(level);
        diagram
            .edge_labels
            .entry(endpoints.source.clone())
            .or_default()
            .entry(endpoints.destination.clone())
            .or_default()
            .push(flow.name.clone());
    }
    dot.push("}\n");
    for node in &nodes {
        diagram
            .node_labels
            .insert(node.id.clone(), node.name.clone());
    }
    diagram.dot = Some(dot.plain);
    diagram.colored_dot = dot.colored;
    diagram
}

/// Writes the nodes and the nested clusters.
struct Writer<'a> {
    model: &'a Model,
    levels: &'a HashMap<&'a str, &'a str>,
    /// The nodes of each boundary, sorted by ID. `None` is the top level.
    members: HashMap<Option<&'a str>, Vec<&'a ElementDefinition>>,
    /// The child boundaries of each boundary, sorted by ID.
    children: HashMap<Option<&'a str>, Vec<&'a str>>,
    /// Boundaries that hold at least one node, directly or in a child.
    populated: HashSet<&'a str>,
    /// The number of clusters so far, which the name of the next one has.
    clusters: usize,
}

impl<'a> Writer<'a> {
    fn new(
        model: &'a Model,
        nodes: &[&'a ElementDefinition],
        levels: &'a HashMap<&'a str, &'a str>,
    ) -> Self {
        let mut members: HashMap<Option<&str>, Vec<&ElementDefinition>> = HashMap::new();
        for &node in nodes {
            members
                .entry(node.boundary.as_deref())
                .or_default()
                .push(node);
        }
        let mut children: HashMap<Option<&str>, Vec<&str>> = HashMap::new();
        for boundary in &model.ir.boundaries {
            children
                .entry(boundary.parent.as_deref())
                .or_default()
                .push(&boundary.id);
        }
        for ids in children.values_mut() {
            ids.sort_unstable();
            ids.dedup();
        }
        let mut writer = Self {
            model,
            levels,
            members,
            children,
            populated: HashSet::new(),
            clusters: 0,
        };
        let roots = writer.children.get(&None).cloned().unwrap_or_default();
        for root in roots {
            writer.populate(root, &mut HashSet::new());
        }
        writer
    }

    /// Whether the boundary holds a node. Graphviz can't draw an empty
    /// cluster, so those are left out. `path` guards against cycles, which
    /// validation rejects.
    fn populate(&mut self, id: &'a str, path: &mut HashSet<&'a str>) -> bool {
        if !path.insert(id) {
            return false;
        }
        let mut populated = self
            .members
            .get(&Some(id))
            .is_some_and(|nodes| !nodes.is_empty());
        for child in self.children.get(&Some(id)).cloned().unwrap_or_default() {
            populated |= self.populate(child, path);
        }
        path.remove(id);
        if populated {
            self.populated.insert(id);
        }
        populated
    }

    /// The elements outside of every boundary, then all clusters.
    fn top_level(&mut self, dot: &mut Dot, diagram: &mut Diagram) {
        self.scope(None, 1, dot, diagram);
    }

    /// The nodes of a scope, then its clusters.
    fn scope(
        &mut self,
        boundary: Option<&'a str>,
        depth: usize,
        dot: &mut Dot,
        diagram: &mut Diagram,
    ) {
        let indent = "  ".repeat(depth);
        for node in self.members.get(&boundary).cloned().unwrap_or_default() {
            dot.push(&format!(
                "{indent}{} [shape={}",
                quote(&node.id),
                shape(ElementKind::of(node))
            ));
            if let Some(level) = self.levels.get(node.id.as_str()) {
                let fill = level.to_string();
                dot.push_color("style=filled, fillcolor", DotPart::Fill { fill });
            }
            dot.push("];\n");
        }
        for child in self.children.get(&boundary).cloned().unwrap_or_default() {
            if !self.populated.contains(child) {
                continue;
            }
            let name = format!("cluster_{}", self.clusters);
            self.clusters += 1;
            let label = self
                .model
                .ir
                .boundaries
                .iter()
                .find(|candidate| candidate.id == child)
                .map(|candidate| candidate.name.clone())
                .unwrap_or_default();
            diagram.cluster_labels.insert(name.clone(), label);
            dot.push(&format!("{indent}subgraph {} {{\n", quote(&name)));
            dot.push(&format!("{indent}  style=dashed;\n"));
            self.scope(Some(child), depth + 1, dot, diagram);
            dot.push(&format!("{indent}}}\n"));
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::report::testing::{analysis_of, generated};
    use crate::testing::golden;

    fn diagram_of(ir: &Value) -> Diagram {
        diagram(&analysis_of(ir).model, &HashMap::new())
    }

    fn boundary(id: &str, name: &str, parent: Option<&str>) -> Value {
        json!({"id": id, "name": name, "description": "", "parent": parent})
    }

    /// A ring of flows over `nodes` nodes, so every node has a flow.
    fn ring(nodes: usize, flows: usize) -> Vec<(usize, usize)> {
        (0..flows)
            .map(|index| (index % nodes, (index + 1) % nodes))
            .collect()
    }

    #[test]
    fn the_webshop() {
        let diagram = diagram_of(&golden());
        assert_eq!(diagram.status, DiagramStatus::Drawn);
        assert_eq!((diagram.elements, diagram.flows), (3, 3));
        assert_eq!(
            diagram.dot.as_deref(),
            Some(
                r#"digraph {
  newrank=true;
  rankdir=LR;
  subgraph "cluster_0" {
    style=dashed;
    "orders/api" [shape=ellipse];
    "orders/db" [shape=cylinder];
  }
  subgraph "cluster_1" {
    style=dashed;
    "customer" [shape=box];
  }
  "orders/api" -> "customer" [label="f-confirm"];
  "customer" -> "orders/api" [label="f-order"];
  "orders/api" -> "orders/db" [label="orders/f-store"];
}
"#
            )
        );
        assert_eq!(
            diagram.cluster_labels,
            BTreeMap::from([
                ("cluster_0".to_owned(), "Cloud".to_owned()),
                ("cluster_1".to_owned(), "Internet".to_owned())
            ])
        );
        assert_eq!(diagram.node_labels["orders/api"], "Orders API");
        assert_eq!(
            diagram.edge_labels["customer"]["orders/api"],
            ["Place order"]
        );
    }

    #[test]
    fn boundaries_nest_and_unbounded_elements_stay_at_the_top() {
        let ir = generated(
            4,
            &[(0, 1), (1, 2), (2, 3)],
            json!([
                boundary("outer", "Outer", None),
                boundary("inner", "Inner", Some("outer")),
                boundary("empty", "Empty", None),
            ]),
            |index| match index {
                0 => Some("outer".to_owned()),
                1 => Some("inner".to_owned()),
                2 => Some("inner".to_owned()),
                _ => None,
            },
        );
        let diagram = diagram_of(&ir);
        assert_eq!(
            diagram.dot.as_deref(),
            Some(
                r#"digraph {
  newrank=true;
  rankdir=LR;
  "n-3" [shape=box];
  subgraph "cluster_0" {
    style=dashed;
    "n-0" [shape=box];
    subgraph "cluster_1" {
      style=dashed;
      "n-1" [shape=box];
      "n-2" [shape=box];
    }
  }
  "n-0" -> "n-1" [label="f-0"];
  "n-1" -> "n-2" [label="f-1"];
  "n-2" -> "n-3" [label="f-2"];
}
"#
            )
        );
        // The empty boundary has no cluster, since Graphviz can't draw one.
        assert_eq!(diagram.cluster_labels.len(), 2);
        assert_eq!(diagram.cluster_labels["cluster_1"], "Inner");
    }

    #[test]
    fn a_boundary_that_only_holds_a_boundary_is_drawn() {
        let ir = generated(
            1,
            &[],
            json!([
                boundary("outer", "Outer", None),
                boundary("inner", "Inner", Some("outer")),
            ]),
            |_| Some("inner".to_owned()),
        );
        let diagram = diagram_of(&ir);
        assert_eq!(diagram.cluster_labels.len(), 2);
    }

    #[test]
    fn element_types_have_shapes() {
        let mut ir = golden();
        ir["elements"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|element| element["id"] == "customer")
            .unwrap()["types"] = json!(["threatweaver.model.Element", "webshop.Odd"]);
        let dot = diagram_of(&ir).dot.unwrap();
        assert!(dot.contains("\"customer\" [shape=hexagon];"), "{dot}");
        assert!(dot.contains("\"orders/api\" [shape=ellipse];"));
        assert!(dot.contains("\"orders/db\" [shape=cylinder];"));
    }

    #[test]
    fn the_limit_is_100_elements() {
        let at_limit = diagram_of(&generated(100, &ring(100, 150), json!([]), |_| None));
        assert_eq!(at_limit.status, DiagramStatus::Drawn);
        assert!(at_limit.dot.is_some());
        let above = diagram_of(&generated(101, &ring(101, 150), json!([]), |_| None));
        assert_eq!(above.status, DiagramStatus::TooLarge);
        assert_eq!((above.elements, above.flows), (101, 150));
        assert_eq!(above.dot, None);
        assert!(above.node_labels.is_empty() && above.edge_labels.is_empty());
    }

    #[test]
    fn the_limit_is_200_flows() {
        let at_limit = diagram_of(&generated(50, &ring(50, 200), json!([]), |_| None));
        assert_eq!(at_limit.status, DiagramStatus::Drawn);
        let above = diagram_of(&generated(50, &ring(50, 201), json!([]), |_| None));
        assert_eq!(above.status, DiagramStatus::TooLarge);
        assert_eq!((above.elements, above.flows), (50, 201));
        assert_eq!(above.dot, None);
    }

    #[test]
    fn a_model_without_elements_has_no_diagram() {
        let diagram = diagram_of(&generated(0, &[], json!([]), |_| None));
        assert_eq!(diagram.status, DiagramStatus::Empty);
        assert_eq!(diagram.dot, None);
    }

    #[test]
    fn flows_between_the_same_elements_keep_their_order() {
        let ir = generated(2, &[(0, 1), (0, 1)], json!([]), |_| None);
        let diagram = diagram_of(&ir);
        assert_eq!(diagram.edge_labels["n-0"]["n-1"], ["Flow 0", "Flow 1"]);
    }

    #[test]
    fn names_stay_out_of_the_dot() {
        let mut ir = golden();
        ir["boundaries"][0]["name"] = json!("a\" -> \"b \\ #panic(\"x\")");
        ir["elements"][0]["name"] = json!("$#panic(\"x\")$");
        let diagram = diagram_of(&ir);
        let dot = diagram.dot.unwrap();
        assert!(!dot.contains("panic"), "{dot}");
        assert_eq!(
            diagram.cluster_labels["cluster_0"],
            "a\" -> \"b \\ #panic(\"x\")"
        );
    }

    #[test]
    fn quoting_escapes_backslashes_and_quotes() {
        assert_eq!(quote(r#"a"b\c"#), r#""a\"b\\c""#);
    }

    #[test]
    fn the_diagram_doesnt_depend_on_the_order_of_the_ir() {
        let ir = golden();
        let expected = diagram_of(&ir);
        let mut reversed = ir.clone();
        for key in ["elements", "boundaries", "assets", "rules"] {
            reversed[key].as_array_mut().unwrap().reverse();
        }
        assert_eq!(diagram_of(&reversed), expected);
    }
}
