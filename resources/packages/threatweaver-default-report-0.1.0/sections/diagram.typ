#import "@preview/diagraph:0.3.8": render
#import "../style.typ": *

/// The system overview: the data flow diagram, or a notice if the model is
/// empty or above the size limit of the diagram.
///
/// diagraph runs Graphviz and sizes the labels with Typst. The DOT only
/// holds IDs. Names go in as labels with `math-mode: "text"`, so they are
/// text and not evaluated. `fail-on: "error"` turns a failed layout into an
/// error, since diagraph draws a broken diagram otherwise.
#let diagram-section(data) = {
  chapter[System overview]
  let diagram = data.diagram
  if diagram.status == "empty" {
    [The model has no elements, so there is no diagram.]
  } else if diagram.status == "too_large" {
    notice[
      The diagram is left out. The model has #diagram.elements elements and
      #diagram.flows flows, and the diagram shows up to #diagram.max_elements
      elements and #diagram.max_flows flows. Larger diagrams are slow to lay out
      and hard to read. The tables in the next sections list everything.
    ]
  } else {
    let as-text(labels) = labels.pairs().map(((key, value)) => (key, text(value))).to-dict()
    let edges = (:)
    for (source, destinations) in diagram.edge_labels {
      edges.insert(source, destinations.pairs().map(((destination, names)) => (destination, names.map(name => text(name)))).to-dict())
    }
    let alt = "Data flow diagram of " + data.model.name + ": " + str(diagram.elements) + " elements and " + str(diagram.flows) + " flows, in " + str(diagram.cluster_labels.len()) + " trust boundaries. The sections that follow list the same content as tables."
    render(
      diagram.dot,
      labels: as-text(diagram.node_labels),
      clusters: as-text(diagram.cluster_labels),
      edges: edges,
      math-mode: "text",
      fail-on: "error",
      width: 100%,
      alt: alt,
    )
    v(0.6em)
    text(size: 8.5pt)[
      Boxes are external entities, ellipses processes, cylinders data stores,
      hexagons other element types. Dashed frames are trust boundaries. Arrows are data flows, labeled with the
      name of the flow.
    ]
  }
}
