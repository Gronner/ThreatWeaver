// The system overview diagram.
#import "@preview/diagraph:0.3.8": render
#import "../style.typ": *

/// The data flow diagram, or a notice if the model is empty or above the size
/// limit of the diagram. `tables-follow` says that the report lists the same
/// content as tables further below, as the default report does. A block can't
/// know that.
///
/// diagraph runs Graphviz and sizes the labels with Typst. The DOT only
/// holds IDs. Names go in as labels with `math-mode: "text"`, so they are
/// text and not evaluated. `fail-on: "error"` turns a failed layout into an
/// error, since diagraph draws a broken diagram otherwise.
///
/// With `risk-colors`, elements and flows have the color of their highest risk
/// level after treatment, and their labels name it. `auto` follows the option of
/// the caller. The core provides the DOT in pieces for this: where a color
/// belongs, a piece names the level instead (`(fill: "HIGH")` for an element,
/// `(line: "HIGH")` for a flow).
#let draw-overview(data, palette, risk-colors, tables-follow) = {
  let diagram = data.diagram
  if diagram.status == "empty" {
    [The model has no elements, so there is no diagram.]
  } else if diagram.status == "too_large" {
    notice[
      The diagram is left out. The model has #count(diagram.elements, "element", "elements") and
      #count(diagram.flows, "flow", "flows"), and the diagram shows up to #diagram.max_elements
      elements and #diagram.max_flows flows. Larger diagrams are slow to lay out
      and hard to read.#if tables-follow [ The tables in the next sections list everything.]
    ]
  } else {
    let colored = if risk-colors == auto { diagram-risk-colors() } else { risk-colors }
    let color = level-colors(data, palette)
    let dot = if colored {
      diagram.colored_dot.map(piece => {
        if type(piece) == str {
          piece
        } else if "fill" in piece {
          color(piece.fill).to-hex()
        } else {
          line-color(color(piece.line)).to-hex()
        }
      }).join()
    } else {
      diagram.dot
    }
    let named(name, level, fill, id: none) = {
      let rated = colored and level != none
      if id == none and not rated { return text(name) }
      align(center, text(fill: fill)[
        #name#if id != none [ \ #text(size: 0.75em, id)]#if rated [ \ #text(size: 0.8em, level)]
      ])
    }
    let levels = data.elements.map(element => (element.id, element.highest_level)).to-dict()
    let rated = levels.values().any(level => level != none)
    let counts = name-counts(diagram.node_labels.values())
    let nodes = diagram.node_labels.pairs().map(((id, name)) => {
      let level = levels.at(id)
      let fill = if colored and level != none { ink(color(level)) } else { black }
      (id, named(name, level, fill, id: if counts.at(name) > 1 { id }))
    }).to-dict()
    let as-text(labels) = labels.pairs().map(((key, value)) => (key, text(value))).to-dict()
    let edges = (:)
    for (source, destinations) in diagram.edge_labels {
      edges.insert(source, destinations.pairs().map(((destination, names)) => {
        let flow-levels = diagram.edge_levels.at(source).at(destination)
        (destination, names.zip(flow-levels).map(((name, level)) => named(name, level, black)))
      }).to-dict())
    }
    let alt = "Data flow diagram of " + data.model.name + ": " + count(diagram.elements, "element", "elements") + " and " + count(diagram.flows, "flow", "flows") + ", in " + count(diagram.cluster_labels.len(), "trust boundary", "trust boundaries") + "." + if tables-follow { " The sections that follow list the same content as tables." } + if colored and rated { " The labels name the highest risk level after treatment." }
    let draw = render.with(
      dot,
      labels: nodes,
      clusters: as-text(diagram.cluster_labels),
      edges: edges,
      math-mode: "text",
      fail-on: "error",
      alt: alt,
    )
    // As wide as the space, but not so tall that it leaves the page, where its
    // rest would be lost. The heading and the legend need some space, too. A
    // small diagram isn't blown up. Typst remembers the result of Graphviz, so
    // measuring doesn't lay out the graph twice.
    layout(space => {
      let own = measure(draw())
      let factor = calc.min(1.5, space.width / own.width, 75% * space.height / own.height)
      align(center, draw(width: factor * own.width))
    })
    v(0.6em)
    text(size: 8.5pt)[
      Boxes are external entities, ellipses processes, cylinders data stores,
      hexagons other element types. Dashed frames are trust boundaries. Arrows
      are data flows, labeled with the name of the flow.
    ]
    if colored {
      parbreak()
      set text(size: 8.5pt)
      if not rated [
        No threat is rated yet. White means not rated, not safe.
      ] else [
        Colored elements and arrows show the highest risk level after treatment, which their labels name, too:

        #data.rating_scheme.levels.map(level => chip(color(level.variant), level.variant)).join(h(0.6em))

        Pale colors are darker on arrows.
        White elements and black arrows have no rated threat. This means not rated, not safe.
        The color counts rated threats only. An element can have others that are not rated yet.
      ]
    }
  }
}

/// The data flow diagram with its legend. `risk-colors` colors it by risk
/// (`true` or `false`), and `auto` follows the option of the caller.
#let overview-diagram(data, palette: color-palette, risk-colors: auto) = {
  draw-overview(data, palette, risk-colors, false)
}
