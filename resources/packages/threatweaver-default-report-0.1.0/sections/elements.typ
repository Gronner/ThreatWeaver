#import "../style.typ": *

/// The properties that are set, as `name: value, ...`.
#let props-text(props) = {
  let set-props = props.pairs().filter(((_, value)) => value != none)
  if set-props.len() == 0 {
    [–]
  } else {
    set-props.map(((name, value)) => [#name: #show-value(value)]).join[, ]
  }
}

/// A list of names, or a dash.
#let names-text(ids, name) = if ids.len() == 0 { [–] } else { ids.map(name).join[, ] }

/// Trust boundaries, elements, flows and data assets as tables.
#let elements-section(data) = {
  chapter[Elements and assets]
  let lookup = by-id(data.elements)
  let element-name = namer(data.elements)
  let boundary-name = namer(data.boundaries)
  let asset-name = namer(data.assets)
  let components = by-id(data.components)
  let nodes = data.elements.filter(element => element.kind != "flow")
  let flows = data.elements.filter(element => element.kind == "flow")

  heading(level: 2)[Trust boundaries]
  if data.boundaries.len() == 0 [The model has no trust boundaries.] else {
    table(
      columns: (auto, 1fr, 1fr, 2fr),
      table.header[ID][Name][Inside][Elements],
      ..data.boundaries.map(boundary => (
        id-text(boundary.id),
        boundary.name,
        if boundary.parent == none [–] else [#boundary-name(boundary.parent)],
        names-text(boundary.elements, element-name),
      )).flatten(),
    )
  }

  heading(level: 2)[Elements]
  if nodes.len() == 0 [The model has no elements.] else {
    table(
      columns: (auto, 1fr, auto, auto, 1.2fr),
      table.header[ID][Name][Type][Boundary][Properties],
      ..nodes.map(element => (
        id-text(element.id),
        [#element.name#if element.description != "" [ \ #text(size: 8.5pt, fill: luma(80))[#element.description]]],
        short-type(element.types.last()),
        if element.boundary == none [–] else [#boundary-name(element.boundary)],
        props-text(element.props),
      )).flatten(),
    )
  }

  heading(level: 2)[Data flows]
  if flows.len() == 0 [The model has no data flows.] else {
    // The two flows of a pair follow each other and name their counterpart.
    // Without a pair the order is by ID, and there is no extra column.
    let paired = flows.any(flow => flow.flow.pair != none)
    let ordered = ()
    let seen = (:)
    for flow in flows {
      if flow.id not in seen {
        ordered.push(flow)
        seen.insert(flow.id, true)
        let other = flow.flow.pair
        if other != none and other in lookup and other not in seen {
          ordered.push(lookup.at(other))
          seen.insert(other, true)
        }
      }
    }
    table(
      columns: if paired { (auto, 1fr, 1fr, 1fr, 1.2fr, 1fr, auto) } else { (auto, 1fr, 1fr, 1fr, 1.2fr, auto) },
      table.header(..([ID], [Name], [From], [To], [Data], ..if paired { ([Paired with],) } else { () }, [Crosses boundary])),
      ..ordered.map(flow => (
        id-text(flow.id),
        flow.name,
        element-name(flow.flow.source),
        element-name(flow.flow.destination),
        names-text(flow.flow.data, asset-name),
        ..if paired { (if flow.flow.pair == none [–] else [#element-name(flow.flow.pair)],) } else { () },
        if flow.flow.crosses_boundary [yes] else [no],
      )).flatten(),
    )
  }

  heading(level: 2)[Data assets]
  // An element that names an asset (`assets=`) uses it without carrying it.
  let named = data.elements.any(element => element.assets.len() > 0)
  if data.assets.len() == 0 [The model has no data assets.] else {
    table(
      columns: (auto, 1fr, 1.2fr, 1.2fr),
      table.header[ID][Name][#if named [Carried, held or named by] else [Carried or held by]][Properties],
      ..data.assets.map(asset => (
        id-text(asset.id),
        [#asset.name#if asset.description != "" [ \ #text(size: 8.5pt, fill: luma(80))[#asset.description]]],
        names-text(asset.elements, element-name),
        props-text(asset.props),
      )).flatten(),
    )
  }
}
