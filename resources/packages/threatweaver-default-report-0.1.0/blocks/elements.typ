// Trust boundaries, elements, flows and assets as tables.
#import "../style.typ": *

/// The properties that are set, as `name: value, ...`.
#let props-text(props, empty: [–]) = {
  let set-props = props.pairs().filter(((_, value)) => value != none)
  if set-props.len() == 0 {
    empty
  } else {
    set-props.map(((name, value)) => [#name: #show-value(value)]).join[, ]
  }
}

/// A list of names, or a dash.
#let names-text(ids, name) = if ids.len() == 0 { [–] } else { ids.map(name).join[, ] }

/// The trust boundaries, what they are inside of and their elements.
#let boundary-table(data) = {
  let element-name = namer(data.elements.filter(element => element.kind != "flow"))
  let boundary-name = namer(data.boundaries)
  if data.boundaries.len() == 0 {
    [The model has no trust boundaries.]
  } else {
    table(
      columns: (1.3fr, 1fr, 1fr, 2fr),
      table.header[ID][Name][Inside][Elements],
      ..data.boundaries.map(boundary => (
        fitted(id-text(boundary.id)),
        fitted[#boundary.name#if boundary.description != "" [ \ #text(size: 8.5pt, fill: luma(80))[#boundary.description]]],
        if boundary.parent == none [–] else { fitted(boundary-name(boundary.parent)) },
        fitted(names-text(boundary.elements, element-name)),
      )).flatten(),
    )
  }
}

/// The elements except flows, with their type, boundary and properties.
#let element-table(data) = {
  let boundary-name = namer(data.boundaries)
  let nodes = data.elements.filter(element => element.kind != "flow")
  if nodes.len() == 0 {
    [The model has no elements.]
  } else {
    table(
      columns: (1.5fr, 1fr, 1fr, 1fr, 1.2fr),
      table.header[ID][Name][Type][Boundary][Properties],
      ..nodes.map(element => (
        fitted(id-text(element.id)),
        fitted[#element.name#if element.description != "" [ \ #text(size: 8.5pt, fill: luma(80))[#element.description]]],
        fitted(short-type(element.types.last())),
        if element.boundary == none [–] else { fitted(boundary-name(element.boundary)) },
        fitted(props-text(element.props)),
      )).flatten(),
    )
  }
}

/// The data flows, with the two flows of a pair next to each other.
#let flow-table(data) = {
  let flows = data.elements.filter(element => element.kind == "flow")
  if flows.len() == 0 {
    [The model has no data flows.]
  } else {
    let lookup = by-id(flows)
    let flow-name = namer(flows)
    let element-name = namer(data.elements.filter(element => element.kind != "flow"))
    let asset-name = namer(data.assets)
    // The two flows of a pair follow each other and name their counterpart.
    // Without a pair the order is by ID.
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
      columns: (1.5fr, 1fr, 1fr, auto),
      table.header[Name and ID][From][To][Crosses boundary],
      ..ordered.map(flow => {
        let summary = (
          fitted[#flow.name \ #id-text(flow.id)],
          fitted(element-name(flow.flow.source)),
          fitted(element-name(flow.flow.destination)),
          if flow.flow.crosses_boundary [yes] else [no],
        )
        let details = ([*Data:* #names-text(flow.flow.data, asset-name)],)
        if paired {
          details.push([*Paired with:* #if flow.flow.pair == none [–] else [#flow-name(flow.flow.pair)]])
        }
        let props = props-text(flow.props, empty: none)
        if props != none { details.push([*Properties:* #props]) }
        if flow.description != "" { details.push([#flow.description]) }
        with-details(summary, details)
      }).flatten(),
    )
  }
}

/// The assets, with what carries, holds or names them.
#let asset-table(data) = {
  let element-name = namer(data.elements)
  // An element that names an asset (`assets=`) uses it without carrying it.
  let named = data.elements.any(element => element.assets.len() > 0)
  if data.assets.len() == 0 {
    [The model has no assets.]
  } else {
    table(
      columns: (1.3fr, 1fr, 1.2fr, 1.2fr),
      table.header[ID][Name][#if named [Carried, held or named by] else [Carried or held by]][Properties],
      ..data.assets.map(asset => (
        fitted(id-text(asset.id)),
        fitted[#asset.name#if asset.description != "" [ \ #text(size: 8.5pt, fill: luma(80))[#asset.description]]],
        fitted(names-text(asset.elements, element-name)),
        fitted(props-text(asset.props)),
      )).flatten(),
    )
  }
}
