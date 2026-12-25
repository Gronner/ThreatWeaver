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

/// The cell for properties. `repr` writes the same words, with quotes at most.
#let fit-props(props) = fit(repr(props), body: props-text(props))

/// The trust boundaries, what they are inside of and their elements.
#let boundary-table(data) = {
  let element-name = namer(data.elements.filter(element => element.kind != "flow"))
  let boundary-name = namer(data.boundaries)
  if data.boundaries.len() == 0 {
    [The model has no trust boundaries.]
  } else {
    fitted-table(
      (1.3fr, 1fr, 1fr, 2fr),
      ([ID], [Name], [Inside], [Elements]),
      data.boundaries.map(boundary => (
        fit-id(boundary.id),
        fit-item(boundary),
        if boundary.parent == none [–] else { fit(boundary-name(boundary.parent)) },
        fit-names(boundary.elements.map(element-name)),
      )),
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
    fitted-table(
      (1.5fr, 1fr, 1fr, 1fr, 1.2fr),
      ([ID], [Name], [Type], [Boundary], [Properties]),
      nodes.map(element => (
        fit-id(element.id),
        fit-item(element),
        fit(short-type(element.types.last())),
        if element.boundary == none [–] else { fit(boundary-name(element.boundary)) },
        fit-props(element.props),
      )),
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
    detail-table(
      (1.5fr, 1fr, 1fr, auto),
      ([Name and ID], [From], [To], [Crosses boundary]),
      ordered.map(flow => {
        let summary = (
          fit(flow.name + "\n" + flow.id, body: [#flow.name \ #id-text(flow.id)]),
          fit(element-name(flow.flow.source)),
          fit(element-name(flow.flow.destination)),
          if flow.flow.crosses_boundary [yes] else [no],
        )
        let assets = if flow.flow.data.len() == 0 { "–" } else { flow.flow.data.map(asset-name).join(", ") }
        let words = "Data: " + assets
        let details = ([*Data:* #assets],)
        if paired {
          let other = if flow.flow.pair == none { "–" } else { flow-name(flow.flow.pair) }
          words += "; Paired with: " + other
          details.push([*Paired with:* #other])
        }
        let props = props-text(flow.props, empty: none)
        if props != none {
          words += "; Properties: " + repr(flow.props)
          details.push([*Properties:* #props])
        }
        let body = [#details.join[; ]#if flow.description != "" [ \ #text(size: 8.5pt, fill: luma(80))[#flow.description]]]
        (summary, fit(words + "\n" + flow.description, body: body))
      }),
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
    fitted-table(
      (1.3fr, 1fr, 1.2fr, 1.2fr),
      ([ID], [Name], if named [Carried, held or named by] else [Carried or held by], [Properties]),
      data.assets.map(asset => (
        fit-id(asset.id),
        fit-item(asset),
        fit-names(asset.elements.map(element-name)),
        fit-props(asset.props),
      )),
    )
  }
}
