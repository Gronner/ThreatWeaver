// The threats as tables, per element.
#import "../style.typ": *

/// The table of the threats of one element. It only gets these threats, since
/// Typst hashes the arguments of every call. `color` is the function
/// `level-colors` returns.
#let element-threats(threats, color) = {
  // The column of the risk fits its content, unless it shows a level with a
  // long name, which would leave too little for the other columns. Then the
  // names and the IDs wrap. Counting letters avoids a `context` around the
  // table, which would lay it out twice.
  let is-long(rating) = rating != none and rating.level.variant.len() > 16
  let wrap = threats.any(threat => is-long(threat.rating) or is-long(threat.residual))
  table(
    columns: if wrap { (110pt, 1fr, auto, 140pt) } else { (1.6fr, 3fr, auto, auto) },
    table.header[Rule or threat][Threat][Status][Risk],
    ..threats.map(threat => (
      [#id-text(if wrap { context wrappable(threat.rule_id, 100pt) } else { threat.rule_id })#if threat.manual [ \ manual threat]],
      if threat.title == "" [–] else [#threat.title],
      [#nice(threat.status)#if threat.undecided [ (undecided)]],
      risk-text(threat, color, width: if wrap { 130pt - 2 * chip-inset }),
    )).flatten(),
  )
}

/// The threats of all elements that have any: a heading of this `level` and a
/// table with status and risk for each element.
#let threats-by-element(data, palette: color-palette, level: 2) = {
  if data.threats.len() == 0 {
    [No threats were identified.]
  } else {
    let color = level-colors(data, palette)
    // Sorted once, in a plain loop. A function per element that looks for its
    // threats would hash all threats each time.
    let by-element = (:)
    for threat in data.threats {
      if threat.element_id not in by-element { by-element.insert(threat.element_id, ()) }
      by-element.at(threat.element_id).push(threat)
    }
    for element in data.elements {
      if element.id in by-element {
        heading(level: level)[#element.name #h(0.4em) #id-text(element.id)]
        element-threats(by-element.at(element.id), color)
      }
    }
  }
}

/// The table of a single element: `threat-table(data, "orders/api")`. An ID the
/// model doesn't have is an error. For the tables of all elements, use
/// `threats-by-element`: each call of this function takes time that grows with
/// the size of the model.
#let threat-table(data, element-id, palette: color-palette) = {
  assert(
    data.elements.any(element => element.id == element-id),
    message: "threat-table: the model has no element '" + str(element-id) + "'",
  )
  let threats = data.threats.filter(threat => threat.element_id == element-id)
  if threats.len() == 0 {
    [No threat was identified for this element.]
  } else {
    element-threats(threats, level-colors(data, palette))
  }
}
