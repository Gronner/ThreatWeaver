#import "../style.typ": *

/// The threats of each element that has any, with status and risk.
#let threats-section(data, palette: color-palette) = {
  chapter[Threats per element]
  if data.threats.len() == 0 {
    [No threats were identified.]
  } else {
    let threats = by-id(data.threats)
    let color = level-colors(data, palette)
    // The column of the risk fits its content, unless it shows a level with a
    // long name, which would leave too little for the other columns. Then the
    // names and the IDs wrap. Counting letters avoids a `context` around all
    // tables, which would lay them out twice.
    let is-long(rating) = rating != none and rating.level.variant.len() > 16
    let wrapped = (:)
    for threat in data.threats {
      if is-long(threat.rating) or is-long(threat.residual) { wrapped.insert(threat.element_id, true) }
    }
    for element in data.elements.filter(element => element.threats.len() > 0) {
      let wrap = element.id in wrapped
      heading(level: 2)[#element.name #h(0.4em) #id-text(element.id)]
      table(
        columns: if wrap { (110pt, 1fr, auto, 140pt) } else { (1.6fr, 3fr, auto, auto) },
        table.header[Rule or threat][Threat][Status][Risk],
        ..element.threats.map(threat-id => {
          let threat = threats.at(threat-id)
          (
            [#id-text(if wrap { context wrappable(threat.rule_id, 100pt) } else { threat.rule_id })#if threat.manual [ \ manual threat]],
            if threat.title == "" [–] else [#threat.title],
            [#nice(threat.status)#if threat.undecided [ (undecided)]],
            risk-text(threat, color, width: if wrap { 130pt - 2 * chip-inset }),
          )
        }).flatten(),
      )
    }
  }
}
