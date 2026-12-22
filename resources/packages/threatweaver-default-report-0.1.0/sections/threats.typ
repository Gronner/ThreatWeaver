#import "../style.typ": *

/// The threats of each element that has any, with status and risk.
#let threats-section(data, palette: color-palette) = {
  chapter[Threats per element]
  if data.threats.len() == 0 {
    [No threats were identified.]
  } else {
    let threats = by-id(data.threats)
    let color = level-colors(data, palette)
    // The column of the risk fits its content, unless a level has a long name,
    // which would leave too little for the other columns. Counting letters
    // avoids a `context` around all tables, which would lay them out twice.
    let long = data.rating_scheme.levels.any(level => level.variant.len() > 16)
    for element in data.elements.filter(element => element.threats.len() > 0) {
      let wrap = long and element.threats.any(id => threats.at(id).rating != none)
      heading(level: 2)[#element.name #h(0.4em) #id-text(element.id)]
      table(
        columns: (1.6fr, 3fr, auto, if wrap { 140pt } else { auto }),
        table.header[Rule or threat][Threat][Status][Risk],
        ..element.threats.map(threat-id => {
          let threat = threats.at(threat-id)
          (
            [#id-text(threat.rule_id)#if threat.manual [ \ manual threat]],
            if threat.title == "" [–] else [#threat.title],
            [#nice(threat.status)#if threat.undecided [ (undecided)]],
            risk-text(threat, color, width: if wrap { 130pt - 2 * chip-inset }),
          )
        }).flatten(),
      )
    }
  }
}
