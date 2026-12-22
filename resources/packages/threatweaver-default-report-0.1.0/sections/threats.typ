#import "../style.typ": *

/// The threats of each element that has any, with status and risk.
#let threats-section(data, palette: color-palette) = {
  chapter[Threats per element]
  if data.threats.len() == 0 {
    [No threats were identified.]
  } else {
    let threats = by-id(data.threats)
    let color = level-colors(data, palette)
    for element in data.elements.filter(element => element.threats.len() > 0) {
      heading(level: 2)[#element.name #h(0.4em) #id-text(element.id)]
      table(
        columns: (1.6fr, 3fr, auto, auto),
        table.header[Rule or threat][Threat][Status][Risk],
        ..element.threats.map(threat-id => {
          let threat = threats.at(threat-id)
          (
            [#id-text(threat.rule_id)#if threat.manual [ \ manual threat]],
            if threat.title == "" [–] else [#threat.title],
            [#nice(threat.status)#if threat.undecided [ (undecided)]],
            risk-text(threat, color),
          )
        }).flatten(),
      )
    }
  }
}
