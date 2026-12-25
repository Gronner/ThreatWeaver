// The controls of the model.
#import "../style.typ": *

/// The controls, where they are attached and what they mitigate.
#let control-table(data) = {
  if data.controls.len() == 0 {
    [The model has no controls.]
  } else {
    let element-name = namer(data.elements)
    detail-table(
      (1.65fr, 1.6fr, 0.9fr, 1.5fr),
      table.header[ID][Name][State][Attached to],
      data.controls.map(control => {
        let summary = (
          fitted(id-text(control.id)),
          fitted[#control.name#if control.description != "" [ \ #text(size: 8.5pt, fill: luma(80))[#control.description]]],
          nice(control.state),
          if control.elements.len() == 0 [–] else { fitted(control.elements.map(element-name).join[, ]) },
        )
        let details = ()
        if control.kinds.len() > 0 {
          details.push([*Kinds:* #control.kinds.map(kind => nice(kind.variant)).join[, ]])
        }
        if control.evidence.len() > 0 {
          details.push([*Evidence:* #control.evidence.join[, ]])
        }
        if control.mitigates.len() > 0 {
          details.push([*Mitigates:* #control.mitigates.map(id-text).join[, ]])
        }
        (summary, if details.len() > 0 { details.join[; ] })
      }),
    )
  }
}
