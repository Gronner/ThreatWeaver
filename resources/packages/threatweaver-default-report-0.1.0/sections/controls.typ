#import "../style.typ": *

/// The controls of the model, where they are attached and what they mitigate.
#let controls-section(data) = {
  chapter[Controls]
  if data.controls.len() == 0 {
    [The model has no controls.]
  } else {
    let lookup = by-id(data.elements)
    table(
      columns: (auto, 1fr, auto, 1fr, 1.4fr),
      table.header[ID][Name][State][Attached to][Mitigates],
      ..data.controls.map(control => (
        id-text(control.id),
        [#control.name#if control.description != "" [ \ #text(size: 8.5pt, fill: luma(80))[#control.description]]],
        nice(control.state),
        if control.elements.len() == 0 [–] else [#control.elements.map(id => name-of(lookup, id)).join[, ]],
        if control.mitigates.len() == 0 [–] else [#control.mitigates.map(id-text).join[, ]],
      )).flatten(),
    )
  }
}
