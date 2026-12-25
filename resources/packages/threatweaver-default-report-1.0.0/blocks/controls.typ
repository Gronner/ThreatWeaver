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
      ([ID], [Name], [State], [Attached to]),
      data.controls.map(control => {
        let summary = (
          fit-id(control.id),
          fit-item(control),
          fit(nice(control.state)),
          fit-names(control.elements.map(element-name)),
        )
        let plain(item, wrap) = wrap(item)
        let parts = (
          ([Kinds], control.kinds.map(kind => nice(kind.variant)), plain),
          ([Evidence], control.evidence, plain),
          ([Mitigates], control.mitigates, wrapped-id),
        ).filter(((_, items, _)) => items.len() > 0)
        let words = "Kinds: Evidence: Mitigates: " + parts.map(((_, items, _)) => items.join(", ")).join("; ")
        let body(wrap) = parts.map(((title, items, show-item)) => [*#title:* #items.map(item => show-item(item, wrap)).join[, ]]).join[; ]
        (summary, if parts.len() > 0 { fit(words, body: body) })
      }),
    )
  }
}
