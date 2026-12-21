#import "../style.typ": *

/// The controls of the model, where they are attached and what they mitigate.
#let controls-section(data) = {
  chapter[Controls]
  if data.controls.len() == 0 {
    [The model has no controls.]
  } else {
    let lookup = by-id(data.elements)
    // The columns for kinds and evidence are there if a control has any.
    let kinds = data.controls.any(control => control.kinds.len() > 0)
    let evidence = data.controls.any(control => control.evidence.len() > 0)
    table(
      columns: (auto, 1fr, ..if kinds { (auto,) } else { () }, ..if evidence { (1fr,) } else { () }, auto, 1fr, 1.4fr),
      table.header(..([ID], [Name], ..if kinds { ([Kinds],) } else { () }, ..if evidence { ([Evidence],) } else { () }, [State], [Attached to], [Mitigates])),
      ..data.controls.map(control => (
        id-text(control.id),
        [#control.name#if control.description != "" [ \ #text(size: 8.5pt, fill: luma(80))[#control.description]]],
        ..if kinds { (if control.kinds.len() == 0 [–] else [#control.kinds.map(kind => nice(kind.variant)).join[, ]],) } else { () },
        ..if evidence { (if control.evidence.len() == 0 [–] else [#control.evidence.join[, ]],) } else { () },
        nice(control.state),
        if control.elements.len() == 0 [–] else [#control.elements.map(id => name-of(lookup, id)).join[, ]],
        if control.mitigates.len() == 0 [–] else [#control.mitigates.map(id-text).join[, ]],
      )).flatten(),
    )
  }
}
