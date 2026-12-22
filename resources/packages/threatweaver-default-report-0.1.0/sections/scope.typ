#import "../style.typ": *

/// An assumption's status. An invalid one stands out.
#let assumption-status(status) = if status == "invalid" { strong(status) } else { status }

/// The IDs an assumption relates to: elements, boundaries, data assets and
/// controls.
#let related-ids(assumption) = {
  let ids = (..assumption.elements, ..assumption.boundaries, ..assumption.assets, ..assumption.controls)
  if ids.len() == 0 [–] else [#ids.map(id-text).join[, ]]
}

/// The factors of the rating scheme, its risk value and its matrix, if it has
/// one. A scheme with a single factor and no value is the level alone, which
/// the scope names already.
#let scheme-details(scheme, color) = {
  if scheme.factors.len() > 1 or scheme.has_value {
    heading(level: 2)[Rating scheme]
    table(
      columns: (auto, 1fr),
      table.header[Factor][Values, lowest first],
      ..scheme.factors.map(factor => (
        nice(factor.name),
        factor.variants.map(variant => variant.variant).join[, ],
      )).flatten(),
    )
    if scheme.has_value [Ratings of this scheme have a risk value.]
    if scheme.kind.starts-with("cvss") [CVSS is owned by FIRST.Org, Inc. (FIRST) and used by permission.]
    if scheme.matrix != none {
      let matrix = scheme.matrix
      let columns = scheme.factors.find(factor => factor.name == matrix.column).variants
      let rows = scheme.factors.find(factor => factor.name == matrix.row).variants
      table(
        columns: (auto, ..columns.map(_ => 1fr)),
        table.header([#nice(matrix.row) \ #nice(matrix.column)], ..columns.map(column => [#column.variant])),
        ..rows.zip(matrix.cells).map(((row, cells)) => (
          [#row.variant],
          ..cells.map(level => table.cell(fill: color(level), text(fill: ink(color(level)), level))),
        )).flatten(),
      )
    }
  }
}

/// The title, what the model is and how large it is, and the assumptions it
/// relies on.
#let scope-section(data, palette: color-palette) = {
  title(data.model.name)
  v(-0.5em)
  text(size: 13pt)[Threat model report]
  v(1em)

  heading(level: 1)[Scope]
  if data.model.description != "" [#data.model.description]

  let scheme = data.rating_scheme
  let counts = data.statistics
  let boundary-count = data.boundaries.len()
  let elements = data.diagram.elements
  let flows = data.diagram.flows
  terms(
    terms.item[Model][#id-text(data.model.id)],
    terms.item[Report date][#datetime.today().display("[year]-[month]-[day]")],
    terms.item[Profile][#if data.profile == none [–] else [#id-text(data.profile)]],
    terms.item[Rating scheme][#if scheme == none [none] else [#id-text(scheme.id), levels #scheme.levels.map(level => level.variant).join(", ")]],
    terms.item[Size][#count(elements, "element", "elements"), #count(flows, "flow", "flows"), #count(boundary-count, "trust boundary", "trust boundaries"), #count(data.assets.len(), "data asset", "data assets"), #count(data.controls.len(), "control", "controls")],
    terms.item[Threats][#count(counts.threats, "threat", "threats")#if counts.manual > 0 [: #(counts.threats - counts.manual) identified by #count(data.rules.len(), "rule", "rules"), #counts.manual added manually] else [ identified by #count(data.rules.len(), "rule", "rules")]#if counts.undecided > 0 [, #counts.undecided of them only because a value is missing]],
    terms.item[Assumptions][#if data.assumptions.len() == 0 [none] else [#count(data.assumptions.len(), "assumption", "assumptions"): #counts.assumptions.unvalidated unvalidated, #counts.assumptions.validated validated, #counts.assumptions.invalid invalid]],
  )

  if scheme != none { scheme-details(scheme, level-colors(data, palette)) }

  if data.assumptions.len() > 0 {
    heading(level: 2)[Assumptions]
    table(
      columns: (auto, 2fr, auto, 1.2fr, 1.4fr),
      table.header[ID][Assumption][Status][Relates to][Relied on by],
      ..data.assumptions.map(assumption => (
        id-text(assumption.id),
        [
          #assumption.name
          #if assumption.description != "" [ \ #assumption.description]
          #if assumption.evidence.len() > 0 [ \ Evidence: #assumption.evidence.join[, ]]
        ],
        assumption-status(assumption.status),
        related-ids(assumption),
        if assumption.threats.len() == 0 [–] else [#assumption.threats.map(id-text).join[, ]],
      )).flatten(),
    )
  }
}
