// What the model is, how it is rated and what it assumes.
#import "../style.typ": *
#import "../charts.typ": level-matrix

/// The model, the report date, the profile, the rating scheme, the size and the
/// number of threats and assumptions, as a list.
#let scope-facts(data) = {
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
}

/// The factors of the rating scheme with their values, whether ratings have a
/// risk value, and the matrix with colored levels, if it has one. If the only
/// factor is the level itself, a sentence says so.
#let rating-scheme(data, palette: color-palette) = {
  let scheme = data.rating_scheme
  if scheme.factors.len() == 1 and scheme.factors.first().scale == scheme.scale and not scheme.has_value {
    [A rating of this scheme is the risk level itself: #scheme.levels.map(level => level.variant).join(", ").]
  } else {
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
    if scheme.matrix != none { level-matrix(scheme, level-colors(data, palette)) }
  }
}

/// An assumption's status. An invalid one stands out.
#let assumption-status(status) = if status == "invalid" { strong(status) } else { status }

/// The IDs an assumption relates to: elements, boundaries, data assets and
/// controls.
#let related-ids(assumption) = {
  let ids = (..assumption.elements, ..assumption.boundaries, ..assumption.assets, ..assumption.controls)
  if ids.len() == 0 [–] else [#ids.map(id-text).join[, ]]
}

/// The assumptions with their status, what they relate to and the threats that
/// rely on them.
#let assumption-table(data) = {
  if data.assumptions.len() == 0 {
    [The model has no assumptions.]
  } else {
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
