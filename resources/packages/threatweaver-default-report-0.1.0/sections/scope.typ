#import "../style.typ": *

/// The title, what the model is and how large it is.
///
/// Assumptions (SR-ASM) aren't part of the model yet, so there is no
/// assumptions list. The lint summary has no data either.
#let scope-section(data) = {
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
    terms.item[Threats][#count(counts.threats, "threat", "threats") identified by #count(data.rules.len(), "rule", "rules")#if counts.undecided > 0 [, #counts.undecided of them only because a value is missing]],
  )
}
