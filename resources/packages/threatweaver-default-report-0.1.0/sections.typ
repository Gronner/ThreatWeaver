// The sections of the default report: headings, a few sentences and the blocks
// (`blocks/`). Each starts with a heading of level 1, and all but the first
// start on a new page.
#import "style.typ": *
#import "blocks/scope.typ": *
#import "blocks/diagram.typ": *
#import "blocks/elements.typ": *
#import "blocks/controls.typ": *
#import "blocks/lints.typ": *
#import "blocks/eliminated.typ": *
#import "blocks/rules.typ": *

/// The title, what the model is and how large it is, and the assumptions it
/// relies on.
#let scope-section(data, palette: color-palette) = {
  title(data.model.name)
  v(-0.5em)
  text(size: 13pt)[Threat model report]
  v(1em)

  heading(level: 1)[Scope]
  if data.model.description != "" [#data.model.description]
  scope-facts(data)

  // The facts name the levels, which is all there is to a simple scheme.
  let scheme = data.rating_scheme
  if scheme.factors.len() > 1 or scheme.has_value {
    heading(level: 2)[Rating scheme]
    rating-scheme(data, palette: palette)
  }
  if data.assumptions.len() > 0 {
    heading(level: 2)[Assumptions]
    assumption-table(data)
  }
}

/// The data flow diagram. `risk-colors` colors it by risk, see
/// `overview-diagram`.
#let diagram-section(data, palette: color-palette, risk-colors: auto) = {
  chapter[System overview]
  // The block `overview-diagram`, which also says that the tables follow.
  draw-overview(data, palette, risk-colors, true)
}

/// Trust boundaries, elements, flows and data assets.
#let elements-section(data) = {
  chapter[Elements and assets]
  heading(level: 2)[Trust boundaries]
  boundary-table(data)
  heading(level: 2)[Elements]
  element-table(data)
  heading(level: 2)[Data flows]
  flow-table(data)
  heading(level: 2)[Data assets]
  asset-table(data)
}

/// The controls of the model.
#let controls-section(data) = {
  chapter[Controls]
  control-table(data)
}

/// The lint summary: how many findings there are per level and lint, and the
/// findings with the IDs they concern.
#let lints-section(data, palette: color-palette) = {
  chapter[Lint summary]
  lint-summary(data)
  heading(level: 2)[Lints]
  lint-table(data)
  heading(level: 2)[Findings]
  lint-findings(data, palette: palette)
}

/// Eliminated threats and assessment entries that name no threat.
#let eliminated-section(data) = {
  chapter[Eliminated threats]
  heading(level: 2)[Eliminated]
  eliminated-table(data)
  heading(level: 2)[Assessment entries without a threat]
  orphan-table(data)
}

/// The rules of the profile and how many threats each produced.
#let rules-section(data) = {
  chapter[Rules used]
  rule-table(data)
}
