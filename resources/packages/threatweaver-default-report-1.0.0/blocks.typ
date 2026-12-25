// The blocks as templates get them: each ends with a paragraph break, so that
// whatever follows doesn't continue its last paragraph. The sections use the
// functions in `blocks/` without it, since the status section continues a
// paragraph on purpose.
#import "blocks/scope.typ"
#import "blocks/diagram.typ"
#import "blocks/elements.typ"
#import "blocks/status.typ"
#import "blocks/threats.typ"
#import "blocks/details.typ"
#import "blocks/controls.typ"
#import "blocks/lints.typ"
#import "blocks/eliminated.typ"
#import "blocks/rules.typ"

/// The block with a paragraph break at the end.
#let closed(block) = (..arguments) => {
  block(..arguments)
  parbreak()
}

#let scope-facts = closed(scope.scope-facts)
#let rating-scheme = closed(scope.rating-scheme)
#let assumption-table = closed(scope.assumption-table)
#let overview-diagram = closed(diagram.overview-diagram)
#let boundary-table = closed(elements.boundary-table)
#let element-table = closed(elements.element-table)
#let flow-table = closed(elements.flow-table)
#let asset-table = closed(elements.asset-table)
#let progress = closed(status.progress)
#let status-chart = closed(status.status-chart)
#let treatment-chart = closed(status.treatment-chart)
#let risk-chart = closed(status.risk-chart)
#let risk-heat-maps = closed(status.risk-heat-maps)
#let threats-by-element = closed(threats.threats-by-element)
#let threat-table = closed(threats.threat-table)
#let threat-details = closed(details.threat-details)
#let control-table = closed(controls.control-table)
#let lint-summary = closed(lints.lint-summary)
#let lint-table = closed(lints.lint-table)
#let lint-findings = closed(lints.lint-findings)
#let eliminated-table = closed(eliminated.eliminated-table)
#let orphan-table = closed(eliminated.orphan-table)
#let rule-table = closed(rules.rule-table)
