// The default report as functions: sections and blocks. Reuse them in a custom
// template:
//
//   #import "@threatweaver/default-report:0.1.0": *
//   #let data = json("data.json")
//   #show: report-style.with(data)
//   #scope-section(data)
//
//   = Open work
//   #progress(data)
//
//   #threat-details(data, filter: threat => threat.open)
//
// All of them take the data of the report (chapter 8.9 of the design documents,
// which also describes every block). `report-style` sets the document title and
// language, the page, the fonts and the look of tables.
//
// - A section is a chapter of the default report. It starts with a heading of
//   level 1. The sections are built from the blocks, see `sections.typ`.
// - A block is one part of the report, such as a table or a chart. It draws no
//   heading and no page break, so it can go anywhere. Leave a blank line between
//   two blocks, or their texts run into one paragraph. `threats-by-element` and
//   `threat-details` have a heading for each element or threat. Its level is the
//   argument `level`, 2 by default.
//
// The functions that use colors take a `palette`: `color-palette`, the default,
// `gray-palette`, or one of your own. To change a single color:
//
//   #lints-section(data, palette: (..color-palette, deny: rgb("#00594f")))
//
// Only the names below are for templates. Everything else in the package is
// internal and can change.

#import "color.typ": color-palette, gray-palette
#import "style.typ": report-style

#import "sections.typ": scope-section, diagram-section, elements-section, status-section, threats-section, details-section, controls-section, lints-section, eliminated-section, rules-section

#import "blocks/scope.typ": scope-facts, rating-scheme, assumption-table
#import "blocks/diagram.typ": overview-diagram
#import "blocks/elements.typ": boundary-table, element-table, flow-table, asset-table
#import "blocks/status.typ": progress, status-chart, treatment-chart, risk-chart, risk-heat-maps
#import "blocks/threats.typ": threats-by-element, threat-table
#import "blocks/details.typ": threat-details
#import "blocks/controls.typ": control-table
#import "blocks/lints.typ": lint-summary, lint-table, lint-findings
#import "blocks/eliminated.typ": eliminated-table, orphan-table
#import "blocks/rules.typ": rule-table
