// The default report as functions: sections and blocks. Reuse them in a custom
// template:
//
//   #import "@threatweaver/default-report:1.0.0": *
//   #let data = json("data.json")
//   #show: report-style.with(data)
//   #scope-section(data)
//
//   = Open work
//   #progress(data)
//   #threat-details(data, filter: threat => threat.open)
//
// All of them take the data of the report (chapter 8.9 of the design documents,
// which also describes every block). `report-style` sets the document title and
// language, the page, the fonts and the look of tables.
//
// - A section is a chapter of the default report. It starts with a heading of
//   level 1. The sections are built from the blocks, see `sections.typ`.
// - A block is one part of the report, such as a table or a chart. It draws no
//   heading and no page break, so it can go anywhere. It ends its paragraph.
//   `threats-by-element` and `threat-details` have a heading for each element or
//   threat. Its level is the argument `level`, 2 by default.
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

#import "blocks.typ": scope-facts, rating-scheme, assumption-table, overview-diagram, boundary-table, element-table, flow-table, asset-table, progress, status-chart, treatment-chart, risk-chart, risk-heat-maps, threats-by-element, threat-table, threat-details, control-table, lint-summary, lint-table, lint-findings, eliminated-table, orphan-table, rule-table
