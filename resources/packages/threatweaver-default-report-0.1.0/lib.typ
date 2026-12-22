// The sections of the default report. Reuse them in a custom template:
//
//   #import "@threatweaver/default-report:0.1.0": *
//   #let data = json("data.json")
//   #show: report-style.with(data)
//   #scope-section(data)
//   // ... your own sections, or any of the others ...
//
// Every section takes the data of the report (chapter 8.9 of the design
// documents) and starts with a level 1 heading. `report-style` sets the
// document title and language, the page, the fonts and the look of tables.
//
// The sections that use colors take a `palette`: `color-palette`, the default,
// `gray-palette`, or one of your own. To change a single color:
//
//   #lints-section(data, palette: (..color-palette, deny: rgb("#00594f")))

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
