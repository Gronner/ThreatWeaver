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
#import "sections/scope.typ": scope-section
#import "sections/diagram.typ": diagram-section
#import "sections/elements.typ": elements-section
#import "sections/threats.typ": threats-section
#import "sections/details.typ": details-section
#import "sections/controls.typ": controls-section
#import "sections/status.typ": status-section
#import "sections/lints.typ": lints-section
#import "sections/eliminated.typ": eliminated-section
#import "sections/rules.typ": rules-section
