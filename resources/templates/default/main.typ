// The default report template of ThreatWeaver. It is a complete report and
// an example: copy this directory, change it and pass it as `template=` to
// `Analysis.report`. The entry point of a template is always `main.typ`.
//
// A template is code that runs while the report is generated. Only use
// templates from trusted sources. In particular, a template that loads a
// crafted CSL citation style (`bibliography(style: ...)` or `cite(style: ...)`)
// can make report generation hang or run out of memory.
//
// The data of the report is the file `data.json` (chapter 8.9 of the design
// documents). Everything in it that came from the model, such as names,
// descriptions and rendered rule titles, is user text. Insert it as text
// (`#value`, `text(value)`, `raw(value)`) and never evaluate it: no `eval`, and
// no building of markup or code from it.
//
// The sections live in the package below. Replace a section by your own, drop
// it by deleting its line, or write a new one.
//
// For your own sections, the package also has a block for each part of the
// report, e.g. each table and chart. A block draws no heading and no page break:
//
//   = Open work
//   #progress(data)
//
//   #threat-details(data, filter: threat => threat.open)
//
// The file `lib.typ` of the package lists the blocks. A complete example is
// `examples/templates/status-report/` in the repository of ThreatWeaver.
//
// The sections with colors take a `palette`. For a report without hues, pass
// `palette: gray-palette` to the sections scope, threats, details, status and
// lints, and to the diagram, which is colored by risk only if the caller asks
// for it or with `#diagram-section(data, risk-colors: true)`.

#import "@threatweaver/default-report:0.1.0": *

#let data = json("data.json")

#show: report-style.with(data)

#scope-section(data)
#diagram-section(data)
#elements-section(data)
#status-section(data)
#threats-section(data)
#details-section(data)
#controls-section(data)
#lints-section(data)
#eliminated-section(data)
#rules-section(data)
