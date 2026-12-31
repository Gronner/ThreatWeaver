# 8.9 Reporting

Reports are PDFs compiled by an embedded Typst compiler
([ADR-0014](../adr/0014-pdf-reports-with-embedded-typst.md)).

## Entry point

```python
analysis.report(
    path=None, *, template=None, fonts=(), creation_date=None,
    language="en", pdf_ua=True, diagram_risk_colors=False,
) -> bytes
```

- It returns the PDF as bytes and also writes it to `path` if one is given. The
  front end only passes the options to the core and writes the file. It holds no
  report logic (8.10). If writing the file fails, Python raises `OSError`.
- `template` is a directory whose entry point is `main.typ`, `fonts` are extra
  font files or directories of font files, tried before the bundled fonts.
  Both are the only parts of the file system a report reads. Without
  `template`, the report uses the template of the model's profile (8.7), and
  without that the bundled default. An explicit `template` always wins.
- `creation_date` (a `date`, today if omitted) is the date in the PDF and what
  `datetime.today()` returns in the template. The core never reads the clock,
  so the same analysis, options and date give byte-identical PDFs. Typst's
  caches are cleared after each report, so earlier reports in the process don't
  matter either.
- `language` sets the language of the document. The core checks only that it
  consists of two or three lowercase ASCII letters. The default template is in
  English whatever the code says.
- `pdf_ua` checks the PDF against PDF/UA-1 and fails if it doesn't conform. The
  default template does. A custom template that doesn't (no title, a diagram
  without alt text) needs `pdf_ua=False`.
- PDF/UA-1 doesn't allow characters that no font has. The bundled fonts have
  Latin, Greek, Cyrillic, Hebrew and Arabic letters, but no emoji and no
  Chinese, for example. One problem lists up to 20 distinct characters the
  fonts can't show and says how many more there are. A font that has them,
  given with `fonts`, solves it, unless the template sets fonts with
  `fallback: false` and doesn't name it. With `pdf_ua=False` the report shows
  a box in their place.
- `diagram_risk_colors` colors the overview diagram by risk (see
  [Colors and charts](#colors-and-charts)). It never fails: a model without
  ratings has a white diagram and a legend that says so, and one that is too
  large for the diagram has the usual notice.
- The core builds the report with the interpreter lock released. Problems come
  back as a `ReportError` that carries every message in `problems`: an unusable
  template directory or font, a malformed language code and errors from Typst.
  Typst errors include `file:line:column` when the location is available. A
  template can't panic the process.

## Data model, diagram and template

- The core builds a **report data model** from the analysis result it holds.
  It's passed to Typst as the virtual file `data.json` next to `main.typ`, and
  it is meant as the basis of the JSON export planned after v1 (SR-RPT-07), so
  it holds facts and no presentation, with one exception (the diagram below).
  The top-level lists of model objects and rules are sorted by ID. Threats,
  eliminated threats and orphans keep the order of the analysis (element ID,
  then rule ID). Factors follow the scheme, and evidence and references keep
  the user's order.
  The shape (`src/report/data.rs`, `format_version` 10):

  | Key | Content |
  |-----|---------|
  | `format_version` | Version of the data model |
  | `model`, `profile` | The model's `id`, `name` and `description`, and the profile ID or `null` |
  | `rating_scheme` | `null` or `id`, `kind` (`composed`, `cvss-3.1` or `cvss-4.0`), `scale` (risk level enum ID), `levels`, `factors`, `has_value` (whether the scheme computes a risk value), `level_is_factor` (whether the level is a factor as rated rather than computed) and `matrix` |
  | `rating_scheme.factors`, `rating_scheme.levels` | Each factor has `name`, `scale` (enum ID) and `variants`. Both `variants` and `levels` list `variant` and `weight`, lowest first |
  | `rating_scheme.matrix` | If the level is a `Matrix` step over two factors: `row` and `column` (factor names) and `cells` (level variants, rows and columns lowest first), otherwise `null` |
  | `boundaries`, `components`, `assets` | Each with `id`, `name`, `description`. Boundaries add `parent`, `depth` and their direct `elements` (no flows), components `parent` and their `elements`, `controls` and `assets` (the IDs they own), assets their `schema`, `props`, owning `component` and `elements` (the flows, stores and other elements that carry, hold or name them, each once) |
  | `elements` | `id`, `name`, `description`, `kind` (`external_entity`, `process`, `data_store`, `flow` or `other`), `types`, `schema`, `props` (all properties of the schema, `null` if unset), `component`, `boundary`, `controls`, the IDs of its named `assets`, `flow`, `store`, the IDs of its `threats`, and `highest_level`, the highest risk level of its rated threats after treatment (`null` if none is rated) |
  | `elements.flow`, `elements.store` | Both keys are present. `flow` is `null` except on flows, where it has `source`, `destination`, `data` (asset IDs), `pair` (counterpart ID or `null`) and `crosses_boundary`. `store` is `null` except on data stores, where it lists asset IDs |
  | `controls` | `id`, `name`, `description`, `kinds` (each with `enum_id` and `variant`, sorted by both), `evidence`, `component`, `state` (planned or implemented), the `elements` it is attached to and the threats it `mitigates` in analysis order |
  | `assumptions` | As in 8.10: `id`, `name`, `description`, `status`, the related `elements`, `boundaries`, `assets` and `controls`, `evidence` and the `threats` whose treatment relies on it |
  | `threats` | `id`, `rule_id`, `manual`, `element_id`, `category` (`enum_id` and `variant` or `null`), rendered `title` and `description` (plain text for manual threats), `affected_assets`, `references`, `undecided`, `status`, `controls`, `relevant_controls`, `relies_on_invalid_assumption`, `triage`, `rating`, `treatment`, `residual` and `verification` as in 8.10, plus `open` (neither complete nor closed by triage), `element_name` and `element_kind` |
  | `threats.triage` | `null` or `kind` and `justification`, plus `of` for a duplicate |
  | `threats.rating`, `threats.residual` | `null` or `factors` (each with `name`, `scale`, `variant`, `weight`, `rationale`, `changed`), `level` (`scale`, `variant`, `weight`), `value` and `vector` |
  | `threats.treatment`, `threats.verification` | Treatment: `kind`, `rationale`, `references`, `controls`, `assumptions` (IDs) and `change_reference`. Verification: `evidence`, `date` and `by`. Each is `null` if absent |
  | `threats.controls`, `threats.relevant_controls`, `threats.treatment.controls` | Control objects with `id`, `name`, `description`, `kinds`, `evidence` and `state` only |
  | `eliminated` | `id`, `rule_id`, `element_id`, `rating`, `treatment`, `residual`, `verification` and `relies_on_invalid_assumption` as in `threats`, always with a treatment |
  | `orphans` | `threat_id`, `reason`, `message` and `suggestions` |
  | `lints` | `counts` (`deny`, `warn` and `total` findings), `by_lint` (every lint of the core sorted by `id`, with `id`, `level`, `default`, `evaluated` and the number of `findings`; a lint that wasn't evaluated has none, since it is at `allow` or, for `untreated-risk-above`, its threshold doesn't fit the scheme, 8.8) and the `findings` in analysis order (`lint`, `level`, `message`, `elements`, `assets`, `assumptions`, `threats`) |
  | `statistics` | Counts of `threats`, `manual`, `complete` (verified or accepted), `closed_by_triage` (triaged), `open` (the rest), `undecided`, `eliminated` and `orphans`, plus `by_status`, `by_treatment`, `risk` and `assumptions` |
  | `statistics.by_status`, `statistics.by_treatment`, `statistics.assumptions` | Threats by status (`identified`, `triaged`, `rated`, `treated`, `verified`) and treatment (`accept`, `mitigate`, `transfer`, `eliminate`), and assumptions by status (`unvalidated`, `validated`, `invalid`) |
  | `statistics.risk` | Per level, lowest first: `variant`, `weight` and counts of rated threats before (`initial`) and after treatment (`residual`, a threat without a residual keeps its rating) |
  | `rules` | `id`, `category` (as in `threats`), `target` (type ID), unrendered `title` and `description` templates, `references` and the number of `threats` produced. Manual threats aren't rules and aren't listed here |
  | `diagram` | `status` (`drawn`, `empty` or `too_large`), counts (`elements`, `flows`), limits (`max_elements`, `max_flows`), `dot` (text or `null`), `colored_dot`, `node_labels`, `cluster_labels`, `edge_labels` and `edge_levels` (see below) |

  Any change of the shape raises `format_version`. From 1.0 on, only a major
  version removes or changes a key (8.14). The default template doesn't
  show `component`, since the ID of a control or asset starts with the path of
  its owner, or `open`. Custom templates can use them.
- The core generates the **DOT** text of the overview diagram (boundaries as
  nested clusters, element types as shapes: box for external entities, ellipse
  for processes, cylinder for data stores, hexagon for other types, flows as
  edges). The vendored **diagraph** package lays it out and renders it inside
  Typst, using Graphviz compiled to WebAssembly. No system Graphviz is needed.
  The DOT always sets `newrank=true`, since Graphviz fails to lay out flows
  between nested clusters otherwise, and the template renders with
  `fail-on: "error"`, so a failed layout fails the report instead of drawing a
  broken diagram. Boundaries without elements are left out, since Graphviz
  can't draw an empty cluster.
- The overview diagram is limited to 100 elements (everything but flows) or 200
  flows, whichever is reached first. Layout in WebAssembly is slow and runs out
  of memory for larger graphs, which are hard to read anyway. Above the limit,
  the `diagram` of the data has `status` `too_large` and no DOT, and the report
  shows a notice naming both counts
  ([ADR-0014](../adr/0014-pdf-reports-with-embedded-typst.md) has the
  measurements). A model without elements has the status `empty`. The key holds
  the counts and the limit, the DOT, and the texts for the diagram
  (`node_labels`, `cluster_labels`, `edge_labels`).
- The diagram is as wide as the text, but at most 75 % as high as the page, so
  that nothing of it is cut off and the heading and the legend stay with it.
  A small one is enlarged at most 1.5 times. The names get smaller with the
  number of elements below each other: in the default report, a hub with 12
  services has names of about 8 pt, one with 20 about 5 pt. Larger diagrams have
  to be zoomed in the PDF. In a custom template, the block `overview-diagram`
  uses the width and height of the page or container it is in. Large diagrams
  get no landscape page and no other direction of the layout, since that helps
  some graphs and harms others.
- Nodes with the same name show their ID below it. Arrow and boundary labels
  keep their names. A reference in a table adds the ID if the name alone is
  ambiguous. For example, only other nodes count for a flow endpoint, but a
  control can be attached to a node or a flow. The same goes for the controls,
  assumptions and assets in the threat details. Threat titles stay as written.
- User text (names, rendered titles and descriptions) reaches Typst only as
  JSON data, so it's never parsed as markup and needs no escaping. The DOT
  holds no other text of the user than IDs with a checked syntax: element IDs,
  and flow IDs as edge labels. The names of the clusters are generated
  (`cluster_0`, ...). The template passes the names to diagraph as
  `labels`, `clusters` and `edges` (as `text(name)`), with `math-mode: "text"`
  so they aren't evaluated as math. diagraph addresses an edge by its endpoints
  and its index among the edges between them, so `edge_labels` lists the flow
  names in the order of the edges in the DOT.
- The core knows the risk levels, but the colors belong to the palette of the
  template. So the diagram has the DOT a second time as `colored_dot`, a list of
  pieces. A piece is DOT text, or the level whose color belongs there:
  `{"fill": "HIGH"}` for an element and `{"line": "HIGH"}` for a flow. The
  template replaces the levels by colors and joins the list, and never edits
  or writes DOT. `edge_levels` has the levels of the flows in the shape and
  order of `edge_labels` (`null` if none of its threats is rated), so two flows
  between the same elements keep their own.
- The core implements Typst's file-access interface (`World`,
  `src/report/world.rs`): virtual files, bundled fonts, the bundled default
  template and the vendored packages. Report generation needs no network
  access, uses no system fonts and reads no files besides a custom template
  directory and extra fonts. A template can only read inside its directory:
  `..` is rejected, and a symbolic link that leads out of it is refused.
  The bundled fonts are Libertinus Serif, Source Sans 3 and DejaVu Sans Mono
  (7.2). There is no math font, so a template that sets math falls back to
  text fonts.
- The **default template** is a complete report and doubles as an example. Its
  entry point `resources/templates/default/main.typ` is a few lines: it imports
  the package `@threatweaver/default-report:1.0.0` (`resources/packages/`),
  reads `data.json` and calls the sections in the order below. The package has
  the styling, one function per section, and the
  [building blocks](#building-blocks) the sections are made of. Its version
  belongs to this interface, not to the library
  ([ADR-0030](../adr/0030-report-templates-from-facts-and-blocks.md)):

  | Section function | Content |
  |------------------|---------|
  | `scope-section` | Title, model, profile, rating scheme (its factors unless the level itself is rated and the scheme has no risk value, the matrix as a table with colored levels if it has one, and for CVSS the note that CVSS is owned by FIRST and used by permission), size, the number of threats (and how many of them were added manually), and the assumptions: their number by status and a table with ID, name, status, what they relate to and the threats that rely on them |
  | `diagram-section` | The system overview diagram, colored by risk on request, or the notice |
  | `elements-section` | Tables of trust boundaries, elements, flows and assets. The data a flow carries goes below its endpoints. If any flows are paired, this row also names the counterpart or shows a dash. The two flows of a pair follow each other. The asset table says "Carried, held or named by" if an element names an asset |
  | `status-section` | Mitigation status: how many threats are settled (complete or closed by triage) and how many are open, with a progress bar, counts by status and treatment and the risk before and after treatment with bars, and the risk matrix as heat maps if the scheme has one |
  | `threats-section` | The threats of each element with status and risk (level and risk value). Manual threats are marked |
  | `details-section` | Per threat: rating, treatment with the assumptions it relies on (an invalid one is marked), the affected assets, the relevant controls and then the other controls of the element, residual risk, verification and triage. Rating and residual show the level, risk value and vector when present. They list factor values and rationales and mark changed factors. If the level itself is the only factor, only its rationale follows the level. A residual without factors has no list. A manual threat says so |
  | `controls-section` | Controls with their state and where they are attached. Kinds, evidence and the threats a control mitigates go in a row below it when present |
  | `lints-section` | Lint summary: the number of findings per level, every lint with its level (one that didn't run is marked as not evaluated) and the findings, those at level `deny` first, with the IDs they concern (threats, elements, assets and assumptions) |
  | `eliminated-section` | Eliminated threats with the rationale of the treatment, the assumptions it relies on, references, rating, residual risk and verification, and the assessment entries that name no threat (orphans) |
  | `rules-section` | Rules with category, target and number of threats |

  The status comes before the threats, so that the state of the threat model is
  easy to find. The report shows 0 % only when no threat is settled and 100 %
  only when all are settled. Otherwise it shows "<1 %" or ">99 %" if rounding
  would give either endpoint.

  A flow or control and its details stay on one page if they are short. Longer
  entries can break, since Typst cuts off rows that don't fit on a page. The
  length of the text and its number of lines tell the short ones. Only the
  others are measured, and only in tables of up to 200 entries, since that lays
  out each of them twice. In larger tables they can break.

  For words wider than their column, `wrap-words` adds places to break within
  runs of graphic ASCII characters, Latin, Greek and Cyrillic letters, marks
  and decimal digits. It adds no breaks next to other characters, so long words
  in other scripts can overflow. The core uses the fonts of the report for this
  because measuring words in Typst took most of the time and memory of a large
  report ([ADR-0032](../adr/0032-wrap-long-words-with-a-native-function.md)).
  The function is internal, like everything that the package doesn't export.

  Both are fastest with the fonts, insets and spacing of `report-style`. If a
  custom template changes them, also with a rule for cells, the tables ask Typst
  for the width and style of each cell, and measure every entry in tables of up
  to 200. A rule for a single later row or a certain text isn't noticed.

  Long IDs in tables can wrap with invisible break characters. Copy a threat ID
  from the threat details instead, where the template adds no such characters.

  The tables show non-null properties, including defaults and custom properties.
  An omitted property doesn't mean false. An unset property can leave a threat
  undecided. The fonts must cover these values and the descriptions, too.
  Component descriptions are in the data but not in the default report.

  Counts in the text are correct in singular and plural ("1 finding", "2
  findings").
- Users select a custom template directory and optionally additional fonts. A
  custom `main.typ` imports the sections and blocks it wants from the same
  package, writes its own, or ignores them. A template is code that runs during
  report generation, so only templates from trusted sources should be used. A
  template that loads a crafted CSL citation style can make report generation
  hang or run out of memory (see 8.13). The default template and the
  docstring of `Analysis.report` say so.
- The PDF has bookmarks for the headings. For a chapter list on paper, add
  `#block(breakable: false)[#outline(title: [Contents], depth: 1)]` after
  `#scope-section(data)` in a custom template. This keeps the list together
  even if it needs a page of its own.
- The default template sets the document title and language and uses tables
  with header rows, headings and alt text for the diagram, so the tagged PDF
  passes PDF/UA-1 validation (SR-RPT-08). The validation is on by default.
  Typst's own validator is the check we rely on. It doesn't cover
  everything, and no external validator (veraPDF) is run, which is enough for
  the goals of v1.

## Colors and charts

- No meaning is carried by color alone (SR-RPT-08): every colored thing also has
  its name or number as text.
- The color of a risk level comes from its **rank** in the scale, since a scheme
  can have any levels: a ramp from pale yellow over orange and red to burgundy.
  It gets darker with every level, so the order survives a grayscale print and
  color blindness. The same name can have different colors in two schemes, e.g.
  the lowest of four levels and the second of five.
- Text on a colored background is black or white, whichever has the higher
  contrast, which is always at least 4.5 to 1. Typst's validator doesn't check
  contrast.
- Risk levels are colored in the threats and details sections, in the matrix of
  the scope and in the status section. The ramp is for risk only: bars that
  don't show a risk level and the levels of lint findings use a blue accent
  color.
- The status section has a progress bar (complete, closed by triage, open),
  bars in the tables by status, by treatment and of the risk before and after
  treatment, and, if the scheme has a matrix, the matrix as two heat maps with
  the number of threats per cell, before and after treatment. A full bar stands
  for all threats in every table.
- The rows and columns of the heat maps have the same order as in the scope. A
  rating without factors (an elimination) has no cell, and a line below the maps
  says how many threats that concerns, so that the numbers add up with the risk
  table. The maps are next to each other if every name fits its cell, otherwise
  one below the other. Without a rated threat, a sentence replaces the maps.
- Long names of levels, factors and their values wrap in the risk matrix, the
  heat maps, the risk table and the threats section: after an underscore or, if
  that isn't enough, anywhere. The list of levels in the scope and the threat
  details don't do that, so a single word that is longer than a line runs off
  the page there.
- The bars and heat maps are tables that contain the numbers. The progress bar
  is a figure with a text alternative.
- Sections that use colors take a `palette` argument. The package exports
  `color-palette`, the default, and `gray-palette`. A custom template passes
  another one, or changes single colors:

  ```typst
  #status-section(data, palette: gray-palette)
  #status-section(data, palette: (..color-palette, bar: rgb("#00594f")))
  ```

  The `levels` of a palette are two or more stops, which have to get darker. The
  text on them is black or white by itself.
- `Analysis.report(diagram_risk_colors=True)` colors the overview diagram; the
  default is `False`. Elements (their fill) and flows (their arrow) with a rated
  threat get the color of their highest level after treatment, their labels name
  the level, and a legend appears. Pale colors are darkened on arrows to a
  contrast of at least 3 to 1 on white, so the arrows of the lowest levels can
  look alike, and the label tells them apart. The arrows are only a little
  thicker than the black ones, since thick ones hide the arrowheads of others.
- Elements without a rated threat stay white and flows black, and the legend
  says that this means "not rated", not "safe". It also says that the color
  counts rated threats only: an element with one `MEDIUM` threat and six that
  aren't rated has the color of `MEDIUM`.
- The option reaches the template as `language` does
  (`sys.inputs.diagram-risk-colors`, a boolean). `diagram-section` and the block
  `overview-diagram` read it, also in a custom template. Their argument
  `risk-colors` (`true` or `false`) wins over the option.

## Building blocks

A block is a function that shows one part of the report. Custom templates place
it wherever they want, and the sections of the default template are built from
the same blocks.
[`examples/templates/status-report/`](../../examples/templates/status-report/main.typ)
is a complete template made of them.

```typst
= Management summary
#progress(data)
#risk-chart(data, palette: gray-palette)

= Open work
#threat-details(data, filter: threat => threat.open)
```

- Every block takes the report data as its first argument. The ones marked with
  a "P" also take a `palette`.
- A block draws no heading and no page break. The exceptions are
  `threats-by-element` with a heading for each element and `threat-details` with
  one for each threat. Their level is the argument `level`. PDF/UA-1 doesn't
  allow a report to skip a level, so the default of 2 needs a heading of level 1
  before it.
- Without data, a block shows a sentence instead of an empty table.
- A block ends its paragraph, so the text of the next one starts a new
  paragraph.
- A block says nothing about other parts of the report, since it can't know
  whether they are there. Three sentences of the default report do that (the
  tables that follow the diagram, in its text alternative and in the notice for
  a large model, and the risk table above the heat maps), so only the sections
  have them.
- The look of the tables and the fonts come from `report-style`.

| Block | | Content | Without data |
|-------|---|---------|--------------|
| `scope-facts` | | Model, report date, profile, rating scheme, size, number of threats and of assumptions | |
| `rating-scheme` | P | The factors with their values, whether ratings have a risk value, the note about CVSS, and the matrix with colored levels | If the level is a factor as it was rated and there is no value: a sentence that says so, with the levels |
| `assumption-table` | | The assumptions with status, what they relate to and the threats that rely on them | "The model has no assumptions." |
| `overview-diagram` | P | The data flow diagram with its legend. `risk-colors` works as in `diagram-section` | The sentence for a model without elements, or the notice for one that is too large |
| `boundary-table` | | The trust boundaries with their descriptions | "The model has no trust boundaries." |
| `element-table` | | The elements except flows | "The model has no elements." |
| `flow-table` | | The data flows with their properties and descriptions, pairs next to each other | "The model has no data flows." |
| `asset-table` | | The assets | "The model has no assets." |
| `progress` | P | How many threats are settled, complete, closed by triage and open, as a sentence and a bar | "No threats were identified." |
| `status-chart` | P | The threats by status, with bars | "No threats were identified." |
| `treatment-chart` | P | The threats by treatment, with bars | "No threats were identified." |
| `risk-chart` | P | The threats per risk level before and after treatment, with bars | "No threats were identified." |
| `risk-heat-maps` | P | The risk matrix before and after treatment with the number of threats per cell | "No threat is rated yet.", or "The rating scheme has no risk matrix." |
| `threats-by-element` | P | The threats of all elements that have any: a heading and a table with status and risk for each element | "No threats were identified." |
| `threat-table` | P | The same table for a single element, without a heading: `threat-table(data, "orders/api")` | "No threat was identified for this element." |
| `threat-details` | P | The details of all threats, or of those `filter` selects | "No threats were identified.", or "No threat matches the filter." |
| `control-table` | | The controls | "The model has no controls." |
| `lint-summary` | | The number of findings per level, as a sentence | "No lint finding." |
| `lint-table` | | Every lint with its level and number of findings | |
| `lint-findings` | P | The findings, those at level `deny` first | "Every lint that was evaluated found nothing." |
| `eliminated-table` | | The eliminated threats with all details of their entries. It takes no `palette`, so the levels have no color | "No threat was eliminated." |
| `orphan-table` | | The assessment entries that name no threat | "Every assessment entry names a threat." |
| `rule-table` | | The rules with the number of their threats | "The model has no rules." |

- `status-chart`, `treatment-chart` and `risk-chart` say below the table what a
  full bar stands for. `legend: false` leaves that out, e.g. to say it once for
  several charts.
- The `filter` of `threat-details` is a function. It gets a threat as it is in
  `threats` of the report data and returns whether to show it. For the most
  common filter, each threat says whether it is `open`: neither complete
  (verified or accepted) nor closed by triage, as `statistics.open` counts them.
- `threat-table` fails for an element ID the model doesn't have, and the
  `ReportError` names it. Calling it in a loop over all elements is slow for a
  large model, since Typst hashes the arguments of every call, and a block gets
  the data of the whole report. `threats-by-element` groups threats by element
  in one pass and shows them in the order of `data.elements`.
- The `filter` of `threat-details` doesn't affect the charts. The bars use the
  core's statistics. Typst counts rated threats per heat map cell from their
  factors, using the initial rating after treatment if there is no residual.
- The names in the table, the sections, `report-style` and the palettes are the
  interface of the package. Everything else in it is internal and not exported.

## Other Typst packages

A template can import the bundled packages only, since a report never downloads
anything. To use another package, e.g. lilaq for plots, copy it and every
package it imports into the template directory, and change their `@preview/...`
imports to paths in that directory (`/vendor/zero/src/zero.typ`). WebAssembly
modules inside a package work the same way. No plotting package is bundled
([ADR-0030](../adr/0030-report-templates-from-facts-and-blocks.md)).
