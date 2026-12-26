# Build a status report

For a review meeting, show the scope, progress and change in risk on one page.
A report template is executable Typst code. Only use templates and packages you
trust. They can exhaust memory or hang the process. See the
[security policy](repo:SECURITY.md).

Create a directory called `status`. Save this as `status/main.typ`.

```typst
#import "@threatweaver/default-report:1.0.0": *

#let data = json("data.json")
#show: report-style.with(data)

= Status of #data.model.name
#scope-facts(data)
#progress(data)

== Risk before and after treatment
#risk-chart(data)
```

The import loads the bundled report package. ThreatWeaver supplies `data.json`
when it renders the report. You don't need to create it. The show rule applies
the report styles. You supply headings and page breaks.

Save this as `summary.py` next to `quickstart.py` and run `python summary.py`.
Pass the directory, not the file.

```python
from quickstart import result

result.report("status.pdf", template="status")
```

Open `status.pdf`. Compare the high risk counts. The lookup moved to low.
The risk of reuse stayed high.

![Two high risks become one low and one high after treatment.](risk.png)

The [full status template](repo:examples/templates/status-report/main.typ)
adds heat maps and filters threat details to open high and critical risks.
Its filter uses the level names of the example scheme.

## Choose blocks

Pass `data` first. Use these blocks to build a report without copying the
default layout. To take over a whole chapter with its heading, call its section
instead, e.g. `#lints-section(data)`.

| Content | Blocks |
|---------|--------|
| Scope and assumptions | `scope-facts`, `assumption-table` |
| Architecture | `overview-diagram`, `boundary-table`, `element-table`, `flow-table`, `asset-table` |
| Decisions | `progress`, `status-chart`, `treatment-chart` |
| Risk | `rating-scheme`, `risk-chart`, `risk-heat-maps` (for a matrix) |
| Threats | `threats-by-element`, `threat-table` (also pass an element ID), `threat-details` |
| Supporting information | `control-table`, `rule-table` |
| Checks | `lint-summary`, `lint-table`, `lint-findings` |
| Entries without a current threat | `eliminated-table`, `orphan-table` |

`threats-by-element` and `threat-details` add headings at level two by default.
Put them under a level one heading or adjust `level` to avoid skipping a level.
A `filter` on `threat-details` selects entries for that block only. Charts
still cover the whole model.

## Other Typst packages

The compiler doesn't fetch packages. For a plotting package, check its license
and those of its dependencies before copying or sharing them. Keep required
notices. Copy the package, its assets and every package it imports into a
subdirectory such as `status/vendor`. Change every `@preview/...` import,
including those inside dependencies, to a local path to the entry file.
For example, `/vendor/plot/lib.typ` starts at the template directory, not your
system root. Keep the bundled report import as it is.

Next: [Give the API a property](properties.md).
