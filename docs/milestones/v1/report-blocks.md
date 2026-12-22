# Work package 12: building blocks for report templates

**Design, not implemented yet.** Chapter
[8.9](../../design/08_crosscutting_concepts.md#building-blocks) is the spec: the
blocks, their arguments and what they show without data. This document has the
reasons, the restructured template, the worked example and the tests.

## Goal

Everything the default report shows can be placed in a custom template with one
function call. Today a template can only call whole sections, and each one
brings its heading and a page break. A template that wants only the heat maps,
or only some of the threats, has to write them itself.

The sections of the default report are built from the blocks, so that the
package gets easier to read and its code shows how to use them (SR-RPT-05.2).
The default report doesn't change.

## Decisions

Decided by the maintainer on 2026-12-22:

1. One block for each thing the report shows, not only for the charts.
2. The work package runs before the benchmark baseline and the refactoring (work
   package 7).
3. There is no block for the threats of all elements. `threats-section` lists
   them, and `threat-table` shows one element.
4. `threat-details` takes a filter, the other blocks don't. The numbers of the
   charts come from the statistics of the core and always cover all threats.
5. Blocks draw no heading and no page break. `threat-details` is the exception,
   since it needs a heading for each threat, whose level is an argument.
6. An unknown element in `threat-table` is an error, so that a typo doesn't
   read like "no threats".
7. The package stays at version 0.1.0, since names are only added. The sections
   keep their names and arguments.

## The template package

| File | Content |
|------|---------|
| `lib.typ` | The public names: `report-style`, the palettes, the sections and the blocks |
| `sections.typ` | All sections, which hold only headings and calls of blocks, apart from the title and a few sentences |
| `blocks/*.typ` | The blocks, grouped as the section files are today |
| `style.typ`, `color.typ`, `charts.typ` | Internal helpers. They aren't exported, so they can change after 1.0 |

The ten files in `sections/` go away. The status section shows the result:

```typst
#let status-section(data, palette: color-palette) = {
  chapter[Mitigation status]
  progress(data, palette: palette)
  if data.threats.len() > 0 {
    heading(level: 2)[Threats by status]
    status-chart(data, palette: palette, legend: false)
    heading(level: 2)[Threats by treatment]
    treatment-chart(data, palette: palette, legend: false)
    heading(level: 2)[Risk before and after treatment]
    risk-chart(data, palette: palette, legend: false)
    [In every table of this section, a full bar stands for ...]
    if data.rating_scheme.matrix != none {
      heading(level: 2)[Threats in the risk matrix]
      risk-heat-maps(data, palette: palette)
    }
  }
  // Where to find the eliminated threats and the orphans.
}
```

`main.typ` of the default template still calls the ten sections. Its comments
mention the blocks.

## Speed

Typst hashes the arguments of every call of a template function, and a block
gets the data of the whole report. A probe with a small table for one element
(debug build) measured what a call costs:

| Nodes | Threats | 0 calls | 20 calls | 100 calls |
|---:|---:|---:|---:|---:|
| 100 | 100 | 0.05 s | 0.07 s | 0.13 s |
| 2,000 | 2,000 | 0.68 s | 0.97 s | 2.33 s |

That is about 16 ms for each call in the large model and less than 1 ms in the
small one. A few calls don't matter, but a loop over all elements of a large
model does. So:

- The documentation of `threat-table` says that `threats-section` is the fast
  way to list all elements.
- `threats-section` sorts the threats by element once, in a plain loop, and
  passes each element only its own to an internal function. `threat-table`
  calls the same function, so the table exists once. This also removes the
  function per element that hashes all threats today, which was noted as a step
  for the refactoring. The time for 2,000 nodes is compared before and after.

## Worked example

A status report of two pages for the locker shop: the facts, the progress, the
risk before and after treatment, and the open threats with a high risk. It
becomes `examples/templates/status-report/main.typ`.

```typst
#import "@threatweaver/default-report:0.1.0": *

#let data = json("data.json")
#show: report-style.with(data)

/// Whether a threat is open and has a high risk after treatment.
#let urgent(threat) = {
  let accepted = threat.treatment != none and threat.treatment.kind == "accept"
  let open = threat.status not in ("triaged", "verified") and not accepted
  let rating = if threat.residual == none { threat.rating } else { threat.residual }
  open and rating != none and rating.level.variant in ("HIGH", "CRITICAL")
}

= Status of #data.model.name
#scope-facts(data)
#progress(data)

== Risk before and after treatment
#risk-chart(data)
#risk-heat-maps(data)

= Open threats with a high risk
#threat-details(data, filter: urgent)
```

Expected with the assessment of the example, checked with a prototype of this
template:

- "3 of 37 threats (8 %) are settled", 2 complete, 1 closed by triage, 34 open;
- after treatment 2 threats are `MEDIUM`, 1 is `HIGH` and 1 `CRITICAL`;
- the filter selects two threats: `STRIDE.I.flow@f-order` (`HIGH`, rated) and
  `locker-berlin/door-forced@locker-berlin/lock` (`CRITICAL`, transferred but
  not verified);
- the report has two pages.

Without the assessment, no threat is rated. The heat maps are replaced by "No
threat is rated yet." and the details by "No threat matches the filter.".

## Tests

| # | Case | Expected result |
|---|------|-----------------|
| 1 | The default report for the example models, before and after each step | Identical PDF bytes (compared by hand with a build from before the step). The golden texts don't change |
| 2 | Each block alone in a template, after a heading of level 1 | Its content, no other heading and no page break. PDF/UA-1 passes |
| 3 | Each block with a model that has nothing to show | Its sentence from the table in 8.9 |
| 4 | All blocks together on the data of the locker shop | PDF/UA-1 passes, identical bytes twice |
| 5 | `threat-table` for an element with, without and with an unknown ID | The rows of that element as in `threats-section`, the sentence, and a `ReportError` that names the ID |
| 6 | `threat-details` without a filter, with one that selects some and with one that selects none | All threats, only those, and the sentence |
| 7 | `threat-details(level: 3)` below a heading of level 2 | Headings of level 3. PDF/UA-1 passes |
| 8 | A chart with and without `legend` | The sentence about the full bar, or none |
| 9 | The blocks with colors with `gray-palette` | No hue |
| 10 | `overview-diagram` with `risk-colors` and with the option of the call | As `diagram-section` today: the argument wins |
| 11 | `risk-heat-maps` for a scheme without a matrix, `rating-scheme` for the simple scheme | Their sentences |
| 12 | The worked example, with and without the assessment | The results above |
| 13 | An existing custom template that calls sections | Works without a change |
| 14 | The list of blocks in 8.9 and the names `lib.typ` exports | They are the same |

## Order of implementation

Each step is one change with its tests, and the default report stays the same in
each of them.

1. The tables: assumptions, boundaries, elements, flows, assets, controls,
   lints, eliminated threats, orphans and rules, with `scope-facts`,
   `rating-scheme` and `overview-diagram`. Their sections move to
   `sections.typ`.
2. The status: `progress`, the three charts and the heat maps.
3. The threats: `threat-table`, `threat-details` and the grouping by element,
   with the time for 2,000 nodes before and after.
4. The worked example in `examples/`, the comments in `lib.typ` and `main.typ`
   and the docs.

## Open decision

**Should a threat in the report data say whether it is open?** "Only the open
threats" is the most likely filter, and the example has to repeat a rule of the
core for it: verified and triaged threats are settled, and so are accepted ones.
A template that forgets the last part shows accepted threats as open.

- *Add `open` to `threats[]`* (recommended): a boolean from the same code that
  counts `statistics.open`. The filter becomes
  `threat => threat.open`. It costs a small change in `src/report/data.rs` and
  version 8 of the report data format.
- *Leave it out*: no change in the core, and the user guide shows the longer
  filter.
