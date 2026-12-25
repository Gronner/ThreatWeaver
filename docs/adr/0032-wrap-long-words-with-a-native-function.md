# 32. Wrap long words with a native function

Date: 2026-12-25

## Status

Accepted

## Context

IDs and names can be longer than a column of a report table, and Typst doesn't
break them by itself. So the template has to add invisible places to wrap
(zero-width spaces), but only to words that are too wide: Typst uses such a
place whenever it helps to fill a line, and it can survive copying from the PDF.

Whether a word is too wide depends on the width of the column and on the font.
In Typst that takes a `layout`, a show rule and a `measure` for each cell, and
Typst keeps their results until the report is done. The tables of flows and
controls also laid out every entry a second time to keep it on one page. For 500
services (2,000 elements and 3,000 flows), the two raised the time of a report
from about 8 s to 37 s and its peak memory from 1.9 to 10.1 GiB.

[ADR-0030](0030-report-templates-from-facts-and-blocks.md) says that the core
gives facts and the template draws them. The core doesn't know the columns.

## Decision

**The template decides the width, the core breaks the words.** We will give the
template a function written in Rust, `wrap-words` (`src/report/wrap.rs`). The
tables of the default package pass every text of the user through it, with the
width, font and size of its place. The function adds up the widths of the
letters from the fonts of the report. It changes only words that are too wide.

**A table works out the widths of its columns only if its style is the one of
`report-style`.** It compares the settings and measures a small sample table,
which shows most rules of a custom template for tables and cells. With another
style, and in tables of up to ten rows, each cell asks Typst for its width and
style with a `layout` of its own. That is always right, but for 500 services it
took about a third more time and half more memory when every cell did it.

- It is a function of the default package and not part of its interface. It is
  in `sys.inputs`, since that needs no change to Typst's standard library.
- The heat maps and the matrix of the scope use it as well, so there is only one
  algorithm. They have few names and columns that are just as wide as these, so
  Typst measures them first.
- It is registered by hand. Typst's `#[func]` macro would need `typst-library`
  as a direct dependency.

**The length of its text tells whether an entry is short enough to stay on one
page**, if the style is the one of `report-style`. Only the longer ones are
measured, and only in tables of up to 200 entries. In larger tables they can
break.

## Measurements

Medians of the time of `Analysis.report()` and of the peak memory, each report
in a new process (five runs, three for 500 services and for long words). They
ran on the [reference
machine](../design/10_quality_requirements.md#measuring-p1) with the models of
`benchmarks/workload.py`. For "long words", the IDs and names of services and
clients have words of 30 letters and more.

| Services | Measured in Typst | Large tables not measured | Columns searched first | Native function |
|----------|-------------------|---------------------------|------------------------|-----------------|
| 25 | 1.87 s, 605 MiB | 1.88 s, 620 MiB | 0.95 s, 197 MiB | 0.96 s, 202 MiB |
| 100 | 7.32 s, 2,178 MiB | 4.04 s, 1,276 MiB | 1.61 s, 442 MiB | 1.65 s, 462 MiB |
| 500 | 36.93 s, 10,351 MiB | 20.48 s, 5,781 MiB | 8.12 s, 1,913 MiB | 8.41 s, 2,081 MiB |
| 100, long words | 11.02 s, 2,423 MiB | 6.29 s, 1,420 MiB | 7.49 s, 1,113 MiB | 2.72 s, 510 MiB |

The last column was measured after the others, on the same day.

The first column is revision `1411002d`, the second `eea3d514`, which skipped
the second layout of the entries in tables of more than 200. Before the tables
wrapped long words (`56ab0ab8`), the same models took 0.90, 1.18 and 5.87 s,
with fewer contents in the report.

## Alternatives considered

- **Search the columns first, in Typst.** The template joins the text of a
  column and looks for a word that could be too wide, with a regular expression
  and an upper limit for the width of the letters. Only the cells with such a
  word are measured as before. This needs no Rust and is as fast for usual
  models, with byte-identical PDFs. It was implemented first and is what we
  would go back to if Typst no longer allowed a function of our own. Against it:
  - It doesn't help where words are long, and was even slower there than
    measuring every cell.
  - The limit holds only for the bundled fonts, so a template with another font,
    letter spacing or inset falls back to measuring everything.
  - Every cell has its text twice, once to show and once to search. A word that
    is missing in the second one can leave its column unnoticed.
- **Skip only the measurement of words that surely fit.** A small change, but
  the layout and the show rule per cell remain. It saved about a third of the
  time for 500 services.
- **Add the places to wrap to the report data.** The core would have to add them
  to every long word, since it doesn't know the columns. Words would break in
  the middle where they fit on the next line, and the places would also reach
  headings, the diagram and custom templates. Not tried.
- **Put the length of the longest word into the report data.** The template
  would still need the widths of the letters and would have to handle the names
  it puts together itself. The data would get fields that only the layout needs.
  Not tried.
- **Don't wrap.** Long IDs run into the next column.

## Consequences

- The time and memory of a report grow with its content again, also for models
  with long IDs.
- Tables of a custom template with other fonts, sizes, insets, gutters or rules
  for cells wrap correctly, too, but take longer. The exception is a rule that
  only a later row or a certain text gets, e.g. `show table.cell.where(y: 7):
  set text(size: 16pt)`. The sample doesn't show it, so in a table of more than
  ten rows, a word in such a cell can leave its column, and a long flow or
  control can be cut off at the end of the page. We accept that, since such a
  rule is unusual in a generated report.
- The core now does a small part of the layout, against the rule of ADR-0030. It
  still decides nothing about the look: the template gives the width and the
  font.
- We depend on more of Typst's library API, which isn't stable
  ([ADR-0014](0014-pdf-reports-with-embedded-typst.md)). The registration has to
  be checked with every update of Typst.
- The default package works only in ThreatWeaver, not with the Typst command
  line. That was already so for its data.
- A new table has to pass the texts of the user through the function. The tests
  check this for every table with words of many widths.
- The width is the sum of the letters without kerning, each as wide as in
  regular or bold. In a table, a word that just fits can get places to wrap that
  it doesn't need.
- Only words of ASCII, Latin, Greek and Cyrillic letters get places to wrap, as
  before. A long word of another script that Typst doesn't break, e.g. Hebrew or
  Arabic, can still leave its column.
