# 30. Report templates from facts and blocks

Date: 2026-12-23

## Status

Accepted

## Context

[ADR-0014](0014-pdf-reports-with-embedded-typst.md) makes Typst templates the
way to customize the report. It leaves open what the core gives a template,
which parts of the default template others may use, and how the report shows
risk with colors and charts.

A template that repeats rules of the core gets them wrong. For example, accepted
threats are settled, although nothing verifies them, and a template that forgets
this shows them as open. If a template can only call whole chapters, a user who
wants a single chart has to write it again.

A rating scheme can have any number of levels with any names (ADR-0012), so
colors can't depend on the names. The report must also be usable without seeing
colors (SR-RPT-08).

## Decision

**The core gives facts, the template draws them.** The report data holds results
and numbers, but no colors and no layout. What a template would otherwise have
to work out from a rule of the core is a field of the data, for example whether
a threat is `open`. The overview diagram is the exception: the core writes its
DOT text. Where a color belongs, it names the risk level, and the template puts
in the color.

**Blocks and sections are the public interface of the default template.**

- A block shows one part of the report, such as a table or a chart. There is one
  for each thing the report shows. A block draws no heading and no page break,
  so it can be placed anywhere. The blocks that need a heading for each element
  or threat take its level as an argument.
- A section is a chapter of the default report, built from the blocks.
- Only the blocks, the sections, `report-style` and the palettes are exported.
  Everything else in the package is internal.
- The package `@threatweaver/default-report` has a version of its own, which
  starts at 1.0.0. It belongs to this interface and not to the library, so a
  later version of the library can still have package 1.0.0.
- Adding names to the package doesn't change its version. Existing names and
  arguments stay.
- An incompatible change gets a new version. Typst imports exactly the version
  that a template names, so the library ships the old one next to it until its
  own next major version.
- Only `threat-details` takes a filter. It doesn't affect the charts. The bar
  charts use the core's statistics. For the heat maps, Typst counts ratings
  with factors in each cell before and after treatment.
- An unknown element is an error, so that a typo doesn't read like "no threats".

**Risk levels get their color from their rank in the scale**: pale yellow,
orange, red and burgundy. The color gets darker with every level, so the order
survives a grayscale print and color blindness. There is no green, since green
says "good", and a low risk is still a risk. No meaning is carried by color
alone.

**Colors are changed in the template**, with the argument `palette`. There is no
option for them in Python, since colors are styling, and an option can be added
later without breaking anything. Risk colors in the overview diagram are an
option in Python (`Analysis.report(diagram_risk_colors=True)`), so that nobody
needs a template of their own for them. They are off by default: elements
without a rated threat stay white, which could be read as safe.

**No plotting package is bundled.** The bars and heat maps of the default report
are tables with the numbers in them, so they are accessible without an
alternative text. The candidate was lilaq (0.7.0). In a prototype, our own
charts read better and took about the same amount of template code. lilaq needs
five more packages (elembic, tiptoe, zero, komet and suiji, the last two with
WebAssembly modules), which makes 146 files and about 0.36 MB compressed, and it
changes between its 0.x releases. Template authors can copy it into their
template directory, which was tried with all six packages.

## Consequences

- Custom templates can compose a report from single parts, and they stay correct
  when a rule of the core changes.
- The report data, the blocks and the sections are interfaces that others build
  on. The report data has a format version. What is stable from 1.0 on is in
  the stability policy ([ADR-0033](0033-stability-policy-from-1-0-on.md)).
- A new fact for a template needs a change in the core and a new version of the
  report data.
- The default report is a test of the blocks, since it is made of them.
- Two schemes can show the same level name in different colors, since only the
  rank counts.
- Typst hashes the arguments of every call of a template function, and a block
  gets the data of the whole report. In a debug build, a call cost about 16 ms
  for 2,000 nodes and less than 1 ms for 100. A template should not call a block
  for each element in a loop of its own.
- Bundling lilaq is postponed (see the [roadmap](../roadmap.md)).
