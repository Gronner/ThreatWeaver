# 14. PDF reports with embedded Typst

Date: 2026-12-15

## Status

Accepted

## Context

The report must show data flow diagrams, threats, treatments and a status
overview, and it must be customizable. Rendering diagrams as diagram-as-code
(e.g. Mermaid) in the output makes the visuals depend on the viewer. Tools that
shell out to Graphviz or LaTeX add system dependencies. Typst is a typesetting
system written in Rust that can be embedded as a library. The diagraph Typst
package (MIT) runs Graphviz compiled to WebAssembly through Typst's plugin
system.

## Decision

We will produce PDF reports only, by compiling Typst templates with an embedded
Typst compiler. The core passes the report data as a virtual JSON file and
generates DOT for the diagrams, which the vendored diagraph package renders
inside Typst. The core implements Typst's file-access interface (`World`) to
provide bundled fonts, the default template and vendored packages, so no
network access or system dependencies are needed. A default template is
shipped. It's structured into reusable sections and serves as an example for
custom templates ([ADR-0030](0030-report-templates-from-facts-and-blocks.md)).

We keep the published build of diagraph and limit the overview diagram to 100
elements or 200 flows, whichever is reached first. Above the limit, the report
has a notice with both counts instead of the diagram.

The release profile makes the wheel small (`opt-level = "s"`, fat LTO, one
codegen unit, no symbols), except for the crates of the WebAssembly interpreter,
which keep `opt-level = 3`.

We keep Typst's functions for bibliographies, although a crafted citation style
can make a report hang (see below). Templates are code, and the documentation
says to use only templates from trusted sources.

## Results of the spike

A spike came before the implementation. Its code isn't merged. It ran on Linux
x86_64 with glibc, 24 threads and release builds, and the times are wall clock
for one document in one process.

**Embedding.** `typst`, `typst-layout` and `typst-pdf` 0.15.1 build into the
abi3 module and add 276 crates. `typst-kit` isn't needed, since it brings the
search for system fonts and the download of packages. `typst-assets` is used
without its `fonts` feature, which would link 9.6 MB of fonts. With a fixed
identifier and timestamp, the PDF has the same bytes in every process.

**Wheel size.** Almost all of it is Typst's code and data. Fonts and diagraph
add about 3 MB.

| Build | Wheel | Native module |
|-------|-------|---------------|
| Before Typst | 1.4 MB | 3.9 MB |
| Default release profile | 20.2 MB | 60.1 MB |
| `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"` | 17.5 MB | 39.7 MB |
| The same with `opt-level = "s"` | 14.8 MB | 33.4 MB |
| The same with `opt-level = "s"`, wasmi crates at 3 | 14.9 MB | |

**Speed of the profiles**, median of 7 runs. The time of a diagram is spent in
wasmi, Typst's WebAssembly interpreter, which suffers most from
`opt-level = "s"`.

| Case | `opt-level` 3 | "s" | "s", wasmi crates at 3 |
|------|-------------|-----|------------------------|
| Text report, 300 threats, 70 pages | 350 ms | 376 ms | 380 ms |
| Diagram of the web shop fixture | 53 ms | 61 ms | 55 ms |
| Diagram, 100 elements | 809 ms | 1060 ms | 836 ms |
| Diagram, 200 elements | 1820 ms | 2300 ms | 1840 ms |

**Size limit of the diagram.** The published WebAssembly module of diagraph has
a fixed 16 MiB of memory. Whether a graph lays out depends more on the number of
flows than on the number of elements. The generated models had 64 leaf
boundaries, three levels deep. "Random" connects any two elements, "local" keeps
70 % of the flows inside a leaf boundary:

| Elements | Flows | Random | Local |
|----------|-------|--------|-------|
| 100 | 150 | 1.3 s | 0.8 s |
| 100 | 200 | 2.9 s | 1.4 s |
| 100 | 250 | crash | 2.1 s |
| 150 | 225 | 2.5 s | 1.4 s |
| 150 | 300 | crash | 3.1 s |
| 200 | 300 | 3.5 s | 1.9 s |
| 200 | 400 | crash | 5.4 s |

Every tested graph with up to 225 flows laid out. A module rebuilt with memory
growth (`-sALLOW_MEMORY_GROWTH=1`) doesn't crash on these graphs, but takes 10
to 26 s for them and still fails at 200 elements with 600 random flows (`call
stack exhausted`). wasmi runs Graphviz 10 to 15 times slower than it runs
natively.

Graphviz needs `newrank=true` for many flows between nested clusters, also
natively. Without it, the layout fails (`trouble in init_rank`, lost edges), and
diagraph draws a broken diagram unless it runs with `fail-on: "error"`.

**Citation styles.** Typst parses XML with a `quick-xml` version that has two
denial-of-service advisories, and only for a CSL citation style that a template
passes to `bibliography` or `cite`. Removing both functions from Typst's
standard library would block every way to it, but at the cost of bibliographies,
and with a cryptic message for the user.

**Licenses.** Graphviz doesn't name the GPL as a secondary license, so its
EPL-2.0 code isn't compatible with the GPL. The WebAssembly module is a separate
program that ships next to ours and runs in a sandbox. That keeps a later move
to the GPL or AGPL possible. At worst, the diagram engine is replaced.

## Alternatives considered

Layout engines written in Rust, tested on the same graphs, with native Graphviz
as the reference:

| Engine | License | 200 elements, 300 local flows | 500 elements, 750 random flows | Size added | Notes |
|--------|---------|-------------------------------|--------------------------------|------------|-------|
| diagraph (for comparison) | MIT, wasm EPL-2.0 | 1.8 s | crash | 1.1 MB | |
| graphviz-pure 1.2.0 | EPL-2.0 | 0.07 s | 2.8 s | 4.9 MB | Port of Graphviz 16.1.0 |
| elk-layout 0.12.7 | EPL-2.0 OR GPL-3.0-or-later | 0.05 s | 0.28 s | 7.9 MB, 41 crates | Port of Eclipse ELK |
| graphlay 0.5.0 | MIT OR Apache-2.0 | 0.06 s | 6.1 s | 1.4 MB | Own layered engine |
| dugong 0.12.5 | MIT OR Apache-2.0 | 0.04 s | fails | 0.6 MB | dagre port |

- **graphviz-pure** lays out the same DOT with the same algorithm. Crossings and
  drawing size were within 1 to 3 % of native Graphviz. It handled graphs that
  crash diagraph, renders SVG itself, and its output was deterministic. An SVG
  from it keeps real text and alternative text in Typst. Against it: it is young
  (since October 2026, one maintainer). It would link EPL-2.0 code into our
  module, which a move to the GPL would have to replace. And it takes the width
  of labels from Graphviz's font tables, so they fit only fonts with the same
  metrics.
- **elk-layout** is the fastest and compatible with the GPL, but the largest. It
  draws very wide diagrams with its default options and has two to three times
  more crossings on unstructured graphs. It only computes the geometry, so the
  report would draw nodes and edges itself. One maintainer.
- **graphlay** is small and has a permissive license. But it is young, has one
  maintainer, is slower on unstructured graphs, and only computes the geometry,
  too.
- **dugong** fails on most graphs whose flows cross boundaries, as in every data
  flow diagram. It reproduces a failure of Mermaid's dagre on purpose.
- Not tested: layout-rs (ignores clusters), rust-sugiyama (no clusters, no
  labels), elkrs (claims Apache-2.0 for a port of EPL-2.0 code), d2-rs-layout,
  manatee (force-directed) and engines that only write text.

We stay with diagraph for v1. graphviz-pure is the candidate to switch to once
it has matured. The switch would change little: the core would lay out the DOT
and render the SVG, and the template would embed the image.

## Consequences

- Reports are reproducible, high quality and need nothing installed beyond the
  wheel.
- Customization uses Typst templates, a second language that only template
  authors need.
- Typst's library API isn't stable, and diagraph is coupled to Typst versions.
  Both are pinned exactly and must be upgraded together. Typst 0.15.1 and
  diagraph 0.3.8 work together without warnings.
- Models above the size limit get no overview diagram. Large diagrams are hard
  to read anyway. Diagrams per boundary or component are planned after v1 (see
  the [roadmap](../roadmap.md)).
- Bundling makes the wheel about ten times larger and requires third-party
  notices (Graphviz is under EPL-2.0).
- Typst brings its own dependency tree, including crates that are unmaintained
  or have open advisories (see [chapter
  8.13](../design/08_13_dependency_audit_and_sbom.md#813-dependency-audit-and-sbom)).
- Other output formats (e.g. HTML) are not supported in v1.
