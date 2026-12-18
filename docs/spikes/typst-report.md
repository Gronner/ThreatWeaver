# Spike: PDF reports with embedded Typst

Result of the spike that preceded the report
([ADR-0014](../adr/0014-pdf-reports-with-embedded-typst.md), risks R1, R2, R4
and R10 in [chapter 11](../design/11_risks_and_technical_debt.md)). The spike
code lived on a throwaway bookmark and isn't merged. This document keeps the
results and the decisions taken from them.

Setup: Linux x86_64 with glibc, 24 threads, release builds. Times are wall
clock for compiling and exporting one document in one process. Other
platforms are untested (see the [roadmap](../roadmap.md), step 7).

## Questions and results

### Embedding and wheel size

`typst`, `typst-layout` and `typst-pdf` 0.15.1 build into the abi3 module.
The core implements `World` itself (about 100 lines); `typst-kit` isn't
needed, since it brings system font search and package downloads.
`typst-assets` is used without its `fonts` feature, which would link all
9.6 MB of fonts. A wheel installed into a fresh Python 3.12 venv compiled a
document from outside the source tree in 3 ms.

The dependency tree grows by 276 crates. Wheel size (Linux x86_64):

| Build | Wheel | Native module |
|-------|-------|---------------|
| Before (M0) | 1.4 MB | 3.9 MB |
| Default release profile | 20.2 MB | 60.1 MB |
| `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"` | 17.5 MB | 39.7 MB |
| The same with `opt-level = "s"` | 14.8 MB | 33.4 MB |
| The same with `opt-level = "s"`, wasmi crates at 3 | 14.9 MB | |

Almost all of it is Typst's code and data. Fonts and the diagraph wasm add
about 3 MB.

Speed of the release profiles, median of 7 runs:

| Case | opt-level 3 | "s" | "s", wasmi crates at 3 |
|------|-------------|-----|------------------------|
| Hello world | 4.1 ms | 4.0 ms | 4.0 ms |
| Text report, 300 threats, 70 pages | 350 ms | 376 ms | 380 ms |
| M0 diagram | 53 ms | 61 ms | 55 ms |
| Diagram, 100 elements | 809 ms | 1060 ms | 836 ms |
| Diagram, 200 elements | 1820 ms | 2300 ms | 1840 ms |

Diagram time is spent in wasmi, Typst's WebAssembly interpreter, which
suffers most from `opt-level = "s"`.

Decision: `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"`,
`opt-level = "s"`, and `opt-level = 3` for the crates `wasmi`, `wasmi_core`,
`wasmi_ir` and `wasmi_collections`.

### Offline World and reproducibility

A `World` with virtual files, fonts from `include_bytes!`, the vendored
package and a fixed date compiles without file system or network access. With
a fixed PDF identifier and timestamp, the PDF is byte-identical across
compiles and processes.

### Data as JSON

The core passes data as a virtual JSON file, and the template reads it with
`json(...)`.

### Versions

Typst 0.15.1 and diagraph 0.3.8 (the latest of both) work together without
warnings. Both are pinned exactly and upgraded together.

### Accessibility (SR-RPT-08)

Typst writes tagged PDF by default: document title, language, headings,
paragraphs, lists, code and figures with alt text appear in the structure
tree. Typst can validate PDF/UA-1 and then fails the export with messages
such as `PDF/UA-1 error: missing alt text`. diagraph's `alt:` parameter sets
the diagram's alt text; with it, a document with the diagram passes PDF/UA-1.
The tagging of tables and an external validator (veraPDF) weren't checked.

### Escaping user text

Strings read from JSON are inserted as text and never parsed as markup:
`a*b_c #x $` and `#panic("injected")` come out verbatim. The same text spliced
into markup fails to compile or runs as code. diagraph evaluates labels that
look like math (`$...$`) as Typst math, where `#` runs code, unless it runs
with `math-mode: "text"`.

So nothing is escaped in Rust if:

- user text reaches Typst only as JSON data;
- templates never evaluate data as code;
- diagraph runs with `math-mode: "text"`;
- the DOT holds only generated IDs, and the names come from JSON through
  diagraph's `labels:` and `clusters:` parameters, which also size the nodes
  with Typst's text measurement. Text that goes into DOT anyway needs `\` and
  `"` escaped.

### diagraph: nested clusters and performance

The M0 web shop, with a component nested inside a boundary, renders correctly
in 53 ms. Graphviz needs `newrank=true` for many flows between nested
clusters; without it the layout fails (`trouble in init_rank`, lost edges),
also natively. diagraph reports this only with `fail-on: "error"` and draws a
broken layout otherwise.

The published diagraph wasm has a fixed 16 MiB of memory. Whether a graph
lays out depends more on the number of flows than on the number of elements.
Generated models with 64 leaf boundaries three levels deep; "random" connects
any two elements, "local" keeps 70 % of the flows inside a leaf boundary:

| Elements | Flows | Random | Local |
|----------|-------|--------|-------|
| 100 | 150 | 1.3 s | 0.8 s |
| 100 | 200 | 2.9 s | 1.4 s |
| 100 | 250 | crash | 2.1 s |
| 150 | 225 | 2.5 s | 1.4 s |
| 150 | 300 | crash | 3.1 s |
| 200 | 300 | 3.5 s | 1.9 s |
| 200 | 400 | crash | 5.4 s |

Every tested graph with up to 225 flows laid out. Rebuilding the wasm with
memory growth (`-sALLOW_MEMORY_GROWTH=1`) avoids the crash but takes 10 to
26 s for these graphs and still fails at 200 elements with 600 random flows
(`call stack exhausted`). wasmi runs Graphviz 10 to 15 times slower than
native Graphviz.

Decision: keep the published diagraph build and cap the overview diagram at
100 elements or 200 flows, whichever is reached first. Above the limit the
report leaves the diagram out with a notice naming both counts. Diagrams per
boundary or component are planned after v1.

### CSL styles and quick-xml

Typst parses XML with a `quick-xml` version that has two denial-of-service
advisories, and only for CSL citation styles a template passes to
`bibliography` or `cite`. Removing both functions from Typst's standard
library would block every route to it, at the cost of bibliographies and a
cryptic error message.

Decision: keep both functions and document the risk where users meet it
(templates are code; use templates from trusted sources only), see 8.9 and
8.13 in [chapter 8](../design/08_crosscutting_concepts.md).

## Licenses

New crate licenses: BSD-2-Clause, BSD-3-Clause, Zlib, and `0BSD OR CC0-1.0`
(`roman-numerals-rs`, used by Typst's bibliography support). Files to bundle:
diagraph (MIT); Graphviz 16.1.0 (EPL-2.0) and expat (MIT) inside the wasm,
with emscripten's C and C++ runtime (MIT, Apache-2.0 WITH LLVM-exception);
Libertinus Serif and Source Sans 3 (OFL-1.1); DejaVu Sans Mono (Bitstream
Vera license). All are compatible with Apache-2.0.

Graphviz doesn't designate the GPL as a secondary license, so EPL-2.0 code
isn't GPL-compatible. The wasm is a separate program shipped alongside ours
and run in a sandbox, which keeps a later move to GPL or AGPL possible; at
worst the diagram engine is replaced.

## Survey: layout engines written in Rust

Could a Rust layout engine replace Graphviz in WebAssembly? Candidates from
crates.io with nested clusters and edge labels were tested on the same
graphs; native Graphviz served as the reference.

| Engine | License | 200 elements, 300 local flows | 500 elements, 750 random flows | Size added | Notes |
|--------|---------|-------------------------------|--------------------------------|------------|-------|
| diagraph (for comparison) | MIT, wasm EPL-2.0 | 1.8 s | crash | 1.1 MB | |
| graphviz-pure 1.2.0 | EPL-2.0 | 0.07 s | 2.8 s | 4.9 MB | Port of Graphviz 16.1.0 |
| elk-layout 0.12.7 | EPL-2.0 OR GPL-3.0-or-later | 0.05 s | 0.28 s | 7.9 MB, 41 crates | Port of Eclipse ELK |
| graphlay 0.5.0 | MIT OR Apache-2.0 | 0.06 s | 6.1 s | 1.4 MB | Own layered engine |
| dugong 0.12.5 | MIT OR Apache-2.0 | 0.04 s | fails | 0.6 MB | dagre port |

- **graphviz-pure** lays out the same DOT with the same algorithm: crossings
  and drawing size were within 1 to 3 % of native Graphviz. It handled graphs
  that crash diagraph, renders SVG itself, and its output was deterministic.
  An SVG from it embedded in Typst keeps real text and alt text. Against it:
  it's a young project (since October 2026, one maintainer); an EPL-2.0 crate
  without a GPL secondary license linked into our module, which a move to GPL
  would have to replace; and label widths come from Graphviz's font tables, so
  they match only metric-compatible fonts.
- **elk-layout** is the fastest and GPL-compatible, but the largest, draws
  very wide diagrams with default options, has two to three times more
  crossings on unstructured graphs, and only computes geometry, so the report
  would draw nodes and edges itself. One maintainer.
- **graphlay** is small and permissively licensed, but young, maintained by
  one person, slower on unstructured graphs, and also only computes geometry.
- **dugong** fails on most graphs where flows cross boundaries, as every data
  flow diagram has (it reproduces a failure of Mermaid's dagre on purpose).
- Not tested: layout-rs (ignores clusters), rust-sugiyama (no clusters, no
  labels), elkrs (an Apache-2.0 license claim for a port of EPL-2.0 code),
  d2-rs-layout, manatee (force-directed), text-only engines.

Decision: stay with diagraph for v1. graphviz-pure is the candidate to switch
to once it has matured. Switching would change little in the report: the core
would lay out the DOT and render SVG, and the template would embed the image.