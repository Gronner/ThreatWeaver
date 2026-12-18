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
custom templates.

## Consequences

- Reports are reproducible, high quality and need nothing installed beyond the
  wheel.
- Customization uses Typst templates, a second language that only template
  authors need.
- Typst's library API isn't stable, and diagraph is coupled to Typst versions.
  Both must be pinned and upgraded together. A spike found Typst 0.15.1 and
  diagraph 0.3.8 to work together.
- Graphviz in WebAssembly runs in an interpreter (wasmi), 10 to 15 times
  slower than native Graphviz. The spike measured about 1 s for a diagram of
  100 elements and 2 to 4 s for 200 elements, with 1.5 flows per element. The
  published diagraph build has a fixed 16 MiB of memory and fails on larger
  graphs, from about 250 flows depending on their structure. Large diagrams
  are hard to read anyway, so the overview diagram is capped at 100 elements
  or 200 flows. Diagrams per boundary or component are planned after v1 (see
  the [roadmap](../roadmap.md)).
- A survey of layout engines written in Rust found graphviz-pure, a port of
  Graphviz, 20 to 30 times faster with the same layouts, but young and
  linking EPL-2.0 code into the native module. It's the candidate to replace
  diagraph once it has matured. The spike and the survey are documented in
  [docs/spikes/typst-report.md](../spikes/typst-report.md).
- Bundling increases wheel size and requires third-party notices (Graphviz is
  under EPL-2.0). In the spike, the Linux wheel grew from 1.4 MB to 15 to
  18 MB, almost all of it Typst's code.
- Typst brings its own dependency tree, including crates that are
  unmaintained or have open advisories (see
  [chapter 8.13](../design/08_crosscutting_concepts.md)).
- Other output formats (e.g. HTML) are not supported in v1.