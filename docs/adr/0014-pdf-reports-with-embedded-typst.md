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
  Both must be pinned and upgraded together.
- Graphviz in WebAssembly runs in an interpreter and may be slow for very large
  graphs. This needs an early spike.
- Bundling increases wheel size and requires third-party notices (Graphviz is
  under the EPL).
- Other output formats (e.g. HTML) are not supported in v1.
