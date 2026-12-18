# diagraph 0.3.8 (vendored)

Typst package `@preview/diagraph:0.3.8` (MIT, see `LICENSE`), unmodified. It
draws Graphviz graphs with a WebAssembly build of Graphviz and is loaded by the
report as a virtual package (`src/report/world.rs`).

- Source: <https://packages.typst.org/preview/diagraph-0.3.8.tar.gz>
- SHA-256 of the archive:
  `d30c07d02762f74fa24493bc34a7e0c309444efe29bd0bf09bb918e41d0286ba`
- SHA-256 of `graphviz_interface/diagraph.wasm`:
  `2f97464d3cd3b96a37377814502658843f545f921d69a2f4ba16aa2609057e51`
  (1,109,393 bytes), the published build, not a rebuild.
- Upstream repository: <https://github.com/Robotechnic/diagraph>

Vendored: `typst.toml`, `lib.typ`, `src/*.typ`,
`graphviz_interface/protocol.typ`, `graphviz_interface/diagraph.wasm` and
`LICENSE`. Left out: the README. Upgrade it together with Typst (risk R1).

The WebAssembly module contains Graphviz 16.1.0 (EPL-2.0, source:
<https://gitlab.com/graphviz/graphviz/-/tree/16.1.0>), expat (MIT) and the
runtime of emscripten (MIT, Apache-2.0 WITH LLVM-exception). Their license
texts are in `licenses/`, see `THIRD-PARTY-NOTICES.md`.
