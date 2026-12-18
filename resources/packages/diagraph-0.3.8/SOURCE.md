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
<https://gitlab.com/graphviz/graphviz/-/tree/16.1.0>), expat 2.7.5 (MIT) and
the runtime of emscripten 3.1.46 (MIT, Apache-2.0 WITH LLVM-exception). The
module is stripped and records none of these versions but Graphviz's.

- Graphviz and expat: `graphviz_interface/Makefile` at the tag 0.3.8 of the
  diagraph repository downloads `graphviz-16.1.0.tar.gz` and
  `expat-2.7.5.tar.xz`.
- emscripten 3.1.46 is an assumption. It is the version the README of the
  repository names, but the README predates the last rebuild of the module,
  which was for "the new emscripten version" (commit 447a50e). If you learn
  the real version, correct it here and in `resources/sbom-components.json`.

The license texts of all three are in `licenses/`, see
`THIRD-PARTY-NOTICES.md`.
