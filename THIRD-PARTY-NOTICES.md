# Third-party notices

ThreatWeaver is licensed under the Apache License 2.0 (`LICENSE`). Its wheels
bundle the third-party code and data below, besides the Rust crates linked into
the native module (see the last section). The full license texts are in
`licenses/`. The wheel ships this file, `THIRD-PARTY-LICENSES.md` and the texts
in `threatweaverlib-<version>.dist-info/licenses/` (the texts in its `licenses/`
subdirectory).

## Typst

The PDF report is compiled by the Typst compiler (`typst`, `typst-layout`,
`typst-pdf`, version 0.15.1) linked into the native module.

- License: Apache-2.0 (`licenses/Apache-2.0.txt`).
- Typst's own notice for the third-party parts it contains:
  `licenses/typst-NOTICE.txt`.
- Source: <https://github.com/typst/typst>.

## diagraph

The Typst package `@preview/diagraph` 0.3.8 draws the overview diagram. It is
bundled unmodified in `resources/packages/diagraph-0.3.8/` (origin and
checksums in `SOURCE.md` there).

- License: MIT, Copyright (c) 2026 Robotechnic (`licenses/diagraph-MIT.txt`).
- Source: <https://github.com/Robotechnic/diagraph>.

## Inside the diagraph WebAssembly module

`graphviz_interface/diagraph.wasm` is a build of Graphviz for WebAssembly. It
contains:

| Component | License | Text |
|-----------|---------|------|
| Graphviz 16.1.0 | EPL-2.0 | `licenses/graphviz-EPL-2.0.txt` |
| expat 2.7.5 | MIT | `licenses/expat-MIT.txt` |
| Runtime of emscripten (including its C and C++ libraries) | MIT, Apache-2.0 WITH LLVM-exception | `licenses/emscripten.txt`, `licenses/Apache-2.0.txt`, `licenses/LLVM-exception.txt` |

The source code of Graphviz is available at
<https://gitlab.com/graphviz/graphviz/-/tree/16.1.0>, as the Eclipse Public
License 2.0 requires. The module is a separate program. ThreatWeaver runs it in
a sandboxed WebAssembly interpreter and doesn't link it.

## Fonts

The report embeds the fonts below and uses no system fonts. Version and
checksum of every file are in `resources/fonts/FONTS.md`. The fonts are
unmodified.

| Font | License | Text |
|------|---------|------|
| Libertinus Serif 7.051, Copyright (c) 2012-2024 The Libertinus Project Authors | SIL Open Font License 1.1 | `licenses/libertinus-OFL-1.1.txt` |
| Source Sans 3 3.052, Copyright 2010-2022 Adobe | SIL Open Font License 1.1 | `licenses/source-sans-OFL-1.1.md` |
| DejaVu Sans Mono 2.37, Copyright (c) 2003 Bitstream, Inc., changes by the DejaVu authors in the public domain | Bitstream Vera License | `licenses/dejavu-bitstream-vera.txt` |

## wasmi

The WebAssembly interpreter that runs diagraph (`wasmi`, `wasmi_core`,
`wasmi_ir` and `wasmi_collections`, version 1.1.0) is a Rust crate, dual
licensed under Apache-2.0 or MIT. Its crates on crates.io ship no license file,
so the license files of the repository (tag v1.1.0, MIT with its copyright
line) are kept here: `licenses/wasmi-MIT.txt` and
`licenses/wasmi-APACHE-2.0.txt`, from
<https://github.com/wasmi-labs/wasmi/tree/v1.1.0>.

## CVSS

CVSS is owned by FIRST.Org, Inc. (FIRST) and used by permission
(<https://www.first.org/cvss/>). The Base scores of CVSS v3.1 and v4.0 are
computed by the `cvss` crate (version 3.0.0, Apache-2.0 OR MIT, listed with the
other Rust crates below). The scoring tables of its CVSS v4.0 module are derived
from the reference calculator of FIRST
(<https://github.com/FIRSTdotorg/cvss-v4-calculator>, commit `c5b0d40`), although
the crate ships no notice of its own for them. They are credited here.

- License of the calculator: BSD-2-Clause, Copyright (c) 2023 FIRST.ORG, Inc.,
  Red Hat, and contributors (`licenses/first-cvss-v4-calculator-BSD-2-Clause.txt`).

## Rust crates

The license texts of the Rust crates linked into the native module, and a copy
of every text in `licenses/`, are in `THIRD-PARTY-LICENSES.md`. That file is
generated (`just notices`), see chapter 8.13 of the design documents.
