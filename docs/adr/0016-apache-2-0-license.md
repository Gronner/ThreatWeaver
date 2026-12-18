# 16. Apache 2.0 license

Date: 2026-12-15

## Status

Accepted

## Context

The license affects how willing people are to contribute and adopt. Copyleft
licenses (GPL, AGPL) or dual licensing could stop vendors from integrating
ThreatWeaver without contributing back, but many companies ban such
dependencies, and dual licensing requires contributor agreements. Bundled
components (Typst: Apache-2.0, diagraph: MIT, Graphviz: EPL-2.0) must be compatible. EPL-2.0 is a weak copyleft license. It covers Graphviz and
changes to it, not ThreatWeaver, but its notice and source terms must be
honored when redistributing. Bundled fonts carry their own licenses, e.g. the
SIL Open Font License.

## Decision

We will license ThreatWeaver under the Apache License, Version 2.0, with the
copyright notice "Copyright 2026 Gronner". The licenses of all bundled and
linked third-party components (Rust crates, Typst packages, WebAssembly
binaries, fonts) are checked for compatibility with Apache-2.0 before they're
added (e.g. with `cargo-deny` for crates), and their notices ship with the
wheels.

## Consequences

- Low friction for contributors and adopters. Includes an explicit patent
  grant.
- Vendors may integrate ThreatWeaver into proprietary products without
  publishing changes.
- Apache-2.0 code can later be incorporated into GPLv3-licensed versions if the
  licensing is revisited. Released Apache-2.0 versions stay Apache-2.0. Dual
  licensing would additionally require contributor agreements (roadmap).
