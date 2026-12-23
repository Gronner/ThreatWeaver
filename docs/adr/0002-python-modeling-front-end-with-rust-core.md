# 2. Python modeling front end with a Rust core

Date: 2026-12-15

## Status

Accepted

## Context

Users want to describe threat models in a general-purpose language with IDE
support. YAML (threagile) proved hard to read and extend. pytm showed that
Python works well as a modeling language, but its pure-Python threat generation
gets slow for medium-sized models.

The main developers are most experienced in Rust. Rust's strong typing helps
contributors and LLM-based tooling, and it allows safe parallelization. The
project accepts that contributors to the core need to know Rust.

Implementing the model classes themselves in Rust (PyO3 `#[pyclass]`) would
make user subclassing, custom typed properties and static typing awkward, and
would require hand-maintained stubs for the entire public API.

## Decision

We will split ThreatWeaver into two parts:

- a **thin, pure-Python front end** (package `threatweaver`) that provides the
  public, fully typed API for models, rules, assessments, rating schemes,
  profiles and report options; and
- a **Rust core** (extension module `threatweaver._core`, built with PyO3 and
  maturin) that implements everything else: validation, rule evaluation,
  threat identification, assessment merging, rating, lints and reporting.

The front end lowers the model into an intermediate representation (IR) and
passes it to the core in a single call per analysis. The call returns an
`Analysis` that wraps an opaque result held by the core. Later calls, e.g.
generating the report, pass only that handle and their options, and don't
lower or send the model again.

The IR is one JSON document with a version number. It is internal: front end and
core ship in the same wheel, so the core understands exactly one version and
rejects every other one. A change of the format raises the version, and there is
no compatibility between versions.

## Consequences

- Users write only Python. Python type checkers and IDEs fully understand the
  public API because it's plain Python.
- Analysis runs in Rust and can release the Python interpreter lock and run in
  parallel.
- Only the small native API needs type stubs.
- There are two languages in the code base. Contributing to the core requires
  Rust.
- The analysis result lives in the core. Python gets read-only views of it
  on demand. It can't be pickled or cached, so persistence goes through the
  JSON export (roadmap).
- The IR must be kept in sync on both sides. A document with another version or
  shape is an error, not a wrong result.
- A change of the IR needs no migration. In return, an IR document from one
  release can't be used with another, so the IR is no exchange format. The
  planned export of results builds on the report data (roadmap).
- Extensions must be expressible as data, without Python callbacks (see
  ADR-0005).
