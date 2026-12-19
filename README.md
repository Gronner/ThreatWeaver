# ThreatWeaver

Threat modeling as code: describe your system's data flows in Python, generate
threats from typed, user-defined rules, rate and treat them, and produce a PDF
report that traces every threat to its treatment. The library's core is
implemented in Rust.

> **Status: milestone M0, plus the PDF report, the lints, assumptions and manual
> threats.** A vertical slice works: the Python front end, typed properties,
> declarative rules with rendered titles, assessment with the simple rating
> scheme, derived status and orphans, all reachable through
> `analyze(model, assessment)`, and the PDF report through
> `analysis.report("report.pdf")`. The lints run in `analyze` and are summarized
> in the report. Assumptions, which treatments can rely on, and manual threats
> are part of the model, the lints and the report. Further rating schemes are
> not implemented. The CI workflows that build, test and publish wheels exist,
> but no version has been published yet. The design documents describe the
> planned v1. See the [roadmap](docs/roadmap.md)
> for what M0 covers and what comes next, and the [M0 example
> model](docs/milestones/m0/example-model.md) for what it does. Everything may
> still change before 1.0.

## Features

- **Python as the modeling language**: models are plain Python without global
  state. Elements are ordinary values that can be built with functions, reused
  as components and shared between models.
- **Data flow modeling**: external entities, processes, data stores, one-way
  flows and nested trust boundaries, plus assets, existing controls and
  documented assumptions.
- **Typed, user-extensible properties**: element properties are checked by type
  checkers and by model validation. Specialized element types (e.g. a key store
  derived from a data store) come with predefined properties.
- **Rule-based threat generation**: declarative rules written in Python match
  element types and properties. A default STRIDE rule set is included, and
  threats can also be added manually.
- **Stable, human-readable IDs** for elements and threats
  (`<threat-id>@<element-id>`), so external documents can reference them.
- **Assessment as code**: justified ratings, treatments (accept, mitigate,
  eliminate, transfer), residual risk and verification of implemented
  treatments, written in Python next to the model. Each threat's status is
  derived automatically.
- **Pluggable rating schemes** and **profiles** for standards such as
  ISO/SAE 21434 or IEC 62443, on a standard-agnostic core.
- **Configurable checks** for unassessed threats, orphaned assessment entries,
  missing properties, invalid assumptions and modeling mistakes. They can fail
  CI runs.
- **PDF reports** with data flow diagrams, threats traced to treatments and a
  mitigation status overview. They are rendered with an embedded
  [Typst](https://typst.app) compiler, need no system dependencies and can be
  customized with templates.
- **A Rust core** (via [PyO3](https://pyo3.rs)) handles validation, rule
  evaluation, rating, checks and reporting.

## Concepts

| Concept         | Purpose                                                                         |
|-----------------|---------------------------------------------------------------------------------|
| External entity | Users, external systems, sensors, actuators, anything not modeled in detail     |
| Process         | Operates on data                                                                |
| Data store      | Stores data                                                                     |
| Flow            | One-way flow of information between two elements                               |
| Trust boundary  | Nested container marking a change in trust or privilege                         |
| Asset           | Something worth protecting, e.g. data, user safety or firmware IP               |
| Control         | An existing security measure on an element                                      |
| Assumption      | A premise the model relies on, to be validated                                  |
| Component       | A reusable, parameterized group of elements                                     |
| Rule            | Declarative condition on element types and properties that produces a threat   |
| Assessment      | Ratings, treatments and rationale for the generated and manual threats          |
| Profile         | A bundle of element types, rules, rating scheme and report template            |

## Documentation

- [Stakeholder requirements](docs/requirements/stakeholder-requirements.md)
- [Architecture documentation (arc42)](docs/design/README.md)
- [Architecture decision records](docs/adr/README.md)
- [Roadmap](docs/roadmap.md)

## Installation and building

ThreatWeaver is not on PyPI yet. Once a version is released, it installs with
`pip install threatweaverlib` (or `uv add threatweaverlib`) and is imported as
`threatweaver`. The package is named ThreatWeaverLib on PyPI, because PyPI
doesn't accept a name that close to the existing project `threat-weaver`. It
comes as prebuilt wheels for Python 3.12 and newer on Linux (glibc and musl),
macOS and Windows, on x86_64 and arm64. Users need no Rust toolchain, and
report generation needs no system dependencies or network access. Other
platforms build the source distribution, which needs a stable Rust toolchain.

ThreatWeaver is a mixed Python/Rust project built with
[maturin](https://www.maturin.rs). Contributors need a stable Rust toolchain,
[uv](https://docs.astral.sh/uv/) and [just](https://just.systems): `just setup`
installs the development environment, `just test` runs the tests, and
`just wheel` builds a release wheel. How wheels are built, tested and released
is described in the [deployment view](docs/design/07_deployment_view.md).
Changes are listed in the [changelog](CHANGELOG.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
