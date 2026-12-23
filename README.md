# ThreatWeaver

Threat modeling as code: describe your system's data flows in Python, generate
threats from typed, user-defined rules, rate and treat them, and produce a PDF
report that traces every threat to its treatment. The library's core is
implemented in Rust.

> **Status: release candidate.** The features below work, from the model to the
> PDF report. The documentation for users is still missing, and everything may
> change before 1.0. The first release candidate, 0.1.0-rc.1, is on PyPI as
> `threatweaverlib`; newer changes are only in this repository. See the
> [roadmap](docs/roadmap.md) for what is done and what comes next.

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
- **Pluggable rating schemes**: a simple scheme, risk matrices, CVSS v3.1 and
  v4.0 (Base metrics), or your own.
- **Profiles** bundle rules, a rating scheme, lint defaults and a report
  template. The core is standard-agnostic, so you can define profiles for your
  organization or a standard. Ready-made profiles for ISO/SAE 21434 and
  IEC 62443 are planned after 1.0.
- **Configurable checks** for unassessed threats, orphaned assessment entries,
  missing properties, invalid assumptions and modeling mistakes. They can fail
  CI runs.
- **PDF reports** with data flow diagrams, threats traced to treatments and a
  mitigation status overview. They are rendered with an embedded
  [Typst](https://typst.app) compiler, need no system dependencies and can be
  customized with templates.
- **A Rust core** (via [PyO3](https://pyo3.rs)) handles validation, rule
  evaluation, rating, checks and reporting.

## Example

A web shop with one asset, analyzed with the default STRIDE rules:

```python
from threatweaver import Asset, DataStore, ExternalEntity, Flow, FlowProps
from threatweaver import Level, Model, Process, analyze
from threatweaver.profiles import generic

orders = Asset("orders", "Orders", confidentiality=Level.HIGH, integrity=Level.HIGH)

customer = ExternalEntity("customer", "Customer")
shop = Process("shop", "Web shop")
database = DataStore("db", "Order database", data=[orders])

encrypted, plain = FlowProps(encrypted=True), FlowProps(encrypted=False)
place = Flow("f-place", "Place order", customer, shop, data=[orders], props=encrypted)
store = Flow("f-store", "Store order", shop, database, data=[orders], props=plain)

model = Model("web-shop", "Web shop", profile=generic.profile, flows=[place, store])

analysis = analyze(model)
print(analysis.text())
for finding in analysis.lints:
    print(finding)
analysis.report("web-shop.pdf")
```

It writes the report to `web-shop.pdf` and prints the threats and the findings of
the checks:

```text
STRIDE.R.external-entity@customer: identified
STRIDE.S.external-entity@customer: identified
STRIDE.D.data-store@db: identified (undecided: a value is missing)
STRIDE.I.data-store@db: identified
STRIDE.R.data-store@db: identified
STRIDE.T.data-store@db: identified
STRIDE.D.flow@f-place: identified (undecided: a value is missing)
STRIDE.D.flow@f-store: identified (undecided: a value is missing)
STRIDE.I.flow@f-store: identified
STRIDE.D.process@shop: identified
STRIDE.E.process@shop: identified
STRIDE.I.process@shop: identified
STRIDE.R.process@shop: identified
STRIDE.S.process@shop: identified
STRIDE.T.process@shop: identified
warn unassessed-threat: threat 'STRIDE.D.data-store@db' is identified: the assessment has no valid entry for it
warn unassessed-threat: threat 'STRIDE.D.flow@f-place' is identified: the assessment has no valid entry for it
warn unassessed-threat: threat 'STRIDE.D.flow@f-store' is identified: the assessment has no valid entry for it
warn unassessed-threat: threat 'STRIDE.D.process@shop' is identified: the assessment has no valid entry for it
warn unassessed-threat: threat 'STRIDE.E.process@shop' is identified: the assessment has no valid entry for it
warn unassessed-threat: threat 'STRIDE.I.data-store@db' is identified: the assessment has no valid entry for it
warn unassessed-threat: threat 'STRIDE.I.flow@f-store' is identified: the assessment has no valid entry for it
warn unassessed-threat: threat 'STRIDE.I.process@shop' is identified: the assessment has no valid entry for it
warn unassessed-threat: threat 'STRIDE.R.data-store@db' is identified: the assessment has no valid entry for it
warn unassessed-threat: threat 'STRIDE.R.external-entity@customer' is identified: the assessment has no valid entry for it
warn unassessed-threat: threat 'STRIDE.R.process@shop' is identified: the assessment has no valid entry for it
warn unassessed-threat: threat 'STRIDE.S.external-entity@customer' is identified: the assessment has no valid entry for it
warn unassessed-threat: threat 'STRIDE.S.process@shop' is identified: the assessment has no valid entry for it
warn unassessed-threat: threat 'STRIDE.T.data-store@db' is identified: the assessment has no valid entry for it
warn unassessed-threat: threat 'STRIDE.T.process@shop' is identified: the assessment has no valid entry for it
```

`f-store` isn't encrypted and carries confidential data, so it has the threat
`STRIDE.I.flow@f-store`. `f-place` is encrypted and doesn't have it. A threat is
*undecided* if a value its rule needs is missing, here the `availability` of the
orders. Larger examples, with components, rules of their own and an assessment,
are in [examples/](examples/README.md).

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

ThreatWeaver is on PyPI as a pre-release (0.1.0-rc.1). It installs with `pip
install --pre threatweaverlib` (or `uv add --prerelease allow threatweaverlib`)
and is imported as `threatweaver`. The package is named ThreatWeaverLib on PyPI,
because PyPI doesn't accept a name that close to the existing project
`threat-weaver`. It comes as prebuilt wheels for Python 3.12 and newer on Linux
(glibc and musl), macOS and Windows, on x86_64 and arm64. Users need no Rust
toolchain, and report generation needs no system dependencies or network access.
Other platforms build the source distribution, which needs a stable Rust
toolchain.

ThreatWeaver is a mixed Python/Rust project built with
[maturin](https://www.maturin.rs). Contributors need a stable Rust toolchain,
[uv](https://docs.astral.sh/uv/) and [just](https://just.systems): `just setup`
installs the development environment, `just test` runs the tests, and
`just wheel` builds a release wheel. How wheels are built, tested and released
is described in the [deployment view](docs/design/07_deployment_view.md).
Changes are listed in the [changelog](CHANGELOG.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
