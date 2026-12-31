<p align="center">
  <img src="https://raw.githubusercontent.com/Gronner/ThreatWeaver/main/docs/site/static/logo.svg" alt="The ThreatWeaver logo: a spider on its web" width="200">
</p>

# ThreatWeaver

[![CI][ci-badge]][ci]
[![PyPI version][version-badge]][pypi]
[![Python versions][python-badge]][pypi]
[![License][license-badge]][license]
[![Documentation][docs-badge]][docs]

Threat modeling as code: describe your system's data flows in Python, generate
threats from typed, user-defined rules, rate and treat them, and produce a PDF
report that traces every threat to its treatment. The library's core is
implemented in Rust.

## Installation from PyPI

Use Python 3.12 or newer. Install the library with
`pip install threatweaverlib` or `uv add threatweaverlib`.
The distribution is `ThreatWeaverLib`. Import it as `threatweaver`.

Prebuilt wheels cover Linux (glibc and musl), macOS and Windows on x86_64 and
arm64. Other platforms need a stable Rust toolchain to build from source.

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
  element types and properties. A built-in STRIDE rule set is available, and
  threats can also be added manually.
- **Stable, human-readable IDs** for elements and threats. A threat ID is
  `<rule-or-threat-id>@<full-element-id>`, e.g. `STRIDE.T.flow@ota-eu/f-sign`.
  The first part is the rule ID or the ID of a manual threat. The second
  includes the component path.
- **Assessment as code**: justified ratings, treatments (accept, mitigate,
  eliminate, transfer), residual risk and verification of implemented
  treatments, written in Python next to the model. Each threat's status is
  derived automatically.
- **Pluggable rating schemes**: a simple scheme, risk matrices, CVSS v3.1 and
  v4.0 (Base metrics), or your own.
- **Profiles**: a `Profile` object holds the rules, rating scheme, lint defaults
  and optional report template. Its Python package can also export element
  types, property schemas and asset types. You can define profiles for your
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

Save this as `web_shop.py` and run `python web_shop.py`, or
`uv run python web_shop.py` in a uv project. The `generic` profile supplies the
STRIDE rules.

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
STRIDE.D.data-store@db: identified (undecided: information is missing)
STRIDE.I.data-store@db: identified
STRIDE.R.data-store@db: identified
STRIDE.T.data-store@db: identified
STRIDE.D.flow@f-place: identified (undecided: information is missing)
STRIDE.D.flow@f-store: identified (undecided: information is missing)
STRIDE.I.flow@f-store: identified
STRIDE.D.process@shop: identified
STRIDE.E.process@shop: identified
STRIDE.I.process@shop: identified
STRIDE.R.process@shop: identified
STRIDE.S.process@shop: identified
STRIDE.T.process@shop: identified
warn unassessed-threat: 15 threats are identified: there is no assessment yet
```

`f-store` isn't encrypted and carries confidential data, so it has the threat
`STRIDE.I.flow@f-store`. `f-place` is encrypted and doesn't have it. A threat is
*undecided* if missing information prevents a decision, here the availability of
orders. Larger examples, with components, rules of their own and an assessment,
are in [examples/][examples].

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
| Profile         | Rules and defaults for rating, lints and reporting                             |

## Documentation

- [User guide and Python API reference][docs]
- [Stakeholder requirements][requirements]
- [Architecture documentation (arc42)][design] and [decision records][decisions]
- [Roadmap][roadmap] and [changelog][changes]
- [Contributing][setup] and [reporting a vulnerability][security]

## Use of AI

ThreatWeaver is developed with the help of AI coding agents. The maintainer
makes the design decisions, reviews the changes and is responsible for the
result. The [decisions][decisions] and the
[tests behind each requirement][trace] are in the repository.

## License

Licensed under the [Apache License, Version 2.0][license].

[ci-badge]: https://github.com/Gronner/ThreatWeaver/actions/workflows/ci.yaml/badge.svg?branch=main
[version-badge]: https://img.shields.io/pypi/v/threatweaverlib
[python-badge]: https://img.shields.io/pypi/pyversions/threatweaverlib
[license-badge]: https://img.shields.io/github/license/Gronner/ThreatWeaver
[docs-badge]: https://img.shields.io/badge/docs-stable-blue

[ci]: https://github.com/Gronner/ThreatWeaver/actions/workflows/ci.yaml
[pypi]: https://pypi.org/project/ThreatWeaverLib/
[license]: https://github.com/Gronner/ThreatWeaver/blob/main/LICENSE
[docs]: https://gronner.github.io/ThreatWeaver/stable/
[setup]: https://github.com/Gronner/ThreatWeaver/blob/main/CONTRIBUTING.md
[examples]: https://github.com/Gronner/ThreatWeaver/blob/main/examples/README.md
[requirements]: https://github.com/Gronner/ThreatWeaver/blob/main/docs/requirements/stakeholder-requirements.md
[trace]: https://github.com/Gronner/ThreatWeaver/blob/main/docs/requirements/requirement-trace.md
[design]: https://github.com/Gronner/ThreatWeaver/blob/main/docs/design/README.md
[decisions]: https://github.com/Gronner/ThreatWeaver/blob/main/docs/adr/README.md
[roadmap]: https://github.com/Gronner/ThreatWeaver/blob/main/docs/roadmap.md
[security]: https://github.com/Gronner/ThreatWeaver/blob/main/SECURITY.md
[changes]: https://github.com/Gronner/ThreatWeaver/blob/main/CHANGELOG.md
