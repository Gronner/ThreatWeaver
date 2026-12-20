# 4. Solution Strategy

<!-- arc42: A short summary of the fundamental decisions and solution strategies that shape the architecture. -->

## Fundamental decisions

| Area | Decision | ADR |
|------|----------|-----|
| Languages | Users write models, rules and assessments in a thin, pure-Python front end. Everything else runs in a Rust core (PyO3). | [0002](../adr/0002-python-modeling-front-end-with-rust-core.md) |
| Model construction | Elements are plain values. A `Model` object is built explicitly from them. There is no global registry. | [0003](../adr/0003-explicit-model-without-global-registry.md) |
| Properties | Typed property schemas are declared as Python classes and converted into Rust schemas for validation. | [0004](../adr/0004-typed-extensible-property-schemas.md) |
| Rules | Rules are declarative expression trees built in Python and evaluated in Rust. No Python callables in v1. | [0005](../adr/0005-declarative-rules-without-python-callables.md) |
| Identity | User-provided element IDs, namespaced by component instance. Canonical threat IDs `<rule-id>@<element-id>`. | [0006](../adr/0006-user-provided-element-ids-with-component-namespaces.md), [0007](../adr/0007-canonical-human-readable-threat-ids.md) |
| Threat granularity | One threat per rule and element. | [0008](../adr/0008-one-threat-per-rule-and-element.md) |
| Assessment | A separate assessment layer, written in Python, keyed by threat ID. | [0009](../adr/0009-separate-model-and-assessment-layers.md) |
| Controls | Controls never suppress threats. They show up in the threat and its treatment. | [0010](../adr/0010-controls-do-not-suppress-threats.md) |
| Treatments | Accept, mitigate, eliminate, transfer. An elimination stays documented after its threat disappears. | [0011](../adr/0011-treatment-decisions-and-documented-eliminations.md) |
| Ratings | Pluggable, data-defined rating schemes; CVSS is built into the core. Residual risk is computed from modified factors. One scheme per model. | [0012](../adr/0012-pluggable-rating-schemes-with-factor-based-residual-risk.md) |
| Standards | A standard-agnostic core. Profiles provide tailoring for specific standards. | [0013](../adr/0013-profiles-on-a-standard-agnostic-core.md) |
| Reporting | PDF only, using an embedded Typst compiler and Graphviz (WebAssembly, via diagraph). | [0014](../adr/0014-pdf-reports-with-embedded-typst.md) |
| Distribution | Python ≥ 3.12, abi3 wheels built with maturin in CI, tested from the installed wheel on every platform, published on PyPI. | [0015](../adr/0015-python-3-12-and-abi3-wheels.md), [0025](../adr/0025-wheel-platform-matrix.md), [0026](../adr/0026-wheel-builds-from-just-recipes.md), [0027](../adr/0027-releases-on-pypi-with-trusted-publishing.md) |
| Domain model | Assets as separate elements, nested trust boundaries, one-way flows with request/response pairing. | [0017](../adr/0017-assets-as-separate-model-elements.md), [0018](../adr/0018-nested-trust-boundaries.md), [0019](../adr/0019-one-way-flows-with-request-response-pairing.md) |
| Entry point | The model is an ordinary Python program. No CLI in v1. | [0020](../adr/0020-python-api-as-sole-entry-point-for-v1.md) |
| Checks | Lints with stable IDs and configurable levels. | [0021](../adr/0021-configurable-lints.md) |

## Mapping of quality goals to approaches

| Quality goal | Approach |
|--------------|----------|
| Usability of the modeling language | Plain Python values, dataclass-style elements, typed property descriptors that type checkers understand, components as ordinary functions. |
| Traceability and stability | Explicit element IDs, deterministic threat IDs, orphan detection, eliminations that stay documented. |
| Extensibility | Typed extension points (element subclasses, property schemas, rules, data-defined rating schemes, profiles, Typst templates) that all work without changing the library. |
| Auditability | Ratings are always computed from recorded factors. Residual risk is a factor modification, never an override. Status is derived, not declared. |
| Performance | The model crosses the Python/Rust boundary once. Rules are data and are evaluated in Rust without callbacks, so they can run in parallel. |

## Processing pipeline

```text
Python front end                         Rust core
────────────────                         ─────────
model elements ─┐                        ┌─▶ validate (schemas, references, IDs)
rules ──────────┼─▶ lower to IR ───────▶ ├─▶ evaluate rules ─▶ threats (canonical IDs)
assessment ─────┘   (one PyO3 call)      ├─▶ merge assessment ─▶ status, orphans
                                         ├─▶ compute ratings and residual risk
                                         ├─▶ run lints
                                         └─▶ analysis result ─▶ Typst + diagraph ─▶ PDF
```
