# 9. Architecture Decisions

<!-- arc42: Important, expensive, large-scale or risky architecture decisions including their rationale. -->

Architecture decisions are recorded as individual architecture decision records
(ADRs) using [Michael Nygard's template](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions)
in [`docs/adr`](../adr/README.md). This chapter gives an overview. The ADRs
themselves are authoritative.

| ADR | Title | Status |
|-----|-------|--------|
| [0001](../adr/0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](../adr/0002-python-modeling-front-end-with-rust-core.md) | Python modeling front end with a Rust core | Accepted |
| [0003](../adr/0003-explicit-model-without-global-registry.md) | Explicit model without a global registry | Accepted |
| [0004](../adr/0004-typed-extensible-property-schemas.md) | Typed, user-extensible property schemas | Accepted |
| [0005](../adr/0005-declarative-rules-without-python-callables.md) | Declarative rules without Python callables | Accepted |
| [0006](../adr/0006-user-provided-element-ids-with-component-namespaces.md) | User-provided element IDs with component namespaces | Accepted |
| [0007](../adr/0007-canonical-human-readable-threat-ids.md) | Canonical, human-readable threat IDs | Accepted |
| [0008](../adr/0008-one-threat-per-rule-and-element.md) | One threat per rule and element | Accepted |
| [0009](../adr/0009-separate-model-and-assessment-layers.md) | Separate model and assessment layers | Accepted |
| [0010](../adr/0010-controls-do-not-suppress-threats.md) | Controls do not suppress threats | Accepted |
| [0011](../adr/0011-treatment-decisions-and-documented-eliminations.md) | Treatment decisions and documented eliminations | Accepted |
| [0012](../adr/0012-pluggable-rating-schemes-with-factor-based-residual-risk.md) | Pluggable rating schemes with factor-based residual risk | Accepted |
| [0013](../adr/0013-profiles-on-a-standard-agnostic-core.md) | Profiles on a standard-agnostic core | Accepted |
| [0014](../adr/0014-pdf-reports-with-embedded-typst.md) | PDF reports with embedded Typst | Accepted |
| [0015](../adr/0015-python-3-12-and-abi3-wheels.md) | Python 3.12 and abi3 wheels | Accepted |
| [0016](../adr/0016-apache-2-0-license.md) | Apache 2.0 license | Accepted |
| [0017](../adr/0017-assets-as-separate-model-elements.md) | Assets as separate model elements | Accepted |
| [0018](../adr/0018-nested-trust-boundaries.md) | Nested trust boundaries | Accepted |
| [0019](../adr/0019-one-way-flows-with-request-response-pairing.md) | One-way flows with request/response pairing | Accepted |
| [0020](../adr/0020-python-api-as-sole-entry-point-for-v1.md) | Python API as sole entry point for v1 | Accepted |
| [0021](../adr/0021-configurable-lints.md) | Configurable lints | Accepted |
| [0022](../adr/0022-verification-of-treatments.md) | Verification of treatments | Accepted |
| [0023](../adr/0023-rules-target-the-type-declaring-their-properties.md) | Rules target the type declaring their properties | Accepted |
| [0024](../adr/0024-rating-scales-as-python-enums-with-rationale.md) | Rating scales as Python enums with rationale | Accepted |
| [0025](../adr/0025-wheel-platform-matrix.md) | Wheel platform matrix | Accepted |
| [0026](../adr/0026-wheel-builds-from-just-recipes.md) | Wheel builds and tests from just recipes | Proposed |
| [0027](../adr/0027-releases-on-pypi-with-trusted-publishing.md) | Releases on PyPI with trusted publishing | Proposed |
| [0028](../adr/0028-cvss-scores-from-the-cvss-crate.md) | CVSS scores from the cvss crate | Proposed |
| [0029](../adr/0029-derived-profiles-and-the-generic-rule-set.md) | Derived profiles and the generic rule set | Proposed |
| [0030](../adr/0030-report-templates-from-facts-and-blocks.md) | Report templates from facts and blocks | Proposed |
| [0031](../adr/0031-performance-target-checked-by-hand.md) | A performance target that is checked by hand | Proposed |
