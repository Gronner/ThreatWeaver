# Architecture Decision Records

This directory contains ThreatWeaver's architecture decision records (ADRs).
They use the format described by Michael Nygard in
[Documenting Architecture Decisions](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions).
[Chapter 9](../design/09_architecture_decisions.md) of the architecture
documentation links here.

## Writing a new ADR

1. Copy [`template.md`](template.md) to `NNNN-short-title.md`, using the next
   free number.
2. Fill in context, decision and consequences, and set the status to
   *Proposed*.
3. Add the ADR to the index below.
4. Once agreed, set the status to *Accepted*.

Until version 1.0 is released, accepted ADRs may be amended in place. From
version 1.0 on, they are immutable except for their status. To change a
decision, write a new ADR and set the old one's status to *Superseded by ...*.

## Index

| ADR | Title | Status |
|-----|-------|--------|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-python-modeling-front-end-with-rust-core.md) | Python modeling front end with a Rust core | Accepted |
| [0003](0003-explicit-model-without-global-registry.md) | Explicit model without a global registry | Accepted |
| [0004](0004-typed-extensible-property-schemas.md) | Typed, user-extensible property schemas | Accepted |
| [0005](0005-declarative-rules-without-python-callables.md) | Declarative rules without Python callables | Accepted |
| [0006](0006-user-provided-element-ids-with-component-namespaces.md) | User-provided element IDs with component namespaces | Accepted |
| [0007](0007-canonical-human-readable-threat-ids.md) | Canonical, human-readable threat IDs | Accepted |
| [0008](0008-one-threat-per-rule-and-element.md) | One threat per rule and element | Accepted |
| [0009](0009-separate-model-and-assessment-layers.md) | Separate model and assessment layers | Accepted |
| [0010](0010-controls-do-not-suppress-threats.md) | Controls do not suppress threats | Accepted |
| [0011](0011-treatment-decisions-and-documented-eliminations.md) | Treatment decisions and documented eliminations | Accepted |
| [0012](0012-pluggable-rating-schemes-with-factor-based-residual-risk.md) | Pluggable rating schemes with factor-based residual risk | Accepted |
| [0013](0013-profiles-on-a-standard-agnostic-core.md) | Profiles on a standard-agnostic core | Accepted |
| [0014](0014-pdf-reports-with-embedded-typst.md) | PDF reports with embedded Typst | Accepted |
| [0015](0015-python-3-12-and-abi3-wheels.md) | Python 3.12 and abi3 wheels | Accepted |
| [0016](0016-apache-2-0-license.md) | Apache 2.0 license | Accepted |
| [0017](0017-assets-as-separate-model-elements.md) | Assets as separate model elements | Accepted |
| [0018](0018-nested-trust-boundaries.md) | Nested trust boundaries | Accepted |
| [0019](0019-one-way-flows-with-request-response-pairing.md) | One-way flows with request/response pairing | Accepted |
| [0020](0020-python-api-as-sole-entry-point-for-v1.md) | Python API as sole entry point for v1 | Accepted |
| [0021](0021-configurable-lints.md) | Configurable lints | Accepted |
| [0022](0022-verification-of-treatments.md) | Verification of treatments | Accepted |
| [0023](0023-rules-target-the-type-declaring-their-properties.md) | Rules target the type declaring their properties | Accepted |
| [0024](0024-rating-scales-as-python-enums-with-rationale.md) | Rating scales as Python enums with rationale | Accepted |
| [0025](0025-wheel-platform-matrix.md) | Wheel platform matrix | Accepted |
| [0026](0026-wheel-builds-from-just-recipes.md) | Wheel builds and tests from just recipes | Accepted |
| [0027](0027-releases-on-pypi-with-trusted-publishing.md) | Releases on PyPI with trusted publishing | Accepted |
| [0028](0028-cvss-scores-from-the-cvss-crate.md) | CVSS scores from the cvss crate | Accepted |
| [0029](0029-derived-profiles-and-the-generic-rule-set.md) | Derived profiles and the generic rule set | Accepted |
| [0030](0030-report-templates-from-facts-and-blocks.md) | Report templates from facts and blocks | Accepted |
| [0031](0031-performance-target-checked-by-hand.md) | A performance target that is checked by hand | Accepted |
| [0032](0032-wrap-long-words-with-a-native-function.md) | Wrap long words with a native function | Accepted |
| [0033](0033-stability-policy-from-1-0-on.md) | Stability policy from 1.0 on | Accepted |
| [0034](0034-documentation-with-sphinx-on-github-pages.md) | Documentation with Sphinx on GitHub Pages | Accepted |
