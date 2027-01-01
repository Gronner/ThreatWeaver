# 11. Risks and Technical Debt

<!-- arc42: Known technical risks and technical debt, ordered by priority. -->

## 11.1 Risks

| # | Risk | Impact | Mitigation |
|---|------|--------|------------|
| R1 | Typst's Rust library API is not stable, and diagraph releases target specific Typst versions. | Upgrades can break report generation. | Pin Typst and diagraph together (Typst 0.15.1 and diagraph 0.3.8 work together). Vendor diagraph. Test PDF generation in CI. |
| R2 | Typst runs plugins in a WebAssembly interpreter (wasmi). Graphviz layout of large graphs may be slow. | Slow report generation for large models. | Measured: 10 to 15 times slower than native Graphviz, about 1 s for 100 elements and 2 to 4 s for 200. The published diagraph build fails from about 250 flows (fixed 16 MiB of memory). The overview diagram is capped at 100 elements or 200 flows. Diagrams per boundary or component are planned after v1. graphviz-pure, a Rust port of Graphviz, is the candidate to switch to once it has matured (see the [roadmap](../roadmap.md) and [ADR-0014](../adr/0014-pdf-reports-with-embedded-typst.md)). |
| R3 | Typing the expression syntax (descriptor overloads, generic element and property types) may hit type checker limitations. | Weaker IDE support, the main quality goal. | Works with pyright (strict), the checker we test with (`test_typing.py`); [ADR-0004](../adr/0004-typed-extensible-property-schemas.md) lists the limits. mypy and pyrefly are best effort (8.6). mypy treats the code after `if FlowProps.encrypted:` as unreachable and reports no misuse there. |
| R4 | Bundling Typst, fonts and Graphviz (WebAssembly) makes the wheels large. | Slower installation. | Measured ([ADR-0014](../adr/0014-pdf-reports-with-embedded-typst.md)): the Linux wheel grows from 1.4 MB to 15 to 18 MB, almost all of it Typst's code, depending on the release profile. With the release profile of `Cargo.toml` the Linux x86_64 wheels are 15.7 to 15.8 MB (7.2). Bundle only the needed fonts. The wheel check rejects wheels above 25 MB. |
| R5 | Bundled third-party licenses (e.g. Graphviz under EPL-2.0) must be honored. | Legal compliance. | Maintain third-party notices. Check every bundled component. |
| R6 | Free-threaded Python builds (3.13t and newer) can't use abi3 wheels. | No parallel engine benefit for free-threaded users. | Build separate wheels later if needed (see the [roadmap](../roadmap.md)). |
| R7 | Restricting rules to declarative expressions may turn out too limiting for real-world rules. | Users can't express needed rules. | Extend the expression vocabulary based on real models. A Python callable escape hatch is on the roadmap. |
| R8 | Entries that still name old threat IDs after a rename become orphans. An `Eliminate` entry counts as eliminated instead. | A rename can look like a successful elimination. | Review eliminations after a rename. The orphan lint suggests candidates. References by object resolve the current IDs (8.3). See the [roadmap](../roadmap.md) for renaming support. |
| R9 | Rejecting a rating class of another scheme statically needs `Profile`, `Model` and `Assessment` generic over the rating class, which type checkers may handle differently. | Type checkers miss ratings of the wrong scheme (SR-RAT-12). | The three classes are generic, and `test_typing.py` checks with pyright (strict) that misuse is rejected. mypy and pyrefly rejected the same misuses in a prototype (8.6). Lowering checks the scheme at runtime, too ([ADR-0024](../adr/0024-rating-scales-as-python-enums-with-rationale.md)). |
| R10 | Typst depends on unmaintained crates and on a `quick-xml` version with denial-of-service advisories, none fixed in the pinned Typst version. | Unmaintained code gets no security fixes. A custom template that loads a crafted CSL style can make report generation hang or run out of memory. | Accepted. Each advisory is ignored in `deny.toml` with its reason (8.13). Upgrade Typst when it drops these crates, and remove the ignores then. [typst#8172](https://github.com/typst/typst/pull/8172) replaces `rustybuzz` and `ttf-parser`. [citationberg#49](https://github.com/typst/citationberg/issues/49) tracks the release with the fixed `quick-xml`, which hayagriva and Typst then have to pick up. Use templates from trusted sources only. |
| R11 | Pull requests build and test only the Linux x86_64 wheel, with the `release-quick` profile and dependencies from a cache that `main` writes ([ADR-0026](../adr/0026-wheel-builds-from-just-recipes.md)). | A change that breaks another platform or only the release profile is merged and found in the next release run. Anything that runs on `main` could tamper with the cache, so the wheel of a pull request may pass or fail wrongly. The cargo tools of a release come from a cache, too, and cargo-cyclonedx writes the released SBOM. | Accepted for fast feedback. The core has no system dependencies. A manual dry run of `release.yaml` before every tag builds all platforms. Releases build the shipped files from scratch, without a Rust or uv cache (7.2). |
| R12 | CVSS scores come from the `cvss` crate, which rounds v4.0 scores differently from FIRST's web calculator for 522 of the 104,976 Base vectors ([ADR-0028](../adr/0028-cvss-scores-from-the-cvss-crate.md)). | Users who compare with FIRST's calculator see a score 0.1 higher for these vectors; none gets another level. We depend on the crate following new CVSS versions and errata. | Accepted and documented (8.6). The tests check our integration and a few published FIRST examples. Dependabot proposes crate updates. |
| R13 | The WebAssembly module of diagraph 0.3.8 contains expat 2.7.5, which has 21 known CVEs (as of January 2027). | The default report can't trigger them. A custom template that passes crafted HTML-like labels to diagraph could make report generation hang or fail. Memory errors stay inside the WebAssembly sandbox. | Accepted (8.13). expat 2.10.0 fixes all of them, but inside the module the fix of CVE-2026-41080 has no effect. [diagraph#65](https://github.com/Robotechnic/diagraph/issues/65) asks for the update. Upgrade the bundled diagraph by hand when it has a newer expat, since Dependabot doesn't watch it. Use templates from trusted sources only. |

## 11.2 Technical Debt

The code was assessed and refactored before 1.0. These items are left:

- **A few functions are long** (`Component.__init__`, `Profile.derive`,
  `Scheme::resolve` and `merge`). They stay on purpose, since no defect is
  behind them.
- **Some tables of the lowering compare classes by equality** (`schemas`,
  `_hints` and `enums` in `_lower/state.py`). If a metaclass makes two asset
  classes equal, the second one has no schema in the IR and a valid model is
  rejected. Python's `typing` mixes up equal classes, too, so property schemas
  and the enums in `Prop[...]` would stay affected.

## 11.3 Open Questions

| # | Question | Resolution |
|---|----------|------------|
| Q1 | How should users record the rule version in assessment entries with the least friction (e.g. explicit argument, or a helper that fills in the current version)? | Postponed together with rule versioning (see the [roadmap](../roadmap.md)). |
| Q2 | Should treatments have a *verified* state backed by evidence references (tests, audits)? | Yes ([ADR-0022](../adr/0022-verification-of-treatments.md)). |
| Q3 | How should a rule target property schemas that only subtypes of its target type have? | Rules target the subtype directly. Unknown properties are a validation error ([ADR-0023](../adr/0023-rules-target-the-type-declaring-their-properties.md)). |
| Q4 | How can rating factors defined as data be exposed to Python as typed values (e.g. generated enums) for type-checked assessments? | Scales are Python enums defined in the front end. Each scheme has a typed rating class, and factor values carry rationales ([ADR-0024](../adr/0024-rating-scales-as-python-enums-with-rationale.md)). |
| Q5 | Which platforms are in the wheel build matrix, and where are releases published? | Platform matrix defined ([ADR-0025](../adr/0025-wheel-platform-matrix.md)). CI runs on GitHub Actions and builds all eight wheels for every release, one on pull requests ([ADR-0026](../adr/0026-wheel-builds-from-just-recipes.md)). Releases are published on PyPI with trusted publishing ([ADR-0027](../adr/0027-releases-on-pypi-with-trusted-publishing.md)). |