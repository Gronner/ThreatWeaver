# Roadmap

This roadmap records where ThreatWeaver is headed, and in particular the
features and decisions we have deliberately **postponed**, so they aren't
forgotten. Items move into the
[stakeholder requirements](requirements/stakeholder-requirements.md) and, where
needed, into [architecture decision records](adr/README.md) once they're
scheduled.

## v1: initial release

The scope of v1 is defined by the
[stakeholder requirements](requirements/stakeholder-requirements.md) and the
[architecture documentation](design/README.md): every Must requirement, and
the Should and Could requirements the
[v1 milestone](milestones/v1/README.md) lists. The Should requirements in
"Planned after v1" below are not part of v1. In short:

- Python front end: elements, typed property schemas, components, assets,
  controls, assumptions, manual threats
- Declarative rules evaluated in the Rust core; `generic` and `simple`
  profiles with STRIDE rules
- Canonical threat IDs, assessment layer, treatments, verification, derived
  status
- Rating schemes: simple, likelihood × impact matrix, custom schemes from the
  combination vocabulary and CVSS v3.1/4.0 (Base metrics; the `generic`
  profile rates with CVSS v4.0, the `simple` profile and models without a
  profile with the simple scheme), with scales as Python enums and a rationale
  per factor value
- Configurable lints, with the initial set in
  [chapter 8.8](design/08_crosscutting_concepts.md), including
  `residual-above-rating` and `mitigation-without-control`
- PDF report with embedded Typst and diagraph; default template with colors and
  charts, and building blocks for custom templates
- abi3 wheels for Python ≥ 3.12 built in CI: Linux x86_64/aarch64 (glibc and
  musl), macOS arm64 and Windows x86_64; Windows arm64 and macOS x86_64 if CI
  makes them cheap ([ADR-0025](adr/0025-wheel-platform-matrix.md))
- Benchmarks for analysis and report generation
- A user guide, and API documentation generated for Python and Rust
- A refactoring before 1.0 as a quality step
- Faster CI pipelines

The [requirement trace](requirements/requirement-trace.md) says which
requirements are done. [The v1 milestone](milestones/v1/README.md) plans the
work that is left in work packages.

A proposed order of implementation (to be refined):

1. **Early spikes** for the riskiest assumptions. All are done. Embedded Typst
   with vendored diagraph works, with a size limit for the overview diagram; the
   result is in [ADR-0014](adr/0014-pdf-reports-with-embedded-typst.md), the
   risks R1, R2 and R4 and
   [docs/spikes/typst-report.md](spikes/typst-report.md). The typing of property
   descriptors and expressions works with pyright
   ([ADR-0004](adr/0004-typed-extensible-property-schemas.md)). mypy and pyrefly
   are best effort (decision 5 of the v1 milestone). The PyO3/maturin abi3 build
   is covered by the project skeleton.
2. Front end data model, lowering to the IR, validation.
3. Rule expressions and engine, threat IDs, `generic` profile.
4. Assessment merge, status, ratings and residual risk. Done for the simple
   scheme; the matrix and CVSS are item 8.
5. Lints. Done, including the two lints about assumptions
   (`unvalidated-assumption`, `treatment-relies-on-invalid-assumption`,
   chapter 8.8).
6. Report data model, DOT generation, default Typst template. Done: the
   entry point is `Analysis.report` (chapter 8.9), with the lint summary and
   the assumptions.
7. CI wheel builds and release process. This includes testing report
   generation on macOS, Windows and musl Linux, since the Typst spike only ran
   on Linux with glibc. Implemented: all eight wheels and the source
   distribution are built and tested from the installed wheel
   ([ADR-0026](adr/0026-wheel-builds-from-just-recipes.md)), and releases go to
   PyPI with trusted publishing
   ([ADR-0027](adr/0027-releases-on-pypi-with-trusted-publishing.md), chapter
   7.2). All eight wheels pass their tests on GitHub, and the first release
   candidate, 0.1.0-rc.1, is published on PyPI as `threatweaverlib`.

The rest of v1, in the order of the
[v1 milestone](milestones/v1/README.md):

8. Rating schemes: the likelihood × impact matrix, custom schemes and CVSS
   v3.1 and v4.0, designed in chapter 8.6 and the
   [worked example](milestones/v1/rating-schemes.md).
9. Model and rule features: assets outside the diagram (one `Asset` class),
   control kinds and `addressed_by`, component namespaces for controls and
   assets, and the request/response pair helper, navigation and lint.
   Designed in chapters 8.1 to 8.4, 8.8 to 8.10 and the
   [worked example](milestones/v1/model-features.md). Done: the report shows
   the pairs, relevant controls and affected assets, too.
10. The `generic` profile with STRIDE per element, and a v1 example model.
11. [Benchmarks](milestones/v1/benchmarks.md) for scenario P1 and the report.
    Done: `just bench` and the first results. The target follows in item 13.
12. Acceptance tests for the gaps the milestone lists, and the missing design
    sections 5.3 and 8.11. Done.
13. Refactoring as a quality step, before the user documentation. Done: the
    performance target for P1, 0.5 s.
14. User guide and generated API documentation.
15. Release candidates and 1.0, with the stability policy.
16. Faster CI pipelines (wheel builds and tests above all). It depends on
    nothing and speeds up the rest, so it comes first. Implemented: pull
    requests build one cached quick wheel, releases all eight from scratch
    (7.2); the times on GitHub are measured after the merge.
17. Colors and charts in the default report
    ([chapter 8.9](design/08_crosscutting_concepts.md#colors-and-charts)). It
    comes before the refactoring (item 13). Done.
18. [Building blocks](milestones/v1/report-blocks.md) for report templates: one
    function for each part of the report. It comes before the refactoring
    (item 13). Done.

### M0: vertical slice

**Status: done.** The state of the repository at the M0 release is this
milestone. What it implements and what it left out is listed below.

The first implementation milestone is a thin slice through the whole pipeline
that tests the riskiest design assumptions on a small model. It's not a subset
of v1 to ship. The design may change based on what it shows, and chapter 8 and
the affected ADRs get amended accordingly (accepted ADRs may be amended in
place before 1.0).

The reference model was a web shop with a component, two boundaries and four
STRIDE rules. It lives on as the test fixture described in
[`tests/data/webshop.md`](../tests/data/webshop.md). The design questions the
slice answered are in chapter 8 and the ADRs.

In scope:

- maturin/PyO3 abi3 build (`cp312-abi3`) with a `_core` module that exposes one
  `analyze` call;
- Python front end: elements, flows, one component, boundaries, data assets,
  typed property descriptors including one extended schema, checked with
  pyright;
- lowering to a versioned IR and validation of IDs and references;
- rules engine with the expression vocabulary needed for the four rules, the
  canonical threat IDs and parallel evaluation with the GIL released;
- a minimal `Control` (ID, name, description, attached to elements), so that a
  treatment can reference a control;
- assessment merge with one simple rating scheme (`enum.Enum` scale with
  rationale), treatments, derived status and orphan detection, with threats
  referenced by ID string or by rule and element objects;
- results readable from the opaque `Analysis` handle as Python objects or plain
  text.

Out of scope: PDF report and Typst, CVSS and matrix rating schemes, lints,
profiles beyond a minimal `generic` stub, controls beyond what the example
needs, CI wheel builds.

Parts of v1 that M0 left out, all done since (the
[v1 milestone](milestones/v1/README.md) traces them):

- in work package 3: the `generic` profile with STRIDE per element (15 rules),
  `Profile.derive` and a `template` on `Profile`
  ([ADR-0029](adr/0029-derived-profiles-and-the-generic-rule-set.md)), and the
  two examples in `examples/`;
- in work package 2: the pair helper and rule navigation to the counterpart of
  a flow ([ADR-0019](adr/0019-one-way-flows-with-request-response-pairing.md)),
  the lint for pairs whose flows don't run in opposite directions, controls
  beyond the minimal `Control` (control kinds, component namespaces for control
  IDs) and `addressed_by` on rules;
- in work package 1: `Profile`, `Model` and `Assessment` generic over the
  rating class, so that pyright rejects a rating class of another scheme
  ([ADR-0024](adr/0024-rating-scales-as-python-enums-with-rationale.md)). M0
  checked this during lowering.

The Typst and diagraph spike ran separately and didn't block M0. Its result
is in [ADR-0014](adr/0014-pdf-reports-with-embedded-typst.md).

M0 is done when:

- the example model yields exactly the four expected threats, in a
  deterministic order and with the expected non-matches;
- the example assessment yields the expected statuses, orphans and text
  output, and every variation of the fixture gives its expected
  result;
- the property API type-checks cleanly under pyright;
- a Python wheel builds locally and the example runs from it;
- the open questions of the design are answered, and the findings are written
  back into the design documents.

## Maintenance with a deadline

| Item | Due | Description | Notes |
|------|-----|-------------|-------|
| Move off the macOS 15 runners | Before November 1, 2027 | Change the runners of the macOS wheels from `macos-15` to `macos-26` and from `macos-15-intel` to `macos-26-intel` (matrix in `wheels.yaml`, the runner table in 7.2), then do a dry run of `release.yaml`. | GitHub deprecates the macOS 15 images on August 2, 2027 (longer queue times), lets their jobs fail during brownouts from November 1 to 24 and retires them on November 29, 2027 ([announcement](https://github.com/actions/runner-images/issues/15456)). The wheel tag `macosx_15_0` comes from the deployment target in the `justfile` and doesn't change with the runner, but the wheels are then no longer tested on the oldest macOS they support. |

## Planned after v1

| Item | Description | Notes |
|------|-------------|-------|
| ISO/SAE 21434 profile | Element types, asset extensions with damage scenarios, impact (S/F/O/P) and attack feasibility rating, report template | SR-RAT-05. Not scheduled yet. |
| IEC 62443 profile | Zones/conduits vocabulary, security levels (SL-T, SL-C), owner-defined risk matrix | SR-RAT-06. Not scheduled yet. |
| CVSS Threat, Environmental and Supplemental metrics | Rate with CVSS-BT, CVSS-BE and CVSS-BTE (v4.0) and the Temporal and Environmental scores (v3.1), and show the Supplemental metrics of v4.0 | SR-RAT-07.3. v1 rates with the Base metrics only (chapter 8.6). The `cvss` crate already computes the other groups ([ADR-0028](adr/0028-cvss-scores-from-the-cvss-crate.md)). Needs factors that can stay Not Defined. |
| Structured result export | JSON export of the analysis result | SR-RPT-07. Uses the report data model. |
| DOT export | The DOT text of the overview diagram, to render with a system Graphviz in any format and without the size limit | The core generates the DOT for the report anyway. |
| Diagram-only export | The overview diagram as a PDF (and perhaps SVG) of its own, for use outside the report | Compiles a document with only the diagram. SVG needs the `typst-svg` crate, whose size isn't measured. |
| Layout with graphviz-pure | Replace diagraph by graphviz-pure, a port of Graphviz to Rust, once it has matured | 20 to 30 times faster with the same layouts, no memory limit. Young project, and it links EPL-2.0 code into the native module ([spike](spikes/typst-report.md)). |
| Hierarchical diagrams | One diagram per top-level boundary or component, linked from an overview, for models above the size limit of the single overview diagram | Layout in WebAssembly is slow and fails for large graphs, and large diagrams are hard to read ([ADR-0014](adr/0014-pdf-reports-with-embedded-typst.md), risk R2). |

## Postponed features

| Item | Description | Context |
|------|-------------|---------|
| Short threat IDs with lock file | Short, stable aliases (e.g. `TM-0042`) mapped to canonical threat IDs in a lock file committed to version control. Append-only; retired IDs are never reused. | Canonical IDs only for now ([ADR-0007](adr/0007-canonical-human-readable-threat-ids.md)). |
| Rule versioning and re-review | Rules get a version. Each assessment entry records the rule version it was made against (e.g. `a.threat("...", rule_version=1)`). If the current version differs, the threat is flagged "needs re-review" and a lint reports it. Rules keep a short changelog (e.g. `changes={2: "Now also matches UDP flows"}`) so the lint can say what changed. Threat IDs stay version-free. | Postponed as too cumbersome for v1. Until then, revised rules don't automatically trigger a review of existing assessment entries. |
| Assessment skeleton generation | Write Python assessment entries for all unassessed threats to a file (e.g. `analysis.write_assessment_skeleton("todo.py")`), so users don't have to type threat IDs by hand. Would also fill in rule versions once rule versioning exists. | Proposed together with rule versioning. Useful on its own. |
| Bulk assessment | Apply a rating or treatment to many threats through a selector (e.g. "accept all threats against external entity X"), with individual entries taking precedence. | Postponed in favor of per-threat entries. Also reduces the effort of assessing threats covered by controls ([ADR-0010](adr/0010-controls-do-not-suppress-threats.md)). |
| Python callable rules | An escape hatch for conditions the expression vocabulary can't express. Slower, and prevents parallel evaluation for these rules. | Left out of v1 ([ADR-0005](adr/0005-declarative-rules-without-python-callables.md)). |
| CLI wrapper | A command-line interface (e.g. `threatweaver check/report model.py`) on top of the Python API. | Python API only in v1 ([ADR-0020](adr/0020-python-api-as-sole-entry-point-for-v1.md)). |
| Threat library import | Import threats or threat catalogs from external libraries (e.g. CAPEC, MITRE ATT&CK) as rules or manual threats. | Out of scope for now. Rules and manual threats are written in Python. |
| OTM export | Export to the Open Threat Model format for interoperability with other tools. | Future goal. |
| Rename detection for eliminations | Report why an `Eliminate` entry's threat is gone (unknown element, unknown rule, rule doesn't match) and suggest current threat IDs, as for orphans. After a rename, the old entry silently becomes *eliminated* while the renamed element's threat is *identified*. | Left out of the v1 design. Until then, the `unassessed-threat` lint and review are expected to catch it. |
| Automatic element IDs | Revisit user-provided element IDs, e.g. generated or derived IDs, or assisted renaming that re-keys assessment entries. | User-provided IDs for now ([ADR-0006](adr/0006-user-provided-element-ids-with-component-namespaces.md)). |
| Additional report formats | Formats other than PDF (e.g. HTML). | PDF only for now ([ADR-0014](adr/0014-pdf-reports-with-embedded-typst.md)). |
| Bundled plotting package | Vendor lilaq, so that custom templates can plot without copying packages. | Left out of v1: six packages, pre-1.0, and the default report draws its own charts (decision 7 of the [v1 milestone](milestones/v1/README.md)). Until then, template authors copy it into their template directory ([chapter 8.9](design/08_crosscutting_concepts.md#other-typst-packages)). To be reconsidered if they ask for it. |
| Free-threaded Python wheels | Separate wheels for free-threaded CPython builds (3.13t and newer), which can't use abi3 wheels. | [ADR-0015](adr/0015-python-3-12-and-abi3-wheels.md). |
| pyrefly as type checker | Test the typing with pyrefly instead of, or next to, pyright. It is fast, and the typing prototype of the rating classes passes it with the same errors as pyright. | pyright is the checker we test with; mypy and pyrefly are best effort (chapter 8.6, decision 5 of the [v1 milestone](milestones/v1/README.md)). |
| Licensing review | Reconsider copyleft (e.g. AGPL) or dual licensing to protect against proprietary integration without contribution. Dual licensing would require contributor agreements, ideally introduced before significant outside contributions. | Apache-2.0 for now ([ADR-0016](adr/0016-apache-2-0-license.md)). |

## Far future

| Item | Description | Context |
|------|-------------|---------|
| Multi-hop path rules | Rules over paths through the graph (e.g. "untrusted data reaches a data store without passing a validating process"). | Hard to express generically and specific to individual systems. Until then, such cases are expected to be found in manual review and recorded as manual threats. |