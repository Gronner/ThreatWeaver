# v1 Milestone

**Status: planned.** This document plans the work that is left until
ThreatWeaver 1.0. The [requirement
trace](../../requirements/requirement-trace.md) says which requirements are
done. The [roadmap](../../roadmap.md) links both.

Each work package below becomes a task of its own that starts with a plan, as
the lints, assumptions, manual threats and CI wheels did. Where a package
needs design work first, it says so.

## Scope

v1 contains every **Must** requirement, and the **Should** and **Could**
requirements that are already done or listed here:

- in v1: SR-ASM-12, SR-CHK-04, SR-RPT-08, SR-DIST-08, SR-DIST-09, SR-DIST-10;
- after v1, as planned in the roadmap: SR-RAT-05 (ISO/SAE 21434), SR-RAT-06
  (IEC 62443), SR-RAT-07.3 (the CVSS metric groups beyond the Base metrics)
  and SR-RPT-07 (structured export). They stay in the requirements, since
  they are planned and not postponed.

Five steps aren't requirements but are part of v1 all the same: a refactoring
before 1.0 as a quality step (work package 7), benchmarks for scenario P1 and
report generation (work package 4), faster CI pipelines (work package 10),
colors and charts in the default report (work package 11), and building blocks
for report templates (work package 12).

## State of the requirements

The [requirement trace](../../requirements/requirement-trace.md) says for each
requirement and each quality scenario whether it is done, what shows it and what
is missing.

## Work packages

The order follows the dependencies: the rating schemes change the IR, and the
profile builds on the rating schemes and the model features. The first release
candidate, 0.1.0-rc.1, ran the tag-only release jobs; further candidates (work
package 9) can be published at any time. Faster pipelines (work package 10)
depend on nothing and speed up every other package, so they come first. Colors
and charts in the report (work package 11) and the building blocks for
templates (work package 12) come before the refactoring (work package 7), which
uses the report bytes as its safety net.

### 1. Rating schemes

The likelihood × impact matrix (SR-RAT-04), then CVSS v3.1 and v4.0 (SR-RAT-07),
with the numeric risk value (SR-RAT-02.3), residuals that change single factors,
the lints and the report. Also the remaining items of 8.6: a model that chooses
another scheme than its profile's (SR-RAT-09), custom schemes from the
combination vocabulary (SR-RAT-08), and `Profile`, `Model` and `Assessment`
generic over the rating class, which 8.6 plans together with the matrix scheme
(SR-RAT-12). mypy and pyrefly are best effort (decision 5). IR version 6.

**Design first.** Chapter 8.6 specifies the simple scheme only. Not specified
yet:

- the configuration of a matrix (scales, cells, level mapping) and the scheme
  object;
- the combination vocabulary (Sum, Max, Min, Lookup, Matrix, Thresholds):
  semantics, rounding, boundaries, IR encoding (8.10 defers it to "the next
  version bump");
- CVSS: metrics and scales, input as fields or as a vector string, the score,
  the score-to-level thresholds, which metric groups of v4.0 count, which
  metrics a residual may change, and how the Python enums are generated from
  the core (8.6);
- where the numeric value goes in the result, the views and the report data;
- the level of an elimination for schemes that compute their level;
- whether schemes share one level scale (8.6 expects `RiskLevel` to be
  reworked) and how report statistics compare levels;
- the type parameters of the generic classes and how the views type `level`.

So the package starts with a design change to 8.6, 8.10 and a worked example
in this folder, reviewed before the code, as the assessment was for the first
milestone. The design is in chapter 8.6 and
[ADR-0028](../../adr/0028-cvss-scores-from-the-cvss-crate.md), the worked
example, its variations and the order of the implementation in
[rating-schemes.md](rating-schemes.md).

### 2. Model and rule features

- Assets outside the diagram (SR-MOD-06, SR-GEN-04, ADR-0017): one `Asset`
  class instead of `Asset` and `DataAsset`. Elements name the assets they
  affect (`assets=[...]`) next to the ones a flow carries or a data store
  stores, `Model(assets=[...])` adds unnamed ones, rules navigate with
  `Element.assets` and `of_type`, and `relates_to` and properties can reference
  them. Standards-specific asset classes (a safety asset) are subclasses that
  the ISO/SAE 21434 and IEC 62443 profiles ship. The core ships none, the
  worked example has one.
- Controls: `kinds` (the six security properties, coarse on purpose) and
  `evidence` on a control, `addressed_by` on rules with the STRIDE default, and
  `Threat.relevant_controls` (8.4, SR-GEN-07). Component ownership of controls
  and assets (`Component(controls=, assets=)`), so that component functions
  that create them can be instantiated twice (SR-ID-02, 8.1, 8.3).
- Request/response pairs (ADR-0019): `request_response(...)`, navigation with
  `Flow.pair.where(...)` and `Flow.pair.is_set()` in rule conditions (8.4), the
  lint `paired-flows-not-opposite`, and pairs shown together in the report
  (8.1, 8.9).

**Done** (merged into `main`, December 2026): the changes were pairs, assets,
component ownership, control kinds and the report, each on its own bookmark.
The requirement trace says which tests show each requirement.

IR version 7, report data format version 6. The design is in chapters 8.1, 8.3
and 8.4, with changes to 8.5 and 8.8 to 8.10, and in
[model-features.md](model-features.md), the worked example with its variations
and the order of the implementation. Decided by the maintainer on 2026-12-20:
one `Asset` class, explicit component ownership, `Flow.pair.where`, one IR
bump for the package, and only one pair lint.

### 3. Profiles and the v1 example

The design is in chapter 8.7 (with small changes to 8.4, 8.8 and 8.9),
[ADR-0013](../../adr/0013-profiles-on-a-standard-agnostic-core.md) (amended),
[ADR-0029](../../adr/0029-derived-profiles-and-the-generic-rule-set.md) and
[profiles.md](profiles.md), the rule table, the two worked examples, 35
variations and the order of the implementation. No IR change (IR 7, report
data format 6). Decided by the maintainer on 2026-12-21: STRIDE per element
after Shostack with 15 rules, reminders for processes and external entities,
no new properties, new rule IDs `STRIDE.<letter>.<element-type>`,
`Profile.derive`, a `template` on `Profile`, lint defaults for the built-in
profiles, and a second example with CVSS.

- The `generic` profile with STRIDE per element (SR-GEN-05, 8.7): rules for
  every element type and the STRIDE categories that apply to it, rated with
  CVSS v4.0, and lint defaults. The `simple` profile has the same rules and
  the simple scheme.
- What a `Profile` carries (SR-PRF-02, decision 2): a `template`. Overriding
  parts of a profile with `Profile.derive` (SR-PRF-03, 8.7, ADR-0013,
  ADR-0029).
- A v1 example model like the web shop fixture: the generic profile, a
  component used twice, a request/response pair, assets outside the diagram, a
  control with a kind, an assumption, a manual threat and an assessment with
  the matrix scheme, with its expected threats and report. It is the
  acceptance test of v1 and the running example of the user guide. A second,
  smaller example rates with CVSS.
- The examples live in `examples/` (`locker_shop.py`, `web_shop_cvss.py`, with
  an `examples/README.md`), so that users find them. They aren't in the wheel or
  the sdist. The tests import them (`test_v1_examples.py`).

### 4. Benchmarks

The [benchmark design](benchmarks.md) specifies the workloads, measurements,
acceptance tests and order of implementation. Measure the public `analyze`
call on 2,000 DFD elements including flows and 500 rules, and the default
report on 100 nodes with the diagram and 2,000 nodes without it. Run the
release benchmarks by hand, not in CI. Verify the measurements and record
observations for work package 7 without choosing optimizations or a target.

**Done** (December 2026): the workloads, the `just bench` recipe, the report
measurements and the [results](benchmarks.md#results), flamegraphs and fixes for
the two dominant costs they showed. Work package 7 set the target.

### 5. Acceptance tests

**Done** (December 2026): tests for the gaps the trace found, where no other
package closes them:

- T1 and SR-ID-03.3: revising a rule's title, description or condition, and
  adding or removing unrelated elements, keeps the IDs and the attached
  entries;
- U3: three duplicate IDs and one dangling reference in one run;
- E1: a `DataStore` subclass with its own properties is matched by the
  existing `DataStore` rules;
- SR-USE-01: a model file runs as `python model.py`;
- SR-RPT-04: the "Verified" and "Treated, not verified" rows of the status
  section;
- SR-DIST-04 and O1: the wheel tests of the Linux images run without network
  (7.2).

### 6. Missing design sections

**Done** (December 2026): chapter
[5.3](../../design/05_building_block_view.md#53-level-3) describes the inside of
the lowering, the analysis pipeline, the rating and the report, and chapter
[8.11](../../design/08_crosscutting_concepts.md#811-error-handling-and-diagnostics)
the exceptions, the stages that raise them, the mistakes that raise at once and
panics. They describe the code as it is, so the refactoring can rely on them.
Decided by the maintainer on 2026-12-22: messages name IDs and not the place in
the Python source.

### 7. Refactoring (quality step)

Before 1.0, after the features and before the user documentation, so the guide
describes the final API. It may change everything, the public Python API
included, since there is no stable release yet.

It starts with an assessment, not with edits: module sizes, duplication,
long functions, unclear names, test structure and repeated fixtures (e.g. the
hand-written IR), in Python and Rust. The result is a list of findings with
cost and benefit, and the maintainer picks the ones to do. Rules for the
edits: one finding per change, every change green, the golden files and the
report bytes as the safety net unless a finding changes them on purpose.
The baseline and the findings are in [refactoring.md](refactoring.md).

One change was decided before (by the maintainer, 2026-12-22), to meet scenario
U1, and is done: a misspelled property is a problem that names the element,
whether it is given to the constructor of the schema or assigned later. Lowering
reports it, since it knows the element a schema object belongs to. The same goes
for the properties of assets (8.2).

Capture a baseline with `just bench` right before changing the code (it also
measures the charts of work package 11 for the first time) and include
observations from [work package 4](benchmarks.md) in the assessment. Repeat the
measurements after refactoring. Done: P1 went from 0.585 to 0.302 s
([results](refactoring.md#benchmark-after-session-4)), and chapter 10 has the
target of 0.5 s and the manual check before a release.

### 8. User documentation

- A user guide in Markdown (SR-USE-03, chapter 2): getting started, concepts
  (model, rules, assessment, rating, lints, report), how-tos (element types,
  rules, rating schemes, profiles, templates, lints in CI), built on the v1
  example. Its examples run as tests. The how-to for templates composes a report
  from the building blocks (work package 12) and has a section on using other
  Typst packages, e.g. for plots (decision 7, 8.9): copy the package and
  everything it imports into the template directory, change the `@preview/...`
  imports to paths in that directory, and mind the license of the package. The
  how-to for rating schemes shows what to do about the finding
  `lint-config-not-applicable`, which a scheme with its own level scale gets on
  a built-in profile: `Model(lints=LintConfig(untreated_risk_above=...))`.
- A Python API reference generated from the docstrings and stubs
  (SR-USE-02.1) with Sphinx (decision 1). Missing docstrings are written
  first.
- Rust API documentation with `cargo doc` for contributors (SR-USE-02.2), with
  the `missing_docs` lint.
- A docs build in CI, and versioned docs on GitHub Pages (decision 6).
- `AGENTS.md` stays untracked until this package is done. Then decide whether it
  becomes part of the repository.

### 9. Release 1.0

- Release candidates through `release.yaml` (chapter 7.2). The first one,
  0.1.0-rc.1, is published: it ran the tag-only jobs (PyPI with attestations,
  the GitHub release, Dependency-Track) and made SR-DIST-01 and SR-DIST-07 to
  10 true. Its release notes also list four documentation commits that
  aren't in the release (the changelog was generated on top of them).
- The stability policy (decision 4), the ADRs still *Proposed* decided, and
  the step from "amended in place" to "superseded" for ADRs.

### 10. Faster CI pipelines

The pipelines slow down testing and merging: a pull request that touches the
native code waits about 22 minutes for `wheels.yaml` and 7 for `ci.yaml`, and
a release takes about 45 minutes. Medians of the last six successful runs
(December 2026):

| Workflow / job | Time | Of which |
| --- | --- | --- |
| `wheels.yaml`, wall clock | 22 min | sdist, then the Linux x86_64 wheel, then the other seven in parallel |
| Wheel macOS x86_64 | 14.5 min | 12.4 min build |
| Wheel Windows x86_64 / arm64 | 11.7 / 10.6 min | 9.2 / 7.9 min build |
| Wheel macOS arm64 | 8.5 min | 7.1 min build |
| Wheels Linux (four) | 6–7 min | about 5 min build, 1–1.5 min test in the container |
| Wheel from the sdist | 5.6 min | |
| `ci.yaml` Test (Python 3.12) | 6.7 min | 3.2 min `just setup`, 3.0 min `just test` |
| `release.yaml`, wall clock | 45 min | 26 min for the tag run of 0.1.0-rc.1; the two manual dry runs (46 and 53 min) waited about 17 min for the wheels run of the push to `main` (same concurrency group) |

The time goes into compiling: the release profile uses fat LTO, one codegen
unit and `opt-level = "s"`, the wheel workflows use no cache (7.2), and the
staged gate puts one Linux build before the slowest ones. The tests of a wheel
take about a minute.

The package starts with a plan that weighs the options against what they cost
in confidence or supply-chain safety, for example:

- a faster profile for wheels on pull requests (thin LTO, more codegen units),
  with the release profile kept for `main` and tags;
- a Rust cache for wheel builds on pull requests, never in `release.yaml`
  (7.2 and ADR-0026 exclude caches today, so this amends them);
- fewer platforms on pull requests (e.g. one per operating system) and the
  full matrix on `main`, before a merge or for tags, which touches ADR-0025 and
  ADR-0026;
- a different gate: all wheels at once, or gated on lint and the tests instead
  of a first wheel;
- in `ci.yaml`, not building the native module twice (`just setup` and
  `maturin develop` in `just test`), and caching the dev environment;
- faster runners or a merge queue, if the free ones aren't enough.

The target is set in the plan, e.g. pull-request feedback in about 10 minutes.
Each measure is measured before and after on GitHub, and chapter 7.2 and the
affected ADRs are updated with it.

Measured locally (Rust 1.100.1, two cores per build, close to a GitHub
runner: the cold release build took 5.1 min against 4.8 min there), the
causes were:

- `just setup` built the editable install with the release profile, a full
  fat-LTO build, before `just test` built the module again in debug.
- The debug tests ran unoptimized Typst: 110 s of Rust unit tests and 68 s of
  pytest.
- In the release build of the Linux wheel (305 s), the dependencies take
  142 s and the core with fat LTO 161 s. One codegen unit costs nothing under
  fat LTO (298 s with 16); thin LTO takes 208 s, no LTO about 224 s. Without
  LTO and with cached dependencies only the core is compiled: 9 s.
- macOS x86_64 was the slowest runner on its own (12.9 min build).

Decided by the maintainer and implemented (7.2,
[ADR-0026](../../adr/0026-wheel-builds-from-just-recipes.md), R11 in chapter
11):

- release builds only for releases (and later the benchmarks); pull requests
  and pushes to `main` build the Linux x86_64 wheel only, with the
  `release-quick` profile and the dependencies cached (written on `main`), so
  failures on other platforms show up in a release run or the manual dry run
  before the tag, which the release process now asks for;
- the source distribution and `just lint` gate the wheel builds;
- the editable install uses the dev profile, and dependencies are built with
  `opt-level = 1` in dev builds (locally: unit tests 110 to 16 s, pytest 68 to
  35 s);
- the notices check caches the downloaded crates, and a release restores its
  cargo tools from the cache instead of compiling them.

Merge queues need a repository owned by an organization, and larger runners
a paid plan, so neither is used.

Target: on pull requests with a warm cache, `wheels.yaml` takes at most
10 minutes and `ci.yaml` at most 4 (wall clock), the median of the first five
pull-request runs after the merge, read from the GitHub API. Runs after a
`Cargo.lock` change (partial cache) are reported separately. The estimate is
about 5 and 3 minutes; it is not measured yet.

### 11. Colors and charts in the default report

**Done** (December 2026). Decision 7 says what and why, chapter
[8.9](../../design/08_crosscutting_concepts.md#colors-and-charts) describes it.
It ran before work package 7:

- a palette by rank for the risk levels, an accent color for bars and lint
  levels, and a gray palette, as `palette` arguments of the sections;
- in the status section a progress bar, bars in the three tables and the matrix
  as heat maps before and after treatment;
- `Analysis.report(diagram_risk_colors=...)`. The core provides the DOT in
  pieces that name a level where a color belongs, and the highest level per
  element (report data format 7). The arrows are slightly thicker than the black
  ones and pale colors are darkened on them (decided by the maintainer on
  2026-12-22: the line instead of the label carries the color, the labels name
  the level, and an element with a rated and an unrated threat has the color of
  the rated one, which the legend explains).

The report wasn't benchmarked in this work package. In the prototype, the report
for 2,000 nodes took 8.4 to 9.0 s without charts and 8.7 to 8.8 s with them. The
baseline of work package 7 measures the final report (decided by the maintainer
on 2026-12-22).

### 12. Building blocks for report templates

**Done** (December 2026). The [design document](report-blocks.md) has the
decisions, the worked example and the tests, and chapter
[8.9](../../design/08_crosscutting_concepts.md#building-blocks) the spec. It ran
before work package 7 and its baseline, since it settles the interface of the
template package that the refactoring and the user guide build on:

- one function for each of the 23 parts of the report (tables, charts, diagram,
  threat details), which a custom template can place anywhere
  (`report/tests/blocks.rs`);
- the sections of the default template are built from them. The default reports
  of the example models have the same bytes as before (compared by hand), and
  the golden texts didn't change;
- each threat in the report data says whether it is `open` (format 8), so that
  a template can select the open threats without repeating the rule;
- the threats are sorted by element in a plain loop. The function per element
  that captured the table of all threats is gone, which makes the report for
  2,000 nodes about a third faster (11.7 to 7.7 s in a debug build);
- an example template that composes a short status report
  (`examples/templates/status-report/`).

## Done when

- every requirement in scope is *done* in the
  [requirement trace](../../requirements/requirement-trace.md);
- P1 is checked manually before release against the target set in work
  package 7; every other quality scenario is shown by a test;
- the v1 example gives its expected threats, statuses and report, from an
  installed wheel on every platform of the matrix;
- the default report has the colors and charts of work package 11, and a
  template can compose a report from the blocks of work package 12;
- the refactoring findings the maintainer chose are applied;
- the user guide and both API references build in CI, and the guide's
  examples run as tests;
- chapter 5.3 and 8.11 are written, and the decisions left to work packages
  are made;
- a release candidate is published on PyPI and installs and runs on a machine
  without Rust, Graphviz, TeX and network access beyond the package index;
- the pipelines meet the time target set in work package 10.

## Decisions

Decided by the maintainer on 2026-12-19:

1. **Sphinx for the documentation.** The Python API reference is generated
   with Sphinx; the guide is Markdown pages read by MyST (chapter 2). Sphinx is
   mature and widespread and has cross-references (`objects.inv`); the MkDocs
   line was the alternative, but MkDocs 1.x has had no release since 2024,
   Material for MkDocs reaches its end of life in May 2027 and Zensical is
   still at 0.0.x. Autodoc reads reStructuredText docstrings and ours follow
   Markdown conventions (single backticks), so work package 8 either converts
   the docstrings or uses a MyST docstring extension. An ADR records the
   choice in work package 8, together with the hosting (decision 6).
2. **A profile carries a report template.** `Profile` gets a `template`, which
   `Analysis.report` uses when it is given no `template` of its own; an
   explicit `template=` overrides the profile's, so customization stays
   possible. Element types, property schemas and asset types stay classes the
   profile package exports. Work package 3 implements it and amends 8.7 and
   ADR-0013 (SR-PRF-02).
3. **Flows cross boundaries as a boolean.** Rules read `crosses_boundary`; the
   core doesn't derive a list of crossed boundaries. Chapter 8.1 and ADR-0018
   say so now. A rule over a specific boundary would need a new decision.
4. **The stability policy for 1.0 is decided in work package 9**: semantic
   versioning of the Python API; which formats are public (the report data
   and the template interface; the IR stays internal); how deprecations work;
   accepted ADRs are superseded instead of amended from 1.0 on.
5. **pyright is the type checker we test with; mypy and pyrefly are best
   effort** (decided in work package 1, 2026-12-20). A prototype of the
   generic rating classes passes all three with the same errors, but mypy
   (2.5.0, strict) reports eight errors in the package and treats the code
   after `if FlowProps.encrypted:` as unreachable, so its users miss those
   errors. Running a second checker in CI would mean a second ignore comment
   on every misuse line of `test_typing.py`. A later switch to pyrefly is on
   the [roadmap](../../roadmap.md).
6. **GitHub Pages hosts the documentation, for now.** It needs no third-party
   service, shows no ads and keeps building and publishing in our pinned CI;
   the docs can be built from the tested wheel, so autodoc imports the real
   native module. Versions are directories (`/latest/` from `main`, one per
   release, `/stable/` for the newest) with a version switcher. The proposed
   way: each release attaches its built docs to the GitHub release, and a
   Pages workflow assembles the site from the releases and `main`, so it never
   writes to the repository. There are no preview builds for pull requests;
   CI still builds the docs with warnings as errors. The workflow adds three
   actions to the allow list (chapter 7.2). Work package 8 plans the details
   and records this with decision 1 in an ADR. Read the Docs (versions and
   previews without work, but ads and builds outside our CI) stays the
   alternative.
7. **The default report gets colors and charts, and lilaq isn't vendored**
   (decided on 2026-12-22 with a prototype). Work package 11 implements it,
   before the refactoring, so that the refactoring starts from the final report.
   - Charts: a progress bar, bars in the status, treatment and risk tables, and
     the matrix as heat maps before and after treatment, all in the status
     section. The bars and heat maps are tables with the numbers in them, so
     they are accessible without a text alternative.
   - Palette: pale yellow, orange, red and burgundy by the rank of the level.
     It gets darker with every level, so the order survives a grayscale print
     and color blindness. There is no green, since it implies "good" and a low
     risk is still a risk.
   - Changing the colors: a `palette` argument of the sections, with a gray
     palette included. There is no option in Python: colors are styling, and an
     option can be added later without breaking anything.
   - The overview diagram shows risk colors on request only
     (`Analysis.report(diagram_risk_colors=True)`), because elements without a
     rated threat stay white and could be read as safe. It is an option in
     Python, so that nobody needs a template of their own for it.
   - lilaq (0.7.0) is left out: our own charts read better and take about the
     same template code. It needs five more packages (elembic, tiptoe and zero,
     and komet and suiji, WebAssembly modules that box plots, contours and
     jitter load), 146 files and about 0.36 MB compressed, and it changes
     between 0.x releases. Template authors can use it without us by copying it
     into their template directory (tried with all six packages); the user
     guide explains how (work package 8). Vendoring it is on the
     [roadmap](../../roadmap.md) as postponed.
