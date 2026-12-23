# v1 Milestone

This document plans the work that is left until ThreatWeaver 1.0. The
[requirement trace](../../requirements/requirement-trace.md) says which
requirements are done, and the [roadmap](../../roadmap.md) what is in v1. This
document is deleted before the release of 1.0. What is still valid then moves to
the design, the ADRs or the roadmap.

Work packages 1 to 7 and 10 to 12 are done. The numbers of the packages and of
the decisions stay as they were.

## Work packages

Each work package is a task of its own that starts with a plan.

### 8. User documentation

- A user guide in Markdown (SR-USE-03, chapter 2): getting started, concepts
  (model, rules, assessment, rating, lints, report), how-tos (element types,
  rules, rating schemes, profiles, templates, lints in CI), built on the
  examples in `examples/`. Its examples run as tests. The how-to for templates
  composes a report from the building blocks and has a section on using other
  Typst packages, e.g. for plots (chapter 8.9): copy the package and everything
  it imports into the template directory, change the `@preview/...` imports to
  paths in that directory, and mind the license of the package. The how-to for
  rating schemes shows what to do about the finding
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
- Findings of the review before this package that only concern documentation. A
  fix that changes behavior updates the documentation it affects itself.
  - README: absolute links, since it's also the page on PyPI, where relative
    ones lead nowhere. Tell the instructions for the published version from
    those for the repository, as long as the example needs a newer version than
    the published one. A threat ID is `<rule-id>@<element-id>` (or the ID of a
    manual threat in front), as in the glossary. Tell the profile package
    (element types, schemas) from its `Profile` object (rules, rating scheme,
    lint configuration, template), also in chapter 8.7. The pre-release wording
    and `pip install --pre` go with the release of 1.0 (work package 9).
  - The how-to for lints shows the whole way: set `untreated_risk_above`, turn
    on the lint (the threshold alone doesn't), make it fail CI, and replace an
    inherited rating scheme.
  - Docstrings: `Analysis.report` raises `ReportError` for the report and
    `OSError` for writing the file. The ID of a manual threat contains the
    component path (`ManualThreat`, `Threat.id`).
  - SR-PROP-02 and chapter 1 promise custom properties for all model elements,
    but only DFD elements and assets have them. Correct the wording.
  - Stale statements, to be checked first: `Model("m")` without a name (8.6),
    the JSON result as an existing output (chapters 3 and 7), parallel
    evaluation as a possibility and the short signature of `analyze` (8.10),
    missing keys in the table of the report data (8.9), the glossary entries
    "Lint finding" and "Reminder", *done* rows of the requirement trace without
    a test, `cargo-about` in the tool lists (7.2), the reference to `AGENTS.md`
    in `deny.toml`, and the repository layout (5.4).

### 9. Release 1.0

- Release candidates through `release.yaml` (chapter 7.2). The first one,
  0.1.0-rc.1, is published: it ran the tag-only jobs (PyPI with attestations,
  the GitHub release, Dependency-Track) and made SR-DIST-01 and SR-DIST-07 to
  10 true. Its release notes also list four documentation commits that
  aren't in the release (the changelog was generated on top of them).
- The stability policy (decision 4), the ADRs that are still *Proposed* then,
  and the step from "amended in place" to "superseded" for ADRs.

## Done when

- every requirement in scope is *done* in the
  [requirement trace](../../requirements/requirement-trace.md);
- P1 is checked by hand before the release against the target in chapter
  [10](../../design/10_quality_requirements.md#measuring-p1); every other
  quality scenario is shown by a test;
- the v1 examples give their expected threats, statuses and reports, from an
  installed wheel on every platform of the matrix;
- the user guide and both API references build in CI, and the guide's examples
  run as tests;
- the decisions left to work packages are made;
- a release candidate is published on PyPI and installs and runs on a machine
  without Rust, Graphviz, TeX and network access beyond the package index;
- this document is deleted.

## Decisions

Decided by the maintainer on 2026-12-19, for the work packages above. The other
decisions are in the design and the ADRs.

- **Decision 1: Sphinx for the documentation.** The Python API reference is
  generated with Sphinx; the guide is Markdown pages read by MyST (chapter 2).
  Sphinx is mature and widespread and has cross-references (`objects.inv`); the
  MkDocs line was the alternative, but MkDocs 1.x has had no release since 2024,
  Material for MkDocs reaches its end of life in May 2027 and Zensical is still
  at 0.0.x. Autodoc reads reStructuredText docstrings and ours follow Markdown
  conventions (single backticks), so work package 8 either converts the
  docstrings or uses a MyST docstring extension. An ADR records the choice in
  work package 8, together with the hosting (decision 6).
- **Decision 4: The stability policy for 1.0 is decided in work package 9**:
  semantic versioning of the Python API; which formats are public (the report
  data and the template interface; the IR stays internal); how deprecations
  work; accepted ADRs are superseded instead of amended from 1.0 on.
- **Decision 6: GitHub Pages hosts the documentation, for now.** It needs no
  third-party service, shows no ads and keeps building and publishing in our
  pinned CI; the docs can be built from the tested wheel, so autodoc imports the
  real native module. Versions are directories (`/latest/` from `main`, one per
  release, `/stable/` for the newest) with a version switcher. The proposed way:
  each release attaches its built docs to the GitHub release, and a Pages
  workflow assembles the site from the releases and `main`, so it never writes
  to the repository. There are no preview builds for pull requests; CI still
  builds the docs with warnings as errors. The workflow adds three actions to
  the allow list (chapter 7.2). Work package 8 plans the details and records
  this with decision 1 in an ADR. Read the Docs (versions and previews without
  work, but ads and builds outside our CI) stays the alternative.
