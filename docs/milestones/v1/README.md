# v1 Milestone

This document plans the work that is left until ThreatWeaver 1.0. The
[requirement trace](../../requirements/requirement-trace.md) says which
requirements are done, and the [roadmap](../../roadmap.md) what is in v1. This
document is deleted before the release of 1.0. What is still valid then moves to
the design, the ADRs or the roadmap.

Work packages 1 to 8 and 10 to 13 are done. The numbers of the packages and of
the decisions stay as they were. Work package 9 has the release candidate and
the final release left.

The stability policy and the public names of work package 9 are done, since the
API reference depends on them.

## Work packages

Each work package is a task of its own that starts with a plan.

### 13. Review findings

Done. The list stays until this document is deleted, since it also says what was
left out and why.

Two reviews of the whole project before work package 8 found defects and gaps.
They were fixed before the user documentation is written, so that it describes
the final behavior.

One bookmark per step, each reviewed and merged before the next. For every
finding, a failing test comes first, also to confirm those that nobody has
reproduced yet. A finding that doesn't reproduce is dropped and reported. A fix
updates the documentation it affects, and related code is checked for the same
mistake. The numbers are those of the consolidated review; 28 is in work package
8, and 31 and 32 are on the roadmap.

The reviews of the steps have a limit, too. A finding counts if a user can
plausibly write the input, if a valid model is rejected, or if a result is
silently wrong. A raw Python error for contrived input doesn't count (8.11, "How
far the checks go").

**Step 1: rule evaluation.** These can hide threats.

- 1: Floats change when the core reads the IR, so `0.9999999999999999 < 1.0` is
  false.
- 2: `Flow.pair and X` and `Flow.data and X` drop the left side. Using them as a
  truth value or comparing them with `==` raises, as for other expressions.
- 5: An optional bool that is `None` aborts the analysis. It counts as unknown
  in a condition, so the rule gives an undecided threat (8.10).
- 20: Comparing an integer above 2^53 with a float is inexact, in equality,
  order and membership.
- 23: The type check of nested list literals depends on their order.
- 24: 62 or more chained conditions fail. Chains of one operator are lowered as
  a balanced tree, and nesting that is still too deep names the rule.
- 35: The core doesn't check the weights of the CVSS levels in the IR.

**Step 2: input and lowering.**

- 3: A property without the annotation `Prop[T]`, and a plain value that
  overrides a property in a subclass, are ignored. Both become problems.
- 4: `blocked = flagged` binds one property to two names, and the order of the
  arguments decides the result. It is rejected.
- 6: Members of `StrEnum` and `IntEnum` are lowered as plain values. They are
  enum members everywhere, but comparing one with a `Prop[str]` still works.
- 21: Custom rating schemes accept table keys of another scale (8.6).
- 22: Custom rating schemes accept a residual of another rating class (8.6).
- 25: Wrong input that gives a raw error, a bare `invalid IR` or "the IR is not
  valid JSON": something else than a list, a profile module instead of the
  profile, a `str` for a `Verification`, swapped arguments of `analyze`,
  integers beyond 64 bits, texts that aren't valid Unicode, and rating schemes
  that are nested too deeply. A large integer given to a `float` property is
  rounded. A generator passed to a treatment is used up by the first analysis.
- 26: An orphaned duplicate suggests its own threat.
- 36: The message for a model that was built twice names the same ID as two
  different ones, and problems of the assessment are announced as "in the
  model".
- 37: Small ones, done with step 4: a list default that holds model objects, a
  string or a single asset assigned to `flow.data`, the message for a flow as a
  port of its own component, and in reports a missing space, an empty line above
  the CVSS vector and the message for unknown packages. Not done:
  - Template expressions with tens of thousands of operators crash the process,
    but nobody writes them.
  - An asset schema that isn't an `Asset` needs hand-written IR.
  - A byte order mark in `main.typ` only shows if the file starts with markup,
    and then the user sees it.
- 38: A subclass that declares a property again with another type makes a rule
  on the base class fail in the engine (`can't order str and int`). Any other
  type is rejected when the schema is lowered, also a narrower one.

**Step 3: API freeze.** Each planned change was assessed again. Breaking ones
are marked as such in the commits.

- 14, done:
  - `Profile.rules` is a read-only tuple, since changing the list of a built-in
    profile silently hid threats in every later model of the process.
  - Boundary IDs follow the syntax of element IDs, as the glossary says, since
    this check can't be added after 1.0.
- 14, not done:
  - Model IDs stay free text, since they are never part of another ID and the
    syntax would reject sensible ones (`shop_v2`). Chapter 8.3 says so, also for
    profile IDs.
  - Rules stay mutable, since changing one takes a deliberate assignment, and
    read-only attributes weaken the static check of `Assessment.threat`. The
    documentation says to use `Profile.derive`.
  - `props` can still be given by position, since a wrong argument there is
    already a clear problem.
  - The signatures of `ManualThreat` and `Boundary` and the name
    `Orphan.threat_id` stay.
- 33: `ModelError` and `ReportError` keep their message when they are pickled or
  copied. `LintError` still can't be pickled, since it holds the analysis
  (ADR-0002), and chapter 8.11 says what to do instead.

**Step 4: report.** With PDFs from before and after for the review. Part 1 is 7,
8, 10 and 17, where a report fails or loses content. Each fix was assessed again
and is the smallest one that solves the problem.

- 7: A non-ASCII enum name makes the report fail. One line in the template.
- 8: The diagram runs off the page. It is limited to 75 % of the height of the
  page, too, and enlarged at most 1.5 times. Not done:
  - Large diagrams get no landscape page and no other direction of the layout,
    since that helps some graphs and harms others. Chapter 8.9 says how small
    the names get.
- 9: Limit column widths and give control and flow details a row of their own,
  since even the locker shop has overlapping columns. Keep wrapping local to
  tables so that threat IDs in the details stay easy to copy.
- 10: Eliminated threats lack the rationale of the rating, the residual, the
  references, the evidence and the verifier. The table gets them in a row of
  the full width below each threat. Not done:
  - More columns would overlap (9), and colored levels would need a `palette`
    that existing templates don't pass.
- 16: Add IDs to ambiguous table references and below duplicate node names,
  since otherwise even the direction of a flow can be unclear. Leave edge and
  cluster labels and threat titles alone to keep the diagram and headings short.
- 17: Characters that no font has, e.g. emoji, give one problem that lists them
  and names `fonts=`. The list comes from the errors of Typst, since only the
  template knows its fonts.
- 18: Show "<1 %" or ">99 %" when rounding would suggest that none or all of
  the threats are settled.
- 19: Show flow and boundary descriptions and all set flow properties, since
  custom properties can decide threats too. The usual font requirements apply
  to the newly visible text. No component table just for descriptions.
- 34: Don't mark a directly rated level as changed, since replacing a rationale
  can leave the level unchanged.
- 29: Document a chapter outline for custom templates instead of adding it by
  default, since the PDF has bookmarks and the outline can cost a page. Links
  from the threat tables to the details are on the roadmap.

**Step 5: new lints.** Each finding was assessed again and gets the smallest
lint that solves the problem.

- 15: `no-threat-sources` warns if a model has elements, but neither rules nor
  manual threats. A forgotten profile gave no threats and no finding. Not done:
  - A finding for a model without elements, since there is nothing to analyze.
  - A finding for any model without threats, since rules that match nothing are
    a valid result.
  - A built-in profile as the default, since a model whose own profile was
    forgotten would silently get the wrong rules.
- 30: `data-store-without-data` warns if a data store lists no asset in `data`,
  since most rules for data stores then find nothing. Not done:
  - A finding for each asset that a flow brings into a store that doesn't list
    it, since a flow into a store isn't always a write. A database that is asked
    with a password would get it. The same goes for the other direction.

**Step 6: release process.** Independent of the other steps. Each fix was
assessed again and is the smallest one that solves the problem.

- 11: A manual run of `release.yaml` on a tag attests and publishes. These jobs
  require a push instead. A release that failed halfway is continued with
  "Re-run failed jobs", and chapter 7.2 says so.
- 12: The changelog of a final version lacks what its candidates had. No tag of
  a pre-release starts a section anymore, in any run (amends ADR-0027). Not
  done:
  - Ignoring these tags only for final versions, since the next candidate would
    bring the old sections back.
  - Keeping the sections of the candidates of the next version, since that needs
    code for each version.
- 13: The README of a final version can still talk about a candidate. It is a
  point in the steps of a release. Not done:
  - A check of the wording, since the same words can be right in a final
    version, and it would miss a candidate that names an older one.
- 27: The steps that `just prepare-release` prints call the dry run optional and
  leave out P1. They name both and point to chapter 7.2. `just bench report`
  isn't one of them, since the report has no target.

**Step 7: built-in profiles.** Finding 40 and the fixes from the review of all
15 rules come before the next release candidate.

- 40: `STRIDE.T.flow` uses `~FlowProps.authenticated & Flow.crosses_boundary`,
  since encryption alone does not stop tampering and signed messages can be
  sent in the clear.
- Keep both property names and explain message authentication and effective
  encryption separately, since neither implies the other.
- Keep the disclosure condition but describe a possibility, since encryption
  or confidentiality can be unknown.
- Keep all nine reminders but ask about evidence for external entities, since
  a system may already have proof of their actions.
- List the data of a disrupted flow separately so the text fits several assets.
- Keep the thresholds and check `data`, since the rules concern what is sent
  or stored, not everything the element affects.
- Keep the crossing only for flow tampering, since disclosure and disruption
  also matter within one trust zone.
- Keep both profiles, their shared rules and their lint settings, since both
  rating schemes use `RiskLevel`.
- Describe orders before signing in both shops so the assessment can show the
  mitigation and its verification.
- The locker shop checks message authentication even on internal flows and
  leaves tampering in Paris open, since the lock's checks are unknown.
- Keep the IDs, targets, categories and Python names, since they still fit all
  15 rules, and clarify the freeze in ADR-0029 and 8.7 because a changed
  condition can orphan an assessment entry.

**Found during step 3**, independent of the other steps.

- 39: `analyze` and `report` hang in a process that was forked after the parent
  had run one of them, since the threads of rayon don't exist there. Such a
  process starts threads of its own for each call (8.10).

### 8. User documentation

This section is the plan for all sessions of the package. Each step is a
bookmark of its own with a session and a prompt of its own, and starts when the
one before is merged. The last commit of a step marks it *done* here, with what
the later steps have to know.

| Step | Content | State |
|------|---------|-------|
| 1. Repository files | `AGENTS.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.github/CODEOWNERS`, pull request template, bug report form | done |
| 2. Documentation site | Sphinx, `just docs`, the build in CI, GitHub Pages with versions, the ADR for decisions 1 and 6 | done |
| 3. Public API | missing docstrings, how calls fail, the Python reference, a test that it is complete | done |
| 4. Guide and README | `examples/quickstart.py`, tutorials, concepts, README with badges, links and classifiers in `pyproject.toml` | done |
| 5. Internal API | `cargo doc` with private items and the internal Python modules, in a section of their own on the site | done |
| 6. Corrections | stale statements in the design, the requirement trace, "Done when" | done |

What the later steps have to know from step 1:

- `CONTRIBUTING.md` has the required tools, the common commands and the rules
  for commits and pull requests. `AGENTS.md` links to it and has only what it
  leaves out. A new recipe such as `just docs` (step 2) goes into the table of
  the first, and its details into the second.
- `CONTRIBUTING.md` names the versions of the three cargo tools in CI. They are
  bumped by hand together with the workflows. Chapter 7.2 doesn't say so yet
  (step 6).
- The README links `CONTRIBUTING.md` and `SECURITY.md` with absolute links. Its
  other links to the repository are still relative (step 4).
- `SECURITY.md` says that models, rules, profiles and templates are code that
  has to be trusted. The guide says the same where it explains templates (step
  4).
- The section "Design" of `CONTRIBUTING.md` is the place for a link to the
  internal API (step 5).
- The repository layout in 5.4 lacks the new files (step 6). The reference to
  `AGENTS.md` in `deny.toml` is right, since the file is now in the repository.

What the later steps have to know from step 2:

- [ADR-0034](../../adr/0034-documentation-with-sphinx-on-github-pages.md) has
  the decisions and chapter 7.2 the site and its workflow. The theme is
  pydata-sphinx-theme and not Furo, since it has a version switcher.
- The pages are in `docs/site/`: `guide/`, `reference/` and `internal/`. The
  start page and the page of each section say that they aren't complete. Each
  step removes what it makes wrong (steps 3 to 5).
- `just docs` needs Python 3.15, which uv installs. Its environment has only the
  group `docs`, and the examples and the test tools aren't in it.
- Single backticks in a docstring link to a name only if both are documented in
  the same module. `.. autofunction:: threatweaver.analyze` puts a name under
  `threatweaver`, and `LintError` then links to `analyze` (step 3).
- A wrong name in single backticks gives no warning. Nitpicky mode had 312 of
  them for one page per module, many for parameters and type variables. Step 3
  decides about it again. In Markdown, `[text](#threatweaver.analyze)` is
  checked.
- Some docstrings refer to chapters and ADRs, e.g. "(8.8)" in `analyze` and
  "(ADR-0002)" in `LintError`. Users can't follow them (step 3).
- The site is at <https://gronner.github.io/ThreatWeaver/>. The README should
  link `/stable/`, which always exists (step 4).
- Ruff formats the Python code in the pages of the site, too (step 4).
- The job "Documentation" in `ci.yaml` is the one to extend with `cargo doc`.
  The release builds the site without a Rust toolchain so far (step 5).

What the later steps have to know from step 3:

- `docs/site/reference/` has a page for each topic. A name is documented as
  `threatweaver.X` if `threatweaver` exports it, else under its module. The
  guide links to it with `[text](#threatweaver.X)` (step 4).
- The guide can rely on the start page of the reference for how mistakes are
  reported. It says that most constructors raise nothing (step 4).
- `just docs` fails for every name that isn't public and is documented with a
  Python directive. The internal API needs an exception in
  `scripts/check_reference.py`, and in `nitpick_ignore_regex` for the types it
  names (step 5).
- `docs/site/extensions/python_reference.py` hides constructors by the name of
  the class, also in the internal API (step 5).
- Left out in addition to the list below: the constructors of `RatingScheme`,
  the exceptions, `RequestResponse`, `Treatment` and `Prop`, and `kind` and
  `problems` of `RatingScheme`. `kind` of the treatments and `factors()` of the
  ratings are public.
- The blocks for report templates aren't in the reference. `Analysis.report`
  only says what a template is (step 4).
- Chapter 5.4 lacks `docs/site/extensions/` and `scripts/check_reference.py`
  (step 6).

What the later steps have to know from step 4:

- The site still marks the internal API as missing on `docs/site/index.md` and
  `docs/site/internal/index.md` (step 5). Keep the guide separate. Its examples
  use only the public reference and run without Sphinx in the Python tests.
- `tests/python/test_guide.py` compares the first four tutorials with
  `examples/quickstart.py` and runs the later scripts and templates. The two
  pictures are crops of the system overview and the risk chart from the guide.
  Review them by hand after layout changes. The guide lists the template blocks
  in `guide/template.md` (SR-USE-02.1 and SR-RPT-05.2).
- Include the guide and the quickstart in the repository layout review (step 6).
  The README and guide distinguish the first candidate from the checkout. Check
  both installation notes at release time (work package 9). The Python badge
  reads the classifiers of the published distribution, not the checkout.

What the later steps have to know from step 5:

- The internal API is only in `/latest/`. A release has a page that links there
  ([ADR-0034](../../adr/0034-documentation-with-sphinx-on-github-pages.md),
  7.2). `/stable/` has a copy of it until the first release with documentation.
- `just docs` fails if a Rust type or function that is reachable from outside
  the crate has no documentation, or if an internal Python module has no page.
  `scripts/rust_docs.py` is new and missing in chapter 5.4, like the other
  scripts (step 6).
- `docs/site/internal/index.md` leads from tasks to modules, and
  `docs/site/internal/rust.md` lists the modules of the crate. A new module or a
  renamed one changes them.
- The comments in the Rust code and in the internal Python modules refer to
  chapters and ADRs. A chapter that gets another number changes them (step 6).

What work package 9 has to know from step 6:

- Every requirement in scope is marked done. Every done row names a test.
  The tests of the benchmark tools don't measure P1. The tests of the release
  files don't show that installation from PyPI works. Repeat both manual
  checks for the candidate. Keep the scope of the offline check clear (O1).
- The guide examples run in the Python suite. The documentation and Pages
  jobs passed on `9df3859a`. The Linux wheel job on that revision isn't the
  full matrix. Check the examples on every release wheel in the dry run.
- The decisions below are settled. No numbered ADR was still proposed at the
  end of step 6. Check again before the freeze.
- Review the installation instructions in the README and guide for each
  release. Check the version switcher and the internal API link after
  publication. Remove this document and its incoming links before 1.0.

Rules for all steps:

- Every example in the documentation runs as a test: README, guide and
  docstrings. Output that a page shows is compared with the real one.
- The reference says briefly if and how a call can fail. Chapter 8.11 has the
  table to start from.
- The guide doesn't mention internal names and doesn't link to the internal API.

The guide has one small system that grows from page to page:

1. Model a simple system
2. Analyze it
3. Add manual threats
4. Assess the threats: rate, treat, verify
5. Run the checks in CI: lints at `deny`, `LintError`
6. Create a report
7. Create a report template
8. Extend: element types and properties
9. Extend: rules and profiles
10. Extend: rating schemes

Next to them are a page on the concepts, one on results that are easy to
misunderstand (below), and a short one for people who write models with a coding
agent.

The README gets five badges: CI, version on PyPI, Python versions, license and
documentation.

Tools for the docstrings, tried on 2026-12-26 with Sphinx 9.2.0 and Furo
2025.12.19. ADR-0034 made the decision:

- `sphinx-autodoc2` had its last release in 2023 and doesn't support Sphinx 8
  and newer. `click_extra.sphinx.myst_docstrings` converts Markdown docstrings
  for autodoc, but belongs to a command line library under the GPL.
- The proposal is plain autodoc with `default_role = "py:obj"`. Single backticks
  then work as they are and link to the names they mention. The docstrings have
  almost no other Markdown: one link and one list.
- Autodoc joins the lines of indented code examples without a warning. They need
  a `::` in front. Three docstrings have an indented block: `Asset` and `Props`
  an example, `Analysis.report` a list.
- Some signatures come out badly: `LintConfig`, the default of `Prop`, and
  derived attributes such as `Flow.crosses_boundary`.

Settings on GitHub that only the maintainer can change. Remind him at the end of
the step, and of all that are left at the end of step 6:

- Step 1: turn on "Require review from Code Owners" in the ruleset of `main`. It
  has no effect before `CODEOWNERS` is on `main`. Nobody can approve their own
  pull request, so his own ones still need the bypass.
- Step 2: allow `actions/upload-pages-artifact` and `actions/deploy-pages`, set
  the source of GitHub Pages to "GitHub Actions", allow `main` and the release
  tags in the environment `github-pages` (7.2), and add "Documentation" to the
  required checks.
- Step 4: set the website and the topics of the repository.

The details that the steps have to cover:

- Explain how to model TLS, message authentication and controls (8.7).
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
  The guide says that a data store lists what it keeps in `data=`, since a flow
  into it doesn't add its assets.
- The guide also explains these, each with a short example. They work as
  designed, but a user can get a wrong impression from the result:
  - Draw the boundaries first. `STRIDE.T.flow` only concerns flows that cross
    one, and nothing says so if a model has no boundary.
  - A flow from an outer element into a component is created outside the
    component and connected to one of its ports. With
    `Component("shop", flows=[user_to_api])`, `user` becomes a part of `shop`.
    If `shop` is in a boundary, the flow no longer crosses it, and
    `STRIDE.T.flow` disappears.
  - An assessment entry belongs to a threat ID, not to the facts behind it. If a
    flow whose risk was accepted carries patient records later, it stays
    accepted. Review the entries of an element after changing its data,
    endpoints or controls.
  - Check the eliminated threats after a rename. `Eliminate` for a mistyped ID
    is listed as eliminated, since a threat that is gone is what it expects.
  - Rules compare enum members by their value if it is an integer, else in the
    order of declaration. With text values, declare the lowest member first.
  - Python can't compare the levels of a rating (`RiskLevel.LOW <
    RiskLevel.HIGH` raises `TypeError`). Compare their `.value`.
  - `request_response` gives the response no properties of the request. Set
    `response_props`, too.
  - Two flows with the same `FlowProps` object share it, so changing it changes
    both.
  - Leave out a property that isn't known. `None` is rejected unless the type
    allows it. Omit unknown levels of `confidentiality`, `integrity` and
    `availability` (8.1).
  - The names in the diagram get small in long chains. A custom template with a
    landscape page gives them more room.
  - A generic element type gets its schema from a named subclass (8.2):
    `class MailWorker(Worker[MailProps, str])`, not
    `Worker[MailProps, str](...)`.
- A Python API reference generated from the docstrings and stubs (SR-USE-02.1)
  with Sphinx (decision 1). Missing docstrings are written first. It has the
  public names of chapter 8.14. These attributes and methods of public classes
  are left out, by the configuration of Sphinx and not by a note in their
  docstrings: `Assessment.entries`; `Entry.threat`, `ratings`, `treatments`,
  `verifications` and `triages`; `node` of the expressions; `LintConfig.over`
  and `on_scale`; `Component.all_elements`; the attributes of `Prop`. So are the
  constructors of the results, the entries and the expressions. The docstrings
  say how to get these objects.
- Rust API documentation with `cargo doc` for contributors (SR-USE-02.2). Types
  and functions are documented, fields only where the name doesn't say enough.
  The `missing_docs` lint gives about 480 warnings, 344 of them for fields.
- A docs build in CI, and versioned docs on GitHub Pages (decision 6).
- `AGENTS.md` is for everyone who works on the code, so it has no history of the
  development and nothing personal.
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
    component path (`Threat.id`; `ManualThreat` says so already).
    `Entry.duplicate_of` takes a justification as its last argument. A call
    without one is told to give a threat ID, even if it did, so the message
    has to name the justification as well.
  - SR-PROP-02 and chapter 1 promise custom properties for all model elements,
    but only DFD elements and assets have them. Correct the wording.
  - Stale statements, to be checked first: `Model("m")` without a name (8.6),
    the JSON result as an existing output (chapters 3 and 7), parallel
    evaluation as a possibility and the short signature of `analyze` (8.10),
    missing keys in the table of the report data (8.9), the glossary entries
    "Lint finding" and "Reminder", *done* rows of the requirement trace without
    a test, `cargo-about` in the tool lists (7.2), and the repository layout
    (5.4).

### 9. Release 1.0

The stability policy (decision 4) and the public Python names are done. What is
left comes after work package 8:

- A release candidate, 1.0.0-rc.1, as in chapter 7.2, with a dry run of
  `release.yaml` on all platforms and the check of P1, since the engine and the
  report changed. The first candidate, 0.1.0-rc.1, ran the tag-only jobs (PyPI
  with attestations, the GitHub release, Dependency-Track) and made SR-DIST-01
  and SR-DIST-07 to 10 true. The example in the README doesn't run with it.
- Run `just bench report` with the check of P1 and compare it with
  `benchmarks/README.md`. Check peak memory as well as time. The report shows
  more than at the time of those numbers, so it takes longer (ADR-0032).
  Record the new numbers there.
- Say in the release notes (in the draft on GitHub, chapter 7.2) that a report
  can now need a font with `fonts=`. It shows the properties of flows and the
  descriptions of flows and boundaries. Before, it left them out, also if they
  had characters without a font, e.g. emoji.
- Complete two breaking changes in the same draft. Their texts in the changelog
  end early, since a line of the commit message starts with a word and a colon,
  which begins a new footer: `63b8b8b` (undeclared properties) and `a66733e`
  (categories as enum members). The commit messages have the full texts.
- Accept the ADRs that are still *Proposed*. From 1.0 on, accepted ADRs are
  superseded and no longer amended.
- Go through "Done when", delete this document and release 1.0.0 with the same
  steps as the candidate.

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
  at 0.1.x. Plain autodoc reads the docstrings.
  [ADR-0034](../../adr/0034-documentation-with-sphinx-on-github-pages.md)
  records the choice, together with the hosting (decision 6).
- **Decision 4: The stability policy for 1.0** is in
  [ADR-0033](../../adr/0033-stability-policy-from-1-0-on.md) and
  [chapter 8.14](../../design/08_14_stability.md). The package of the default
  template is `@threatweaver/default-report:1.0.0` from 1.0.0-rc.1 on.
- **Decision 6: GitHub Pages hosts the documentation, for now.** It needs no
  third-party service, shows no ads and keeps building and publishing in our
  pinned CI; the docs can be built from the tested wheel, so autodoc imports the
  real native module. Versions are directories (`/latest/` from `main`, one per
  release, `/stable/` for the newest) with a version switcher. The proposed way:
  each release attaches its built docs to the GitHub release, and a Pages
  workflow assembles the site from the releases and `main`, so it never writes
  to the repository. There are no preview builds for pull requests; CI still
  builds the docs with warnings as errors. The workflow adds two actions to the
  allow list (chapter 7.2). ADR-0034 has the details. Read the Docs (versions
  and previews without work, but ads and builds outside our CI) stays the
  alternative.
