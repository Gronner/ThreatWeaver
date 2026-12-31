# ThreatWeaver

Threat modeling as code. Users describe data flow models, typed properties,
declarative rules and assessments in Python. A Rust core (PyO3, built with
maturin) handles validation, rule evaluation, rating, lints and PDF reports
(embedded Typst). Apache-2.0. The distribution name is `ThreatWeaverLib`
(`threatweaverlib` in file names), the import package `threatweaver`.

This file is for everyone who works on the code, with or without a coding agent:
commands, conventions, invariants and pitfalls. The design is in `docs/` and
isn't repeated here. [CONTRIBUTING.md](CONTRIBUTING.md) has the required tools,
the setup, the common commands and the rules for commits and pull requests.

## Where things are

One place for each kind of fact. The design says what is, the ADRs why, the
roadmap what comes next, and the version history what was.

- `docs/requirements/stakeholder-requirements.md`: requirements `SR-<AREA>-<NN>`
  (sub-items `SR-MOD-04.1`), MoSCoW priorities.
- `docs/requirements/requirement-trace.md`: what is done or missing for each
  requirement. Read it before claiming either, and keep it up to date.
- `docs/design/NN_*.md`: arc42 chapters 01 to 12. Chapter 8 is the API and
  concept spec, one file per section (`08_01_domain_model.md` to
  `08_14_stability.md`). `08_crosscutting_concepts.md` lists them. Code comments
  refer to them as "chapter 8.9". Its snippets are sketches.
- `docs/design/05_building_block_view.md`: the modules in Python and Rust (5.2)
  and what happens inside (5.3). Update it when the code changes what it says.
- `docs/adr/`: Nygard-style ADRs, `template.md` and the only index
  (`README.md`).
- `docs/roadmap.md`: what comes next, deadlines and postponed features.
- `docs/site/`: the sources of the documentation site for users (Sphinx, MyST).
- `benchmarks/README.md`: how to run and read benchmarks and flamegraphs.
- `examples/`: the quickstart of the user guide, two larger models and a report
  template. Not in the wheel or the sdist.
- `tests/data/webshop.md`: the web shop test fixture
  (`tests/python/webshop.py`).

## Commands

Don't invent commands, use these. Tasks live in the `justfile`, and CI runs the
same recipes. What the table in CONTRIBUTING.md leaves out:

- `just setup`: `uv sync` builds the native module with the dev profile
  (`editable-profile`), and `maturin develop` reuses that build.
- `just lint`: clippy denies warnings, pyright is strict, zizmor runs with
  `--offline` and `.github/zizmor.yml`. Only pyright, no mypy.
- `just test`: the rebuild happens inside the recipe, so Python tests never see
  a stale native module. A plain `pytest` doesn't rebuild it.
- `just audit`: `cargo deny check` (advisories, licenses, bans, sources; config
  in `deny.toml`) and `pip-audit` on the hashed `uv.lock` with all dependency
  groups. pip-audit runs in an environment of its own (`target/audit/`, Python
  `docs_python`), since it silently skips packages that its Python can't
  install.
- `just sbom [name]`: CycloneDX 1.7 SBOM of the Rust dependencies, plus the
  bundled fonts and diagraph from `resources/sbom-components.json` (merged by
  `scripts/merge_sbom.py`, which checks the list against the files).
- `just notices`: runs `scripts/notices.py`. `just notices-check` fails if the
  file is stale.
- `just docs [wheel]`: builds the site with warnings as errors, in an
  environment of its own (`target/docs/environment`, group `docs`, Python
  `docs_python`), since Sphinx needs a newer Python than the library. It
  rebuilds the native module first, or documents the given wheel instead. Then
  `scripts/check_reference.py` compares the reference with the public names.
  Without a wheel, it also builds the internal API with the Rust documentation
  (`scripts/rust_docs.py`, output in `target/docs/rust/`).
- `just docs-archive <version>`, `just docs-site`: the archive of a release, and
  the site with all versions from the archives in `target/docs/releases/`. To
  try the switcher, serve `target/docs/site` as `/ThreatWeaver/`.
- `just ci` doesn't run the wheel recipes below. They run in `wheels.yaml`.

Wheels and releases (all use `dist/`; Linux needs `uv sync` with the `build`
group for maturin and zig):

- `just wheel [compat] [target] [profile]`: wheel of this machine (`maturin
  build --profile <profile> --locked`, default `release`; `release-quick` for
  wheels that aren't released); on Linux `compat` is `manylinux_2_28` or
  `musllinux_1_2` (zig), `target` a Rust triple. `macos_target` (15.0) and the
  pinned test images are variables in the `justfile`.
- `just sdist`, `just check-dist [paths] [--tag X] [--complete]`.
- `just test-wheel <wheel> [python]` (uv-managed Python, default 3.12), `just
  test-wheel-manylinux <wheel>`, `just test-wheel-musl <wheel>`, `just
  test-wheel-container <image> <wheel> [python]` (Docker, wheel inside the repo;
  the tests run without network, dependencies are downloaded first into
  `target/test-dependencies`). Quote globs, and make them match one wheel: `just
  test-wheel 'dist/*manylinux*.whl' 3.15` (a second wheel is an error; pytest
  arguments only after `--` when calling `scripts/test_wheel.py`).
- `just wheel-from-sdist`: wheel from `dist/*.tar.gz` into `target/sdist-wheel/`
  (SR-DIST-10).
- `just changelog <version>`, `just release-notes <version>`, `just checksums`.
- `just prepare-release <version>`: writes CHANGELOG.md, the version in
  Cargo.toml and Cargo.lock (`scripts/prepare_release.py`; refuses non-tags,
  non-newer versions, HEAD ≠ main). Commits nothing. Chapter 7.2 has the whole
  release process.

A new third-party license must be added to `deny.toml` deliberately, and only if
it is Apache-2.0-compatible.

Benchmarks, by hand only, on an idle machine, never in CI. An agent asks before
it starts one:

- `just bench [analyze|scaling|report] [--save-baseline NAME|--baseline NAME]`:
  12 to 15 minutes. `just bench analyze` checks the target of P1 (chapter 10)
  before a release. `cargo clean` deletes the results and baselines.
- `just flamegraph [analyze|report-small|report-large] [iterations]
  [frequency]`: only the core, needs perf.

## CI

Chapter 7.2 describes the workflows, the caches and the release process.

- Pull requests build one Linux wheel only. Failures on other platforms show up
  in a release run, so a manual dry run of `release.yaml` comes before a tag.
- Pin actions to the commit SHA of the latest release (comment `# vX.Y.Z`; for
  annotated tags use the `^{}` commit). Every workflow has `permissions: {}` and
  per-job permissions, checkouts use `persist-credentials: false`.
- The repository allows only listed actions, also the ones that composite
  actions call. A new one goes into the table in chapter 7.2 "CI pipeline"
  (`test_workflows.py` checks it), and the maintainer must allow it in the
  settings before merging. One that isn't allowed gives a `startup_failure`,
  which doesn't appear in the PR checks, only in the Actions tab.
- Jobs that restore cargo tools from the cache run on `ubuntu-latest`, because
  the key contains the glibc version.
- Bumped by hand: the versions of `cargo-deny`, `cargo-about` and
  `cargo-cyclonedx` in workflow inputs, `just-version`, `RUST_TOOLCHAIN` and the
  digests of the container images and `docs_python` in the `justfile`.
  CONTRIBUTING.md names the versions of the three cargo tools, too. Dependabot
  does the rest.
- The lint job skips the native build (`uv sync --no-install-project`;
  pyright reads the stubs via `extraPaths`).

## Doc conventions

- New ADR: copy `docs/adr/template.md` to the next free number, status
  *Proposed*, and add it to the index in `docs/adr/README.md`. The maintainer
  accepts it.
- Before 1.0, accepted ADRs may be amended in place. From 1.0 on they are
  immutable: write a new ADR and mark the old one *Superseded by ...*.
- Requirement IDs are never reused or renumbered; gaps are expected. Postponed
  or dropped items go to `docs/roadmap.md`, not into the requirements.
- The requirement trace names tests as `<path>::<name>`, without a short form.
  Renaming a test or a file means updating it. A *done* row needs a test or
  `No test: <reason>` as evidence (`test_requirement_trace.py`).
- The design doesn't list messages. The tests hold the exact texts, 8.5 and 8.11
  have the rules.
- Link decisions inline as `([ADR-0005](../adr/0005-....md))`.
- Headings state what the section holds. They are no questions.
- Prose is hard-wrapped at 80 columns, tables are not. American spelling
  ("modeling"). Terms are defined in `docs/design/12_glossary.md`.
- The README example is run and compared with its output (`test_readme.py`), and
  ruff formats the Python code in the README.
- The code and output of the user guide are run and compared, too
  (`test_guide.py`). Its first four pages together are `examples/quickstart.py`,
  so change both.
- The two pictures in the guide (`locker.png`, `risk.png`) are crops of the
  report. No test compares them, so check them after a change of the layout.
- `CHANGELOG.md` is generated by git-cliff. Don't edit it.
- Pages of the site link to files of the repository with `[text](repo:path)`,
  which points to the same version. `[text](#threatweaver.analyze)` links to a
  Python object, and a wrong name fails the build.
- A new public name goes into a page of `docs/site/reference/`. Its members show
  up by themselves, except for an attribute that is only set on `self`. Declare
  such a one in the class, with a docstring. To hide a member, name it in
  `:exclude-members:` and in `HIDDEN` of `scripts/check_reference.py`. A
  constructor goes into `NO_CONSTRUCTOR` there and in
  `docs/site/extensions/python_reference.py`.
- The internal API (`docs/site/internal/`) is only in `/latest/`. A new internal
  Python module needs a page there. `[text](rust:ir/index.html)` links from
  these pages to rustdoc. The guide and the reference don't link to them.
- A Rust type or function needs a doc comment if it is reachable from outside
  the crate, or `just docs` fails. It doesn't check the others, e.g. `pub` items
  of the private module `rating::steps`. They, fields and variants get one if
  the name doesn't say enough.
- Docstrings of public names are for users: no chapters, ADRs or internal names.
  They say how a call fails if the call itself raises. Mistakes that `analyze`
  reports are explained once, on the start page of the reference.
- Single backticks in docstrings link to names. Text that ends with `<...>`,
  such as the format of a threat ID, or starts with `~` or `!` needs double ones,
  or Sphinx drops a part of it. `just docs` reports that and a wrong name of a
  class or its member, but no misspelled parameter.
- Examples in docstrings start with `>>>`. `test_docstrings.py` runs them.
- Read the built pages after a change of docstrings.
- The page `licenses` of the site takes the license texts from the installed
  packages. Those of the libraries inside the theme are in `docs/site/licenses/`
  and are checked by hand when the theme is updated.

## Code conventions

- Use descriptive names, no abbreviations: `ConditionType`, `RuntimeValue`,
  `SchemaDefinition`, `left` and `right` instead of `a` and `b`, `element`
  instead of `e` in closures. Short names are fine only where the scope is a few
  lines and the meaning is obvious (`id`, `index`, `py: Python`, `cls`).
- Names that mirror the IR or the public Python API keep their spelling (`Expr`,
  `prop`, `args`, `mro`, `ir`).
- Use the shared helpers instead of writing a copy. Lowering: `_full_id`,
  `_report_once`, `_text`, `_names`, `_strings`. Core: `TreatmentKind`,
  `TreatmentDefinition::residual`, `Category::of`, `ids::sorted_ids`,
  `Model::elements_of` and `positions_of`.
- A new native function needs its stub in `_core.pyi`.
- Public Python names are those in the `__all__` of a module if no part of its
  path starts with an underscore (8.14). A new one also goes into
  `tests/python/test_public_names.py`. A helper is internal, so it stays out.
- The docstring of a public object doesn't say that a part of it is internal,
  since that draws attention to it. It can say how to create the object.

## Tests

- Tests describe behavior. They don't refer to plans or reviews. The strategy is
  in chapter 8.12.
- A test for a bug that isn't fixed yet is marked `xfail(strict=True)`. The fix
  removes the marker.
- Rust: unit tests in the modules, and one binary `tests/integration/`. A new
  file needs a `mod` line in its `main.rs`. `cargo test --test integration
  lints::` runs one file. Helpers: `tests/integration/common.rs`, and
  `src/testing.rs` (`golden`, `minimal`) for unit tests.
- Python: helpers in `tests/python/helpers.py` (`lowering_problems`,
  `analysis_problems`, `text_of`, `check_golden`, ...). `test_typing.py` holds
  the static checks: `check_*` functions with `assert_type`, and a rule-specific
  `# pyright: ignore[...]` for misuse.
- `UPDATE_GOLDEN=1 pytest` rewrites the golden IR and report texts in
  `tests/data/`. Only do that if the output is meant to change.
- The wheel tests run the whole Python suite in containers without network, with
  the repository mounted read-only. A test must not need either.
- Typst only reports errors in the branches of a template that run, so test a
  report with and without each optional part.
- `unassessed-threat` has a single finding without IDs as long as the assessment
  has no entry. A test that needs the finding of one threat needs another entry
  first.

## Pitfalls

Python front end and lowering:

- Schema classes must be defined at module level, since their annotations are
  resolved by name.
- Unset properties are *unknown* in rules, and a rule produces a threat unless
  its condition is false (ADR-0005).
- Wrong input that a user can plausibly write is a collected problem that names
  its object, never an `AttributeError` and never `invalid IR`. Contrived input
  may raise (8.11), but it never changes a result silently, and a valid model is
  never rejected. A new text field needs `_text`. A wrong condition becomes a
  `wrong` node, a wrong endpoint isn't collected.
- Sequence parameters of model objects are copied with `as_items` (a bare `str`
  stays one item and is reported once, not per character). Lists of strings that
  lowering checks with `_strings` (`evidence`, `references`) keep a bare `str`
  as it is, so that lowering can reject it.
- Constructors of schemas and assets never raise for an undeclared property,
  lowering reports it. Private names and `cached_property` values are exempt,
  but not as arguments of the constructor.
- The core runs only if lowering finds no problem, so a problem in lowering
  hides those of the core (syntax of IDs, two entries for one threat). That is
  accepted (8.11). Messages name IDs, never the place in the Python source.
- A cache per class belongs into the `State` of one lowering (`PerClass`), never
  into the process: a class can get another property between two calls. Compare
  classes by identity. `make` of a `PerClass` must not be a method of the state,
  which would keep the model alive.
- The views of `Analysis` are read-only properties over a private
  `cached_property` (`threats` and `_threats`), since a `cached_property` alone
  can be overwritten.
- `Profile.derive` is the only way to derive a profile.

Core:

- Type errors in rule conditions are found by validation, not during evaluation.
  Errors of the engine are a safety net.
- `Checker::templates` runs in parallel and must keep the order of the problems.
- A rule template without placeholders must still be rendered, once: a very long
  text runs out of fuel.
- `ElementContext` in `src/render.rs` builds the template variables once per
  element. Only `relevant_controls` depends on the rule. Building them per rule
  makes P1 fifteen times slower.
- A treatment holds the IDs of its assumptions, not copies, or the result grows
  quadratically.
- A native function that uses rayon or Typst goes through `detached` in
  `src/bindings.rs`, or it hangs in a forked process (8.10).
- `rating/cvss31.py` and `cvss40.py` are generated from the table in
  `src/rating/cvss.rs`: `UPDATE_GOLDEN=1 cargo test --test integration
  cvss_modules`. Don't edit them.

Report templates (8.9, ADR-0030):

- The core gives facts, the template the colors and the layout.
- Typst hashes the arguments of every call of a template function. Never pass a
  large table as an argument. Capture it in a closure, and create that closure
  once and not per element in a loop, since each new one is hashed again. The
  same goes for `context`. `namer` and `assumption-texts` in `style.typ` are
  examples.
- A new file of the default package must also go into the list in
  `src/report/world.rs`. A new block goes into `blocks.typ`, `lib.typ`, the
  table in `docs/design/08_09_reporting.md` and `BLOCKS` in
  `src/report/tests/blocks.rs`.
- The sections use the blocks in `blocks/` directly. The exported ones in
  `blocks.typ` add a paragraph break.
- Blocks draw no heading and no page break and don't refer to other parts of the
  report. The sections get such sentences through `draw-overview` and
  `draw-heat-maps`.
- Text of the user in a table cell goes through `fitted`, in a column with an
  `fr` or fixed width, never `auto`. Otherwise long IDs run into the next one.
- Typst cuts off table rows that can't break and are longer than a page, without
  an error. `detail-table` measures an entry before it keeps its rows together.
- Use `rating_scheme.level_is_factor` to tell a rated level from a computed one,
  not the number of factors or the scales.

## When the IR changes

Update in one go:

- the module of `_lower/` that writes the part, and the serde types in
  `src/ir.rs` (every key is required);
- the version: `IR_VERSION` in `_lower/__init__.py` and `src/ir.rs`,
  `tests/data/minimal.ir.json` and `test_pairs.py`;
- the golden files (`UPDATE_GOLDEN=1 pytest`), `tests/data/minimal.ir.json` for
  a new top-level key, and the objects that `tests/integration/common.rs`
  builds;
- chapter 8.10.

The JSON of a treatment is also written out in `src/report/data.rs` and some
files of `tests/integration/`. A change of the report data raises its
`format_version` (8.9).

## Architectural invariants (from accepted ADRs)

- Python ≥ 3.12, abi3 wheels (`cp312-abi3`). Users installing prebuilt wheels
  need no Rust toolchain. Other platforms build the source distribution, which
  needs one.
- The Python front end holds no analysis logic: it lowers to a versioned IR and
  calls the core once, getting back an opaque `Analysis` handle (ch. 8.10).
- No Python callbacks in the hot path: rules and rating schemes are declarative
  data, evaluated in Rust in parallel with the GIL released (ADR-0005).
- No global registry; a `Model` is built from explicitly passed values
  (ADR-0003).
- IDs: element `[a-z0-9][a-z0-9-]*`, namespaced by component as `ota-eu/api`;
  threat `<rule-id>@<full-element-id>`, deterministic (ADR-0006, ADR-0007).
- One threat per rule and element (ADR-0008). Controls never suppress threats
  (ADR-0010). Rules target the type that declares their properties (ADR-0023).
- Property fields are annotated `Prop[T]` (class access gives `Expr[T]`,
  instance access `T`), expressions are plain `Expr[T]` without a schema
  parameter, and `typing_extensions` is the one Python runtime dependency
  (ADR-0004).
- Rating scales are `enum.Enum` subclasses defined in Python, not PyO3 enums
  (ADR-0024).
- Report generation needs no network and no system dependencies (Typst World
  with bundled fonts, template and diagraph). Bundled third-party code must be
  Apache-2.0-compatible and listed in license notices.
