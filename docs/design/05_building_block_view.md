# 5. Building Block View

<!-- arc42: The static decomposition of the system into building blocks and their relationships. -->

## 5.1 Whitebox Overall System

```text
┌──────────────────────── threatweaver (wheel) ────────────────────────┐
│                                                                      │
│  ┌──────────────────────────────┐        ┌─────────────────────────┐ │
│  │ Python front end             │ lowers │ Native core             │ │
│  │ (package threatweaver)       │──IR───▶│ (threatweaver._core)    │ │
│  │                              │◀───────│                         │ │
│  └──────────────────────────────┘ result └─────────────────────────┘ │
│                                                                      │
│  ┌──────────────────────────────┐                                    │
│  │ Bundled resources            │  default template, fonts,          │
│  │                              │  diagraph package (Graphviz WASM)  │
│  └──────────────────────────────┘                                    │
└──────────────────────────────────────────────────────────────────────┘
```

| Building block | Responsibility |
|----------------|----------------|
| Python front end | The public, fully typed API: model elements, property schemas, rule expressions, assessment, rating scheme definitions, profiles, report options. Lowers inputs, builds result views and raises exceptions. Holds no analysis logic. |
| Native core | Validation, rule evaluation, threat identification, assessment merging and status, rating computation, lints, report generation. |
| Bundled resources | The default Typst report template, fonts, and the vendored diagraph Typst package. Compiled into the native module or shipped as package data. |

Important interfaces:

- **Python API**: the public interface (see [chapter 3](03_context_and_scope.md)).
- **Lowering interface**: an internal, versioned intermediate representation
  (IR) of model, rules, rating scheme and assessment. This is the input to the
  native analysis call. The result stays in the core behind an opaque handle.
  Python reads it as JSON into read-only views (threats, lints,
  assumptions). The report crosses back as the bytes of the PDF.
  `Analysis.report` writes them to a file if it is given a path.

## 5.2 Level 2

### 5.2.1 Python front end

| Module | Responsibility |
|--------|----------------|
| `threatweaver.model` | `Model`, the element base classes (`ExternalEntity`, `Process`, `DataStore`, `Flow`, `Boundary`), `Asset`, `Control`, `ControlKind`, `Assumption`, `Component`, `request_response`. |
| `threatweaver.props` | The property schema base class, typed field descriptors, built-in property schemas and enums. |
| `threatweaver.rules` | `Rule`, the expression builders (comparison, boolean logic, collection predicates, type tests), manual threat definitions (`ManualThreat`, to keep them apart from the generated `threatweaver.analysis.Threat`). |
| `threatweaver.assessment` | `Assessment`, triage, ratings, treatments (`Accept`, `Mitigate`, `Eliminate`, `Transfer`), residual factor modifications, verifications, references. |
| `threatweaver.rating` | Rating scheme definitions as data: factor scales (Python enums), typed rating and residual classes, combination steps, matrices, thresholds. Built-in schemes: simple and matrix. A package: `rating/__init__.py` holds the above, the submodules `threatweaver.rating.cvss31` and `cvss40` the CVSS schemes with their generated scales. |
| `threatweaver.lints` | The lint IDs (`Lint`), the levels (`LintLevel`) and the configuration (`LintConfig`), which profile, model and analysis call each provide. The findings are `LintFinding` in `threatweaver.analysis`, the exception for `deny` is `LintError` in `threatweaver.errors`. |
| `threatweaver.profiles` | The `Profile` type and the built-in profiles `generic` (STRIDE, CVSS v4.0) and `simple` (the same rules, the simple scheme). Standard profiles come later. |
| `threatweaver.analysis` | `analyze`, the read-only views of the result and `Analysis.report`, which passes the report options (template, fonts, creation date, language, PDF/UA check, risk colors in the diagram) to the native core and writes the file. The report has no module of its own. |
| `threatweaver.errors` | The public exceptions `ModelError`, `ReportError` and `LintError`, and their base class `ThreatWeaverError` (8.11). |
| `threatweaver._fields` | Internal. The descriptors behind typed fields: `Prop` for properties, `Rel` and `Affected` for relations, `Counterpart` for the pair of a flow, `Derived` for values the core derives. On a class they give rule expressions, on an instance values. |
| `threatweaver._annotations` | Internal. Reads the annotations of property schemas and rating classes, and looks up names in them. |
| `threatweaver._expr` | Internal. The rule expressions, which build a tree of `Node` objects and evaluate nothing. Their types `Expr`, `ListExpr` and `PairExpr` are exported from `threatweaver` for annotations. |
| `threatweaver._lower` | Internal, a package. Converts the Python objects into the IR (5.3.1). `threatweaver.analysis.analyze` passes the IR to the native core. |
| `threatweaver._core` | The native module (5.2.2). `_core.pyi` holds its hand-written type stubs. |

### 5.2.2 Native core

| Crate module | Responsibility |
|--------------|----------------|
| `bindings` | PyO3 entry points. Converts the lowered IR into Rust types and exposes results to Python. Releases the Python interpreter lock during analysis. |
| `pool` | The threads for analyses and reports, also in a forked process (8.10). |
| `ir` | The intermediate representation: elements with type chains, typed property values, flows, boundaries, assets, controls, assumptions, rules, rating scheme, assessment. Parsing and the version check. |
| `schema` | Property schemas and enums: resolved fields in method resolution order, defaults, value checks against types. |
| `model` | The indexed IR: elements (by ID and by type), assets, components, boundaries. Relations and derived values the core resolves (`Flow.data`, `Flow.crosses_boundary`). |
| `validate` | Model validation: ID syntax, unique IDs, references, boundary nesting, flow endpoints, values against schemas, the rules. `validate::condition` checks the types of rule conditions, `validate::assessment` the rating scheme and the assessment entries. |
| `engine` | Rule expression evaluation over elements (parallel, three-valued), threat instantiation, manual threats. |
| `render` | The titles and descriptions of rules: minijinja templates, compiled when the IR is indexed, checked by validation and rendered for each threat. |
| `threat` | The threats, with category, affected assets and the `undecided` marker. |
| `ids` | ID syntax, construction and indexing (`<rule-or-threat-id>@<full-element-id>`, component namespaces). |
| `analysis` | The `Analysis` result: runs parse, validate, evaluate, merge and the lints in order and keeps the result. |
| `assessment` | Merges the assessment with the threats: status derivation, orphan detection, assumption propagation. |
| `rating` | Generic engine for data-defined schemes (the combination vocabulary). CVSS v3.1 and v4.0 through the `cvss` crate. Residual computation. |
| `lint` | The lint registry (ID, default level, declarative check), the validation of the level configuration and the findings. It runs after the assessment merge, for every enabled and applicable lint (8.8). |
| `report` | `report::data` builds the report data model, `report::dot` generates the DOT of the overview diagram, `report::world` is the Typst world (virtual files, bundled fonts and packages), and `report::generate` compiles the template to a PDF. The bundled resources are in `resources/`. |

## 5.3 Level 3

This level covers the blocks whose inside isn't obvious from the tables in 5.2:
the lowering in the front end, and the analysis pipeline, the rating and the
report in the core. Chapter
[8.11](08_11_error_handling_and_diagnostics.md#811-error-handling-and-diagnostics) describes
what happens when one of them finds a problem.

### 5.3.1 Lowering

`threatweaver._lower` turns a `Model`, an optional `Assessment` and the lint
levels of the call into one IR document, a JSON-compatible dict (8.10).
Everything that needs the identity of Python objects happens here, since the
core only sees IDs.

`lower_with_enums` is what `analyze` calls. It returns the IR and the `Enum`
classes the IR refers to, by enum ID, so that the views can turn the enum values
of a result back into Python members. `lower` returns the IR only. Each call
works on a fresh internal state and leaves the model unchanged. What lowering
works out about a class (its properties, their types, its type ID, the schema of
an element type) is kept in this state for the other objects of the class, and
not beyond the call, since a class can get another property later.

The passes run in this order. Later ones look up what earlier ones found:

| Pass | What it does |
|------|--------------|
| Collect | Follows references from the flows, elements, components and boundaries of the model to everything they reach. Adds the assets, assumptions and manual threats passed to `Model`. |
| Assign IDs | Collects the controls of the elements. Builds the full ID of every object from its component path and registers it by object identity. Finds two objects with one ID. |
| Check ports | Checks that flows from outside a component end at its ports. |
| Resolve boundaries | Finds the parent of each boundary and the innermost boundary of each element. |
| Lower the model | Converts elements, assets, components, boundaries, controls and assumptions. |
| Lower the rules | Converts the rules of the profile with their expression trees, then the manual threats. |
| Lower the scheme | Converts the rating scheme of the model, its profile or the simple one, with its combination steps. |
| Lower the assessment | Converts the entries, and resolves the threats, controls and assumptions they name. |
| Lower the lint levels | Layers the configurations of profile, model and call. |

The modules of the package follow the passes:

| Module | Passes |
|--------|--------|
| `_lower` | The entry points, the IR version, the order of the passes and the finished document |
| `_lower.state` | None. `State` is what the passes share: the problems, the collected objects and their IDs, the registered schemas and enums. |
| `_lower.collect` | Collect, assign IDs |
| `_lower.schemas` | None of its own (below). Property schemas, enums, and the encoding of values and literals |
| `_lower.objects` | Check ports, resolve boundaries, lower the model |
| `_lower.rules` | Lower the rules, with conditions and manual threats |
| `_lower.scheme` | Lower the scheme |
| `_lower.assessment` | Lower the assessment |
| `_lower.lints` | Lower the lint levels |

Each module except `_lower` holds one class with the methods of its passes. A
class derives from the one whose methods it needs: `Collecting` from `State`,
`Schemas` from `Collecting`, and the other passes from `Schemas`, those for the
assessment and the lint levels by way of `Schemes`. `_lower` combines them into
one class and runs it.

Property schemas and enums have no pass of their own. They are registered when
something in the model first uses them, so the IR holds only those in use. All
passes add to one list of problems. Lowering raises it after the last pass, or
returns the IR with its lists sorted.

Lowering reads the declarations of properties from the `Prop` descriptors in
`_fields` and the conditions from the `Node` trees in `_expr`. It depends on the
modules that define the model, rules, rating, assessment and lints, and none of
them depends on it. It doesn't call the native module.

### 5.3.2 Analysis pipeline

`analysis::analyze` runs the stages of the core in a fixed order. Each one takes
the result of the one before:

```text
IR (JSON text)
   │
   │  ir::parse              JSON, IR version, shape of the document
   ▼
Ir
   │
   │  validate::validate     index the IR, then check all of it
   ▼
Model
   │
   │  engine::run            evaluate rules, add manual threats, sort
   ▼
Vec<Threat>
   │
   │  assessment::merge      status, residual risk, controls, orphans
   ▼
Merged
   │
   │  lint::run              every enabled and applicable lint (8.8)
   ▼
Analysis
```

| Type | Role |
|------|------|
| `ir::Ir` | The parsed document, one Rust type per kind of definition. References are still plain IDs. |
| `model::Model` | The `Ir` with lookup tables, the resolved `Schemas`, the `Scheme` and the compiled `Templates`. `Model::index` builds it even if the IR has problems. Only a `Model` that `validate` returned is consistent. |
| `threat::Threat` | A threat with its rendered texts. The engine leaves its `Assessed` part empty, and the merge fills it in. |
| `assessment::Merged` | The assessed threats, and the control states, eliminated threats, orphans and assumptions. |
| `analysis::Analysis` | The `Model`, the contents of `Merged`, the lint settings and the findings. The handle that Python holds wraps it. |

- **Validation makes the later stages safe.** It checks the types of rule
  conditions, renders every rule template for every element the rule targets
  (plain text only for one, 8.4), and checks the rating scheme and the
  assessment entries. The merge checks for duplicates of duplicates once the
  threats are known. Other errors in evaluation and merge are safety nets.
- **Work on pairs of a rule and an element is parallel**, with rayon. The engine
  evaluates each pair independently and sorts the threats afterwards. Validation
  checks the templates of each rule independently and keeps the problems in the
  order of the rules. The result depends neither on the number of threads nor,
  for the threats, on the order of the IR. Everything else runs on one thread.
- `lint` takes part twice: validation calls it to check the configured levels,
  and `analyze` calls it to run the lints on the merged result.

Which modules a stage uses, apart from `ir`, which all of them use:

| Module | Uses |
|--------|------|
| `schema` | `ids` |
| `model` | `ids`, `schema`, `rating`, `render` |
| `render` | `ids`, `model` |
| `validate` | `ids`, `schema`, `model`, `render`, `rating`, `lint` |
| `engine` | `ids`, `model`, `threat`, `assessment` |
| `threat` | `assessment` |
| `assessment` | `ids`, `model`, `rating`, `threat` |
| `lint` | `model`, `rating`, `threat`, `assessment` |

Two pairs of modules use each other. `Model` holds the compiled templates of
`render`, which reads the `Model` to render them. A `Threat` holds the
`Assessed` part that `assessment` defines, and `assessment` works on threats.
No stage uses `analysis`, `report` or `bindings`, and only `lib` and `bindings`
use PyO3, so the pipeline runs in Rust tests without Python.

### 5.3.3 Rating

`rating` computes the risk level and risk value of a rating from data. It knows
no scheme by name except the CVSS versions (8.6).

| Part | Responsibility |
|------|----------------|
| `rating` | `Scheme`, a validated rating scheme. `Scheme::resolve` checks a definition and returns the scheme or all its problems. `rating`, `residual` and `eliminated` give a `RatingResult`: the factors, the level, and the value and CVSS vector if there are any. |
| `rating::steps` | The combination vocabulary of composed schemes. Its `Checker` validates a tree of steps, including the range of sums, and `evaluate` computes it. It uses integers only, so nothing is rounded. |
| `rating::cvss` | One table per CVSS version with the Base metrics, their values and their ranks. It builds the vector string of a rating, gets the score from the `cvss` crate and maps the score to a level. |

- `Scheme` chooses by its `Kind`: a composed scheme evaluates its steps, a CVSS
  scheme goes through the table. Callers don't see the difference.
- A residual is computed like a rating, from the original factors with the
  changed ones replaced and marked.
- The Python modules `rating/cvss31.py` and `rating/cvss40.py` are generated
  from the tables in `rating::cvss`, and a test fails if they differ
  ([ADR-0028](../adr/0028-cvss-scores-from-the-cvss-crate.md)).
- `rating` depends on `ir` and `schema` only, and `rating::cvss` on neither. The
  merge computes the results, validation resolves the scheme, and `lint` and
  `report` read both.

### 5.3.4 Report

`report::generate` turns an `Analysis` and the `Options` of the call into the
bytes of a PDF:

```text
Analysis ──▶ data::build ──▶ data.json ──┐
                 │                       ▼
             dot::diagram          ReportWorld ──▶ layout ──▶ export ──▶ PDF
                                         ▲
    template, fonts, date, language,     │
    diagram_risk_colors ─────────────────┘
```

| Part | Responsibility |
|------|----------------|
| `report::data` | `ReportData`, the facts of the report as serializable types, with a format version (8.9). It computes the statistics, and holds nothing about the presentation except the diagram. |
| `report::dot` | `Diagram`: the DOT text of the overview diagram, the same in pieces that name the risk levels to color, the texts of its labels, and whether the model is too large to draw. |
| `report::world` | `ReportWorld`, the file system of the Typst compiler. It holds the report data, the bundled fonts, packages and default template, and gives access to a custom template directory. |
| `report::wrap` | `wrap-words`, a function for the default template: the places where a word can wrap that is wider than its column ([ADR-0032](../adr/0032-wrap-long-words-with-a-native-function.md)). |
| `report` | `generate` and `Options`. It checks the language code, runs the template (layout), writes the pages as PDF (export) and turns the errors of Typst into messages with a location. |

- Only `report::world` reads the file system: extra fonts, and files inside the
  directory of a custom template. Nothing in `report` writes files.
- Presentation is up to the Typst template, not to the Rust code. The default
  template and its package are in `resources/`. In the package, `blocks/` has a
  function for each part of the report and `sections.typ` builds the sections of
  the default report from them (8.9). `blocks.typ` ends each block with a
  paragraph break for templates. `lib.typ` exports these blocks, the sections,
  `report-style` and the palettes. The rest is internal: `style.typ` with the shared helpers,
  `color.typ` with the colors and `charts.typ` with the bars and heat maps.
- `report::data` reads the `Analysis` and the types it is made of. `report::dot`
  reads only the `Model` and the highest level per element that `report::data`
  computed, and `report::world` knows neither: it gets the data as bytes. No
  other part of the core except `bindings` uses `report`.

## 5.4 Repository Layout

maturin's mixed layout puts the Python package and the Rust crate side by side.

| Path | Content |
|------|---------|
| `python/threatweaver/` | Python front end, the stubs of the native module (`_core.pyi`) and `py.typed` |
| `src/` | Rust crate `threatweaver-core`, built as the native module `threatweaver._core` |
| `resources/` | Fonts, Typst packages, the default template and the list of bundled third-party components |
| `examples/` | The guide's `quickstart.py`, two larger models and `templates/` |
| `benchmarks/` | Workloads, measurements and [instructions](../../benchmarks/README.md) |
| `tests/python/` | pytest tests and typing tests |
| `tests/integration/` | Rust integration tests in one binary |
| `tests/data/` | Fixtures, golden IR and expected report texts |
| `scripts/` | Distribution checks, wheel tests, release preparation and documentation builds ([7.2](07_deployment_view.md#72-infrastructure-level-2)), SBOM and notices ([8.13](08_13_dependency_audit_and_sbom.md)) |
| `docs/requirements/` | Stakeholder requirements and their trace to code and tests |
| `docs/design/` | Architecture documentation |
| `docs/adr/` | Architecture decisions |
| `docs/milestones/`, `docs/roadmap.md` | Work packages and plans |
| `docs/site/` | Sources of the site: `guide/`, `reference/` and `internal/` ([ADR-0034](../adr/0034-documentation-with-sphinx-on-github-pages.md)). The other directories in `docs/` aren't part of the site |
| `docs/site/extensions/`, `docs/site/static/`, `docs/site/licenses/` | Sphinx extensions, style sheets and licenses of libraries in the theme. The [site build](07_deployment_view.md#documentation-site) uses `check_reference.py`, `rust_docs.py` and `docs_site.py` in `scripts/` |
| `Cargo.toml`, `pyproject.toml`, `Cargo.lock`, `uv.lock` | Build configuration, dependencies and their locked versions |
| `justfile`, `.github/workflows/`, `.github/dependabot.yml` | Local tasks, CI workflows and dependency updates (7.2) |
| `AGENTS.md`, `CONTRIBUTING.md`, `SECURITY.md` | Project conventions, contribution instructions and vulnerability reporting |
| `.github/CODEOWNERS`, `.github/ISSUE_TEMPLATE/`, `.github/PULL_REQUEST_TEMPLATE.md` | Review ownership and templates for bug reports and pull requests |
| `LICENSE`, `licenses/`, `THIRD-PARTY-NOTICES.md`, `THIRD-PARTY-LICENSES.md` | Project license, third-party license texts and notices |
| `deny.toml`, `about.toml`, `about.hbs` | Dependency policy and license report settings |
| `cliff.toml`, `CHANGELOG.md` | Configuration of git-cliff and the generated changelog |
