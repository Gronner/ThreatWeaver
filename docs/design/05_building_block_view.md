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
| Python front end | The public, fully typed API: model elements, property schemas, rule expressions, assessment, rating scheme definitions, profiles, report options. Holds no logic beyond construction and lowering. |
| Native core | Validation, rule evaluation, threat identification, assessment merging and status, rating computation, lints, report generation. |
| Bundled resources | The default Typst report template, fonts, and the vendored diagraph Typst package. Compiled into the native module or shipped as package data. |

Important interfaces:

- **Python API**: the public interface (see [chapter 3](03_context_and_scope.md)).
- **Lowering interface**: an internal, versioned intermediate representation
  (IR) of model, rules, rating scheme and assessment. It's the only data that
  crosses from Python to Rust. Results cross back as read-only objects (lints,
  threats, status), and the report is written to a file.

## 5.2 Level 2

### 5.2.1 Python front end

| Module (planned) | Responsibility |
|------------------|----------------|
| `threatweaver.model` | `Model`, the element base classes (`ExternalEntity`, `Process`, `DataStore`, `Flow`, `Boundary`), `Asset`, `Control`, `ControlKind`, `Assumption`, `Component`, `request_response`. |
| `threatweaver.props` | The property schema base class, typed field descriptors, built-in property schemas and enums. |
| `threatweaver.rules` | `Rule`, the expression builders (comparison, boolean logic, collection predicates, type tests), manual threat definitions (`ManualThreat`, to keep them apart from the generated `threatweaver.analysis.Threat`). |
| `threatweaver.assessment` | `Assessment`, triage, ratings, treatments (`Accept`, `Mitigate`, `Eliminate`, `Transfer`), residual factor modifications, verifications, references. |
| `threatweaver.rating` | Rating scheme definitions as data: factor scales (Python enums), typed rating and residual classes, combination steps, matrices, thresholds. Built-in schemes: simple and matrix. A package: `rating/__init__.py` holds the above, the submodules `threatweaver.rating.cvss31` and `cvss40` the CVSS schemes with their generated scales. |
| `threatweaver.lints` | The lint IDs (`Lint`), the levels (`LintLevel`) and the configuration (`LintConfig`), which profile, model and analysis call each provide. The findings are `LintFinding` in `threatweaver.analysis`, the exception for `deny` is `LintError` in `threatweaver.errors`. |
| `threatweaver.profiles` | The `Profile` type and the built-in profiles `generic` (STRIDE, CVSS v4.0) and `simple` (the same rules, the simple scheme). Standard profiles come later. |
| `threatweaver.analysis` | `analyze`, the read-only views of the result and `Analysis.report`, which passes the report options (template, fonts, creation date, language, PDF/UA check) to the native core and writes the file. The report has no module of its own. |
| `threatweaver._lower` | Internal. Converts the Python objects into the IR and calls the native core. |

### 5.2.2 Native core

| Crate module (planned) | Responsibility |
|------------------------|----------------|
| `bindings` | PyO3 entry points. Converts the lowered IR into Rust types and exposes results to Python. Releases the Python interpreter lock during analysis. |
| `ir` | The intermediate representation: elements with type chains, typed property values, flows, boundaries, assets, controls, assumptions, rules, rating scheme, assessment. Parsing and the version check. |
| `schema` | Property schemas and enums: resolved fields in method resolution order, defaults, value checks against types. |
| `model` | The indexed IR: elements, assets, components, boundaries. Relations and derived values the core resolves (`Flow.data`, `Flow.crosses_boundary`). |
| `validate` | Model validation: ID syntax, unique IDs, references, boundary nesting, flow endpoints, values against schemas, the rules including the types of their conditions. |
| `engine` | Rule expression evaluation over elements (parallel, three-valued), threat instantiation. Description templating is planned. |
| `threat` | The generated threats, with category, affected assets and the `undecided` marker. |
| `ids` | ID syntax, construction and indexing (`<threat-id>@<element-id>`, component namespaces). |
| `analysis` | The `Analysis` result: runs parse, validate, evaluate, merge and the lints in order and keeps the result. |
| `assessment` | Merges the assessment with the threats: status derivation, orphan detection, assumption propagation. |
| `rating` | Generic engine for data-defined schemes (the combination vocabulary). CVSS v3.1 and v4.0 through the `cvss` crate. Residual computation. |
| `lint` | The lint registry (ID, default level, declarative check), the validation of the level configuration and the findings. It runs after the assessment merge, for every lint that isn't `allow`. |
| `report` | `report::data` builds the report data model, `report::dot` generates the DOT of the overview diagram, `report::world` is the Typst world (virtual files, bundled fonts and packages), and `report::generate` compiles the template to a PDF. The bundled resources are in `resources/`. |
| `export` | Serializes structured results (JSON). |

## 5.3 Level 3

> *Not yet documented.* Will be refined once the implementation of the building
> blocks above starts.

## 5.4 Repository Layout

maturin's mixed layout puts the Python package and the Rust crate side by side.

| Path | Content |
|------|---------|
| `python/threatweaver/` | Python front end, the stubs of the native module (`_core.pyi`) and `py.typed` |
| `src/` | Rust crate `threatweaver-core`, built as the native module `threatweaver._core` |
| `tests/python/` | pytest tests and typing tests |
| `deny.toml`, `justfile`, `.github/workflows/` | Dependency policy, local and CI tasks, CI workflows (see 7.2) |
