## 8.12 Testing

Each layer is tested where it lives:

| Layer | Tool | Scope |
|-------|------|-------|
| Native core | `cargo test` | Unit tests per module (IR, validation, engine, ...) |
| Python front end and boundary | `pytest` | Runs against the native module built with `maturin develop`, so the tests cover lowering and the call into the core |
| Wheels | `pytest` | The same suite against each built wheel, installed into a fresh environment, on every platform of the matrix (7.2) |
| Static typing | `pyright` (strict) | Checks the package, the tests and the example models. The typed API (8.2) is part of the contract. |

Linting is part of the same pipeline: `cargo fmt --check` and `clippy` with
warnings denied for Rust, `ruff check` and `ruff format --check` for Python.

- Only pyright is checked. A spike confirmed the descriptor typing (8.2) with
  pyright in strict mode
  ([ADR-0004](../adr/0004-typed-extensible-property-schemas.md)). mypy and
  pyrefly are best effort and don't run in CI (8.6,
  [risk R3](11_risks_and_technical_debt.md)).
- The recipes live in the `justfile`. CI calls the same recipes (see 7.2).
- Rules and the assessment are tested on three levels:
  - The core has unit tests per module and one binary of integration tests,
    `tests/integration/`, whose files share the helpers in `common.rs`:
    `rules.rs` tests every operator on a small hand-written model, `webshop.rs`
    the golden IR and the validation of the model, `assessment_problems.rs` the
    validation of the assessment and `assessment.rs` the merge. All but
    `rules.rs` start from the golden IR and edit it, one variation each.
  - The front end has lowering tests, including the problems only it can find
    (object identity, plain strings for lists). `tests/data/webshop.ir.json`
    is the golden IR, rewritten with `UPDATE_GOLDEN=1 pytest`.
  - `tests/python/test_assessment.py` runs every variation of the web shop
    fixture end to end and compares the statuses, the views and the exact
    `text()`.
    Static misuse is tested in `test_typing.py`, where a wrong call carries a
    rule-specific `# pyright: ignore[...]`. An ignore that has no error to
    suppress fails the check.
- `tests/python/test_readme.py` runs the example of the README and compares its
  output with the one in the README.
- Lints are tested on three levels:
  - `tests/integration/lints.rs` edits the golden IR, one variation per lint.
    For each lint it checks the registry and the default level, what it finds
    and the IDs it names (also in the message), that levels `allow`, `warn` and
    `deny` can be set (and that `allow` finds nothing), the edge cases (defaults
    of required properties, eliminations, the computed residual, `Accept`), the
    validation problems of the configuration, that all findings are collected
    and sorted, and that the findings don't depend on the order of the IR.
  - `tests/python/test_lints.py` runs a model for each lint through the public
    API: levels per layer (profile, model, call), `LintError` with all
    findings and the analysis, `raise_on_deny=False`, and the lowering of the
    configuration.
  - The report tests (below) cover the lint summary with no findings, with
    warnings, with a denied finding and in singular and plural.
  - Each lint test was checked by mutation: it fails if the lint is removed or
    its condition is broken, and the sorting, the check for `allow` and the
    layer order were checked the same way.
- Manual threats are tested on the same levels. In `tests/integration/`,
  `manual_threats.rs` edits the golden IR (every validation problem, the threats
  they produce, the sort order, the order of the IR) and covers the merge
  (statuses, duplicates in both directions, orphans with their reasons,
  eliminations), and `lints.rs` tests the findings on them.
  `tests/python/test_manual_threats.py` runs a small model through lowering and
  the public API (also an element inside a component and the three ways to name
  a threat), and `test_manual_threat_lints.py` the lints. The report tests build
  the report with and without manual threats, since Typst only reports errors in
  the branches that run. Each test was checked by mutation.
- Rating schemes are tested on the same levels, as follows:
  - The combination vocabulary has unit tests in the core per step (results,
    boundaries of `Thresholds`, `Max` and `Min` over members and over numbers)
    and per validation problem, and `tests/integration/rating_schemes.rs` edits
    the golden IR (matrix, custom scheme, CVSS kinds, eliminations, values in
    the result).
  - CVSS tests cover our integration of the `cvss` crate, not its formulas: the
    mapping of every generated member to the crate's value (the drift test of
    the generated modules), typed fields and vector strings giving the same
    rating, rationales by abbreviation, partial residual vectors, the problems
    of vector strings, the score-to-level mapping at its boundaries (0.0, 0.1,
    3.9, 4.0, 6.9, 7.0, 8.9, 9.0; a unit test of the mapping, since not every
    score comes from a vector) and value and vector in the views and the report.
    One or two examples per version from FIRST's examples page check the whole
    path.
  - `tests/python/test_rating.py` runs models with each scheme through the
    public API, `test_typing.py` the static checks of 8.6, and the report tests
    the scheme block, the matrix, values, vectors and the marked factor changes
    (scenarios E2 and A1).
- Reports are tested on four levels:
  - The report data model and the DOT are unit tests of the core against the
    golden IR (`src/report/data.rs`, `src/report/dot.rs`). The DOT is compared as
    exact strings (the web shop, nested and empty boundaries, shapes, and the
    limit at 100 and 101 elements and at 200 and 201 flows), and so is the
    colored DOT, with a level where a color belongs. Both are
    compared for the IR in reverse order, and the size limit, the sorting and
    the escaping were checked by mutation (the test fails without them).
  - `src/report/tests.rs` compiles real reports. It reads the text of the laid
    out pages (so it covers everything but the text inside the diagram) and
    checks the sections, the PDF header, byte-identical output across
    compiles and threads, PDF/UA-1 for the default template (and that a
    template without a title fails it), custom templates, collected template
    errors with file and line, reads outside the template directory, extra
    fonts, and the options. Hostile names (`a*b_c #x $`, `#panic("injected")`,
    `$#panic("x")$`) are checked as the name of an element, a boundary and a
    flow and in a rule title. A model with 100 elements and 200 flows across
    64 boundaries three levels deep must lay out, also with a colored level on
    each of them, and the diagram's
    `fail-on: "error"` and the DOT's `newrank=true` were checked by mutation.
  - The colors and charts are tested there, too: a Typst test template asserts
    for both palettes and for scales of 1 to 30 levels that the ramp gets darker
    and that text and lines have enough contrast. The other tests read the
    filled shapes of the laid out pages (the colors by rank, the lengths of the
    bars, no hue with the gray palette, no text that leaves its cell in a heat
    map) and the SVG of the diagram. The heat maps are checked cell by cell for
    the locker shop, and for 6 by 6 and 10 by 10 matrices and long names.
  - The building blocks are tested in `src/report/tests/blocks.rs`: each one
    alone below a heading (its content, no other heading, no page break and
    PDF/UA-1), its sentence without data, its palette, and all of them together.
    The table of one element is compared with the same table among all elements,
    text run by text run with its position. The names in the table of 8.9 are
    compared with the ones the package exports. `test_v1_examples.py` renders
    the template in `examples/templates/`.
  - `tests/python/test_report.py` runs the public entry point end to end and
    reads the PDF with `pypdf`, which also covers the text in the diagram: the
    text of the PDF, the tags and the language, `path`, determinism, the
    date, threads and the released interpreter lock, hostile names, the size
    limit, templates, fonts and `ReportError`.
  - The wheel check of a release (7.2) runs the whole Python test suite, the
    report tests included, against every built wheel, installed outside the
    source tree: on Linux with glibc and musl, macOS and Windows, x86_64 and
    arm64, with Python 3.12 and 3.15 (`just test-wheel`,
    `just test-wheel-manylinux`, `just test-wheel-musl`).
  - Debug builds compile the WebAssembly interpreter with `opt-level = 3`
    (`Cargo.toml`), since the layout of the largest diagram otherwise takes
    minutes. The report tests take about a minute.
