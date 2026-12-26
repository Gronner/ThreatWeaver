# 8.12 Testing

Each layer is tested where it lives:

| Layer | Tool | Scope |
|-------|------|-------|
| Native core | `cargo test` | Unit tests per module and integration tests of the core's public interface in one binary (`tests/integration/main.rs`) |
| Python front end and boundary | `pytest` | Runs against the native module built with `maturin develop`, so the tests cover lowering and the call into the core |
| Wheels | `pytest` | The same suite against each built wheel, installed into a fresh environment, on every platform of the matrix (7.2) |
| Static typing | `pyright` (strict) | Checks `python/`, `tests/python/`, `examples/`, `benchmarks/` and `docs/site/`. The typed API (8.2) is part of the contract. |

Linting is part of the same pipeline: `cargo fmt --check` and `clippy` with
warnings denied for Rust, `ruff check` and `ruff format --check` for Python.

The recipes live in the `justfile`, and CI calls the same ones (7.2).

## Strategy

- **A feature is tested on each level it touches**: the core with hand-written
  or edited IR, the lowering, the public API from end to end, the static typing
  and the report. The tests of the core reach input that the front end never
  writes.
- **The core tests edit one IR.** They start from the golden IR of the web shop
  fixture (`tests/data/webshop.md`) or from a minimal document, and change one
  thing at a time. The expected result of every change is exact: the IDs, the
  order, and the messages of the problems.
- **Order doesn't matter.** Results, findings, report data and DOT are compared
  for the IR in reverse order.
- **Golden files** hold the IR and the text of the reports, and `UPDATE_GOLDEN=1
  pytest` rewrites them. The CVSS modules are compared with the table in the
  core, and `UPDATE_GOLDEN=1 cargo test` generates them again. A changed file is
  part of the review.
- **A test must be able to fail.** A test of a check is tried by mutation: it
  has to fail if the check is removed or broken.
- **Static misuse** is tested in `tests/python/test_typing.py`, where a wrong
  call carries a rule-specific `# pyright: ignore[...]`. An ignore with no error
  to suppress fails the check. Only pyright runs
  ([ADR-0004](../adr/0004-typed-extensible-property-schemas.md), 8.6).
- **Documents with facts about the code are tested**: the example of the README
  with its output, the code and output of the user guide
  (`tests/python/test_guide.py`), the examples in `examples/`, the names of the
  blocks in 8.9 and in the guide, the list of allowed actions in 7.2, the links
  of the documentation site to the repository, the examples in the docstrings
  and the [requirement trace](../requirements/requirement-trace.md). Whether the
  reference of the Python API is complete needs the built site, so `just docs`
  checks it (7.2) and not `pytest`.
- **Code we use is not tested again.** The CVSS tests cover how we use the
  `cvss` crate and not its formulas: every generated member against the value of
  the crate, the levels at their boundaries, and a few published examples of
  FIRST for the whole path.

## Reports

Typst only reports errors in the branches of a template that run. So the report
tests build reports with and without each optional part, such as manual threats,
findings or a matrix.

- The report data and the DOT are compared as exact data and strings.
- Tests in the core compile real reports and read the text, the position and the
  fill of what is on the pages: the sections, the colors by rank, text that must
  not overlap or leave its cell. The text inside the diagram isn't part of that.
- Tests in Python read the PDF with `pypdf`, which covers the text in the
  diagram, the tags and the language.
- The default template has to pass PDF/UA-1, and the same input has to give the
  same bytes, for any number of threads.
- Names that look like Typst or DOT code are tested as names of elements,
  boundaries and flows and in the title of a rule.
- The largest diagram that is allowed (100 elements, 200 flows, nested
  boundaries) must lay out. Debug builds compile the WebAssembly interpreter
  with `opt-level = 3` (`Cargo.toml`), since that otherwise takes minutes.
