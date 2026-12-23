# Work package 7: refactoring

**Status: decided on 2026-12-23, sessions 1 to 4 done.** All findings except C5
are applied, in the five sessions [below](#sessions).

The baseline is `wp7`, measured on 2026-12-22 at revision `73ac37f2` on the
[reference desktop](../../design/10_quality_requirements.md#measuring-p1).
`just bench --baseline wp7` compares with it.

## Baseline

Medians of ten samples, 24 Rayon threads unless noted. The second run measured
the same code again, so its difference is noise.

| Operation | Median | Second run |
|---|---:|---:|
| Public call, 25 services | 0.085 s | −1.0% |
| Public call, 50 services | 0.156 s | −0.8% |
| Public call, 100 services | 0.279 s | +1.1% |
| **Public call, 200 services (P1)** | **0.585 s** | +0.9% |
| Public call, 200 services, 1 thread | 0.800 s | −0.6% |
| Public call, 400 services | 1.108 s | +0.1% |
| Python: lower | 68.3 ms | −6.8% |
| Python: encode as JSON | 10.6 ms | −0.3% |
| Core: parse | 17.9 ms | +6.5% |
| Core: validate | 389.5 ms | +1.4% |
| Core: evaluate the rules | 61.9 ms | +2.3% |
| Core: evaluate the rules, 1 thread | 329.7 ms | −6.7% |
| Core: merge | 0.85 ms | 0.0% |
| Core: lint | 1.25 ms | +0.1% |
| Core: complete analysis | 493.9 ms | +4.5% |

| Report | 100 nodes | Second run | 2,000 nodes | Second run |
|---|---:|---:|---:|---:|
| `Analysis.report()` | 0.845 s | +0.4% | 5.233 s | −0.8% |
| Prepare data and world | 2.3 ms | −0.2% | 157.2 ms | −0.1% |
| Typst layout | 0.775 s | 0.0% | 3.967 s | +1.2% |
| PDF export | 43.4 ms | −1.4% | 0.805 s | +2.0% |
| Pages | 50 | | 820 | |
| Peak RSS | 177 MiB | | 1,527 MiB | |

- **Noise.** Public calls differ by about 1%, report phases by up to 2%, and the
  phases of the analysis by up to 7%. Smaller changes aren't an effect.
- **Against work package 4.** P1 was 0.612 s after the two fixes there. The
  large report went from 8.6 to 5.2 s, although it has charts now: the threats
  are grouped in one loop since work package 12. The small one is unchanged.

### What the flamegraphs show

Shares come from the profile, milliseconds from the benchmark. Milliseconds for
a part of a phase are estimates from both. The shares of parsing and validation
in the profile agree with their measured times.

- **Analysis.** Validation is two thirds of P1. About 340 ms of its 390 ms
  render the rule templates: a title and a description for each of 320,000 pairs
  of a rule and an element, on one thread. All descriptions of the workload are
  empty, so half of these calls render an empty text.
- **Rule evaluation** runs on all threads, and the graph splits it into frames
  too narrow to add up. Over the whole analysis, hashing strings for lookups by
  ID has 11% of the samples.
- **Small report.** The WebAssembly module of diagraph takes 30%, for one
  diagram.
- **Large report.** Nearly everything is Typst itself: tables, text shaping,
  hashing. Our own code (`report::data`) has 1.4%.
- **The unexplained time** of work package 4 is mostly clearing Typst's cache
  (`comemo::evict`). It has 4.5% of the large and 2.3% of the small profile, and
  the public call is 0.30 s and 24 ms longer than its phases.

## Findings

Size is the expected diff: S below 100 lines, M up to 500, L above. Moved lines
count. "Output" says whether golden files or report bytes change.

### A. Behavior

| ID | Finding | Benefit | Size | Output |
|---|---|---|---|---|
| A1 | **Misspelled properties** (decided). Lowering compares what is set on a schema object or an asset with its declared fields. The constructor stops raising `TypeError` and leaves the report to lowering | Closes U1. Today `props.encryptd = True` is silent | S | no |
| A2 | **Wrong types name no object.** `ExternalEntity("a", 5)` gives `invalid IR: invalid type: integer 5`, `Rule(when=True)` and a component as a flow endpoint give an `AttributeError`. Check texts, conditions and endpoints in lowering | Every such mistake is collected and names its ID, as in U3 | M | no |
| A3 | **Repeated message.** A component with the ID `5` and three elements reports the same problem four times, once for each path built from it | One mistake, one message | S | no |
| A4 | **P1 target and its manual check** in chapter 10 (required by this work package) | Closes SR-PERF-01 and P1 | S | no |

For A1, a schema object that belongs to no element is never checked, and one
shared by two elements is reported for both. Attributes that users add to a
schema object on purpose become problems.

### B. Performance

| ID | Finding | Benefit | Size | Output |
|---|---|---|---|---|
| B1 | **Check templates in parallel, and those without placeholders once** (`Checker::templates`). Rules are independent, and the engine already renders in parallel. The order of the problems stays | The largest part of P1, about 340 ms on one thread. On 12 cores P1 could fall to about 0.3 s | S | no |
| B2 | **The result grows quadratically with assumptions.** Each treatment holds a full copy of each assumption, and each copy lists all threats that rely on it. With one assumption, 400 threats give 1.8 MB of JSON and 1,600 give 25.5 MB. Keep IDs in the core, and let the Python view look up the shared `AssumptionView` | Removes the one real scaling defect found. The benchmark has no assumptions and doesn't show it. The Python API stays | M | report data format 9, same bytes of the default report |
| B3 | **`&` and <code>&#124;</code> always evaluate both sides.** Stop when the left side decides | Less work for rules that start with a selective test. Matters most with few cores: evaluation is 40% of P1 on one thread | S | no |
| B4 | **Index the elements by type** in `Model`. Validation (twice) and the engine each compare every rule with the type chain of every element, a million times in P1 | Replaces three copies of the same filter, and saves a few percent of P1 | S | no |
| B5 | **Lowering repeats work per element**: the fields and the schema of a class are collected again for each object, and two scans over all rules run per rule and per entry | About a third of lowering in a Python profile, so up to 20 ms of P1 | S | no |

### C. Structure

| ID | Finding | Benefit | Size | Output |
|---|---|---|---|---|
| C1 | **`_lower.py` has 1,758 lines and one class with about 60 methods** for nine passes. Make it a package: collecting and IDs, schemas and values, rules, rating scheme, assessment. The pyright rules switched off for the whole file then only need to be off where they must | The module every feature touches gets readable. Follows the passes in 5.3.1 | L, mostly moved | no |
| C2 | **`validate.rs` has 1,154 lines**, about 450 of them the type checker for rule conditions. Move it to `validate/condition.rs`, next to `validate/assessment.rs` | Two separate jobs in two files. `expr` (183 lines) splits along its operators | M, mostly moved | no |
| C3 | **Repeated small logic in the core.** Treatment kinds are compared as strings in eight places, the residual of a treatment is matched out in four, a category is built by hand in three although `Category::of` exists, and sorting IDs without repeats is written out seven times | An enum and a few methods. The compiler then finds a forgotten kind | M | no |
| C4 | **Repeated small logic in lowering.** The full ID of an object is built in six places, "report once" is written out six times | Two helpers. Fixes A3 on the way | S | no |
| C5 | **Long functions**: `Component.__init__` (about 125 lines), `Profile.derive` (119), `Scheme::resolve` (124), `merge` (87) | Easier to read. No defect behind it | M | no |
| C6 | **Leftovers**: stale comments (`Threat::affected_assets`, `Schemas::is_schema`), five hand-written caches in `Analysis` that `cached_property` replaces, a stale gap in the trace of SR-USE-02.1 | Small | S | no |
| C7 | **The core accepts IR that the front end never writes.** `kinds`, `evidence` and `addressed_by` may be missing, only so that hand-written IR in tests can leave them out. Require them once D2 gives the tests one document | One strict format instead of two | S | no |

### D. Tests

| ID | Finding | Benefit | Size | Output |
|---|---|---|---|---|
| D1 | **Shared helpers for the Rust tests.** `golden`, `problems` and `run` are copied into 13 to 16 files, `entry`, `rating`, `bare` and others into 3 to 6. Make the 16 files in `tests/` modules of one test binary with a common module | An IR change touches one place. One binary to link instead of 16. (A common module in separate binaries would warn about unused helpers) | M | no |
| D2 | **One minimal IR document.** `schema.rs` (twice), `rating/steps.rs` and `tests/rules.rs` each write one by hand, with the version | A new required key is added once | S | no |
| D3 | **Files named after their history**: `assumption_results.rs`, `manual_threat_results.rs`, `test_report_wp2.py`, `test_rating_scheme_gaps.py`. Merge them into the file of their topic | Tests are found where one looks for them | M, moved | no |
| D4 | **Shared helpers for pytest** (the one that collects the problems of a model exists nine times, the one that reads the text of a PDF three times) | As D1, smaller | S | no |
| D5 | **Tests refer to work packages and variation numbers** ("variations 23 to 26", "review findings"). Describe the behavior instead | A test explains itself. Needed before F2, which removes the documents behind the numbers | S | no |

### E. Public Python API

After 1.0 each of these would break users.

| ID | Finding | Benefit | Size | Output |
|---|---|---|---|---|
| E1 | **Categories and control kinds come back as strings.** A user passes `Stride.TAMPERING` and gets `Category(enum_id=..., variant="TAMPERING")`, while rating factors come back as members. Return the member | `threat.category is Stride.TAMPERING` works, and is typed. `Category` goes away | M | no |
| E2 | **No common base class** of `ModelError`, `ReportError` and `LintError` | `except ThreatWeaverError` in scripts and CI | S | no |
| E3 | **`request_response` has no `assets`**, though `Flow` has | Pairs can name assets without building both flows by hand | S | no |
| E4 | **`Profile.extended` is `derive(add=...)`**. Remove it | One way to do it. Only tests and one document use it | S | no |
| E5 | **Names that don't fit**: `Element.explicit_props` is public but only for lowering. `PairExpr` and `Treatment` aren't exported, `Expr`, `ListExpr` and all four treatments are | The reference (work package 8) shows only what users need | S | no |
| E6 | **The README shows no code.** Add a model of about 20 lines with its output, run as a test | The first thing a user looks for on PyPI. Work package 8 can start from it | S | no |
| E7 | **A first run is a wall of warnings.** Without an assessment, `unassessed-threat` reports every threat (13 for three elements and two flows). Report one finding with the count if `analyze` gets no assessment | The findings that say something about the model stay visible. `deny` still fails | S | lint findings |

### F. Documentation

The six documents of this milestone (without this one) have about 22,000 words,
nearly as many as chapter 8 with 25,000. They hold decisions, designs that
chapter 8 repeats, and finished plans. The aim is one place for each kind of
fact: the design documents say what is, the ADRs why, the roadmap what comes
next, and the version history what was.

| ID | Finding | Benefit | Size |
|---|---|---|---|
| F1 | **Wrong statements.** The README says that further rating schemes aren't implemented. Chapter 11.2 says "Nothing is implemented so far". Risks R3 and R9 describe prototypes and M0. SR-MOD-07 and the report still say "data assets", though there is one `Asset` | Readers can trust the documents. The change in the report changes its golden files | S |
| F2 | **Retire the documents of finished work packages**: `rating-schemes.md`, `model-features.md`, `profiles.md`, `report-blocks.md`, and the finished packages in the milestone's README. First move what is still valid (F3). `benchmarks.md` becomes a short how-to in `benchmarks/`. The examples in `examples/` replace the worked examples | About 15,000 words less to keep correct | L, mostly deleted |
| F3 | **Complete the ADRs** (table below) | From 1.0 on they can't be amended, so this is the last chance to clean them up | M |
| F4 | **Shorten the roadmap** to the rest of v1, the deadlines, the plans after v1 and the postponed features. The implementation order and M0 are history | About half of its 221 lines | S |
| F5 | **Split chapter 8** (2,600 lines) into one file per section, with the same numbers. Drop the history of IR versions 2 to 7. Replace the long tables of messages in 8.5 by the rules for messages and a few examples, since the tests hold the exact texts. In 8.12, keep the strategy and drop the list of test files | A section can be read and changed on its own, and a new message no longer needs an edit in the design | L, mostly moved |
| F6 | **One ADR index.** `docs/adr/README.md` and chapter 9 hold the same table of 29 rows. Chapter 9 links to it | One edit per ADR | S |
| F7 | **Keep the requirement trace, as a living document** next to the requirements, with a test that every test it names exists (today all do) | The one part of the milestone with lasting value, protected against the renames of D1 and D3 | M |
| F8 | **Shorten `AGENTS.md`** (526 lines). More than half is a log of work packages. Keep commands, conventions, invariants and pitfalls, and link to the design | Less to read in every session, and nothing that contradicts the design | M |

The ADRs in detail:

| ADR | Change |
|---|---|
| New: report templates | The core gives facts and the template draws them. Blocks and sections are the public interface. Colors by rank, without green. No bundled plotting package. Today only in this milestone and in 8.9 |
| New: performance target | P1 is measured by hand on a reference machine and never in CI. Today only in `benchmarks.md` and chapter 10 |
| 0002 | Add the form of the boundary: one versioned JSON document, internal, no compatibility between versions |
| 0004 | State the choice of pyright and its reasons here, instead of pointing to "decision 5 of the v1 milestone" |
| 0013 | Add that no tables of ISO/SAE 21434 or IEC 62443 are reproduced. No ADR or design chapter says so |
| 0014 | Keep the results of the spike that led to the decision, and add the learnings of the spike document, which is deleted |
| 0029 | State the rule IDs and drop the renaming from M0 |
| 0026 to 0029 | Implemented, but still *Proposed*. The maintainer accepts them |

Work packages 8 and 9 already plan the ADRs for the documentation tools and the
stability policy.

### Looked at and left alone

- **Typst layout and export**, most of the report time: it is Typst's own code.
- **Clearing Typst's cache**: at most 6% of a report. Keeping the cache would
  hold its memory between reports.
- **Parsing the IR twice** (version, then document): at most 18 ms, and the
  message about a wrong version depends on it.
- **Repeated scans in `report::data`**: preparing the data is 3% of the large
  report.
- **The three overloads of `Model` and `Profile`**, 14 parameters each: the
  typing of the rating class needs them.
- **The template package**: work package 12 has just restructured it.
- **Rust and Python tests of the same feature** (512 and 767 test functions):
  the core tests edit the IR, the Python tests go through the public API. Which
  ones are redundant isn't measured, so none are proposed for removal.
- **The other design chapters, the glossary and `tests/data/webshop.md`**: they
  describe the current state, apart from F1.

## Decisions

Decided by the maintainer on 2026-12-23:

1. All findings are applied except C5 (long functions): no defect is behind
   them, and C1 to C3 rework some of the longest code anyway.
2. **A1**: the message suggests the nearest declared property (`did you mean
   'encrypted'?`), with `difflib`. pyright catches a misspelled property in the
   constructor and in an assignment, but not through `setattr` or `**values`.
3. **A4**: the P1 target is set from the measurement after the refactoring, with
   the rule in [benchmarks.md](benchmarks.md#decisions).
4. **E1**: `Category` goes away. The member is the only way to read a category.
5. **E4**: `Profile.extended` goes away.
6. **F2**: the finished documents are deleted, not archived. No decision that is
   still relevant may get lost: a list says for every decision in them where it
   went, or why it is no longer relevant. The maintainer checks the list before
   the deletion is merged.
7. **F2**: the Typst spike is deleted, too. ADR-0014 gets its learnings: the
   measurements, the size limit and its cause, and the comparison with
   graphviz-pure. The links in the roadmap, chapters 8 and 11 and `Cargo.toml`
   then point there.
8. **F8**: `AGENTS.md` is shortened now and stays untracked until the user
   documentation (work package 8).

## Sessions

Each session starts from the reviewed result of the one before, has its own
bookmark and ends with a green `just lint` and `just test`. It has one change
per finding, and updates the design chapters its findings affect.

| # | Findings, in order | Done when |
|---|---|---|
| 1 | F1, D1, D2, D3, D4, D5, C7 | No test is lost: the numbers of Rust and Python tests are compared before and after, and every difference is explained |
| 2 | C1 with C4 and A3, C2, C3 | Golden files and PDF bytes of both examples are identical |
| 3 | A1, A2, E1 to E7 | Chapters 8.1, 8.4, 8.5, 8.7, 8.8 and 8.11 describe the new behavior, and U1 is done in the trace |
| 4 | B2, B4, B1, B3, B5, C6, then the benchmark and A4 | Threats and findings of all benchmark sizes and the PDF bytes of both examples are identical. `just bench --baseline wp7` ran on an idle machine, after asking the maintainer. The P1 target is in chapter 10 |
| 5 | F3, F7, F2, F4, F5, F6, F8 | The list of decision 6 is checked, no link is broken, and the design describes the final code |

F1 changes the report's wording ("data assets"), so its golden files change on
purpose. Take the reference PDFs for sessions 2 and 4 at the start of each.
Session 5 also deletes this document, once its decisions have moved.

| Session | Status |
|---|---|
| 1 | Done. The [numbers of tests](#tests-before-and-after-session-1) differ by one |
| 2 | Done. The [numbers of tests](#tests-before-and-after-session-2) differ by 20 |
| 3 | Done. The [numbers of tests](#tests-before-and-after-session-3) differ by 65 |
| 4 | Done. P1 takes 0.302 instead of 0.585 s ([benchmark](#benchmark-after-session-4)). The [numbers of tests](#tests-before-and-after-session-4) differ by 23 |
| 5 | Open |

### Tests before and after session 1

| | Before | After | Difference |
|---|---:|---:|---|
| Rust | 512 | 513 | One new test: the core rejects IR without `kinds`, `evidence` or `addressed_by` (C7) |
| Python | 1,029 | 1,029 | None |

- 20 of the 188 Rust unit tests moved to the integration tests
  (`assessment_problems.rs`). They checked the validation of the assessment
  through `analyze`, so they need the same helpers.
- One Rust test and 12 Python tests have new names that say what they check (D3,
  D5, C7). Every other name is unchanged.

### Tests before and after session 2

| | Before | After | Difference |
|---|---:|---:|---|
| Rust | 513 | 514 | One new test: an unknown kind of treatment in the IR gives a problem that lists the known kinds (C3) |
| Python | 1,029 | 1,048 | 19 new cases: a component whose ID isn't a string is one problem, not another one for each element (A3), and 18 for mistakes that are made twice, such as a wrong item listed twice |

- No test was renamed or moved, and no golden file changed. The PDFs of both
  examples, with and without their assessment, have the same bytes as before.
- Wrong items listed twice were reported twice in the `elements` and
  `assumptions` of `Model`, the children of a boundary, `controls`,
  `relates_to`, the rules of a profile and `Component(...)`. Found in the
  review, and fixed with the same helper (in the constructor of `Component` on
  its own list). The same goes for a flow in a boundary, a boundary with more
  than two parents, a flow with the same wrong element at both ends, and wrong
  values in a list.
- "Report once" now compares with all problems found so far, not only with those
  of the same call. Two assessment entries for one threat that name the same
  wrong assumption therefore give one message instead of two equal ones, and so
  do two rules with one ID and the same wrong kind.

### Tests before and after session 3

| | Before | After | Difference |
|---|---:|---:|---|
| Rust | 514 | 517 | Three new tests: `unassessed-threat` without an assessment, its singular and a model without threats, and with a first entry (E7) |
| Python | 1,048 | 1,110 | 62 new cases: 8 for misspelled properties (A1), 44 for wrong texts, conditions, endpoints, pairs and ports (A2), 4 for the common base class (E2), 2 for `explicit_props` and for lowering that leaves the properties alone (E5), the example of the README (E6), and 3 for the finding of a first run (E7) |

- Six Python tests have new names, since what they check has changed: two that
  expected a `TypeError` for an undeclared property (A1), the one that found the
  scales by enum ID and now finds every enum (E1), and three for
  `Profile.extended` (E4). E1 and E3 changed the assertions of existing tests.
- Only E7 changed golden files: the reports without an assessment (`plain.txt`,
  `webshop.txt`, `locker-shop.txt`). The PDFs of both examples with their
  assessment have the same bytes as before.
- **A2** covers more than its three examples. A probe of every constructor
  showed that each text ended in `invalid IR`, and that a wrong `pair`, a wrong
  port and a wrong predicate of `any`, `all` and `where` crashed like a wrong
  endpoint or condition. No text ends in `invalid IR` any more.
- **Exports (E5)**: `PairExpr` and `Treatment` are exported, instead of taking
  back `Expr` and `ListExpr`, which users need for annotations.
- **First run (E7)**: an assessment without entries counts as none, so the IR
  stays at version 7. The finding names no threats, since the default template
  would print all their IDs in one cell.

### Tests before and after session 4

| | Before | After | Difference |
|---|---:|---:|---|
| Rust | 517 | 525 | Eight new tests: the size of a result whose threats share an assumption (B2), the elements of a type and a type that is repeated in a chain (B4), the order of the problems, plain text and one that is too long (B1), and all combinations of `&` and `|` and the side that isn't evaluated (B3) |
| Python | 1,110 | 1,125 | Fifteen new cases: three for the shared view of an assumption (B2), four for a class that gets another property later, for schemas with the same name, for element types that compare equal and for a copy of a rule (B5), one for a model that is released after lowering (B5), two for the schemas of element types that compare equal, and five for views that are read-only and built once (C6) |

- No test was renamed or moved, and no golden file changed. After every change,
  the PDFs of both examples, of a model whose treatments share assumptions and
  of both report workloads had the same bytes as before. The threats and
  findings of all benchmark sizes were the same, too.
- 6,000 random variants of the golden IR gave the same results and problems in
  the old and the new core, and so did the old and the new lowering for every
  model that the Python tests build.
- **B2**: with one assumption, the JSON of 1,600 threats has 1.5 MB instead of
  33 MB.
- **B1**: a template without placeholders can fail, too, since minijinja takes
  fuel for each byte it writes. A text above about 6.4 MB runs out of it. But it
  does so for every element, so one is enough to check.
- **B5**: the caches live as long as one lowering. A cache for the whole process
  would miss a property that a class gets later. `Schema._store` runs in the
  constructor, outside of a lowering, and looks up only the names it is given.
  The caches compare classes by identity, since a metaclass can make two of them
  equal.
- **C6**: a `cached_property` accepts an assignment, so the public views stay
  read-only properties, each with a private `cached_property` behind it.
- Found and left alone: `any` and `all` don't stop at the item that decides, and
  a property without `Prop[T]` in its annotation is reported again for each
  object that sets it.

### Benchmark after session 4

`just bench --baseline wp7` ran once on December 23, 2026 at revision
`56ab0ab8`, in 12 minutes. Medians of ten samples, 24 Rayon threads unless
noted. The baseline is older than session 3, so the differences include it.

| Operation | `wp7` | After | Change |
|---|---:|---:|---:|
| Public call, 25 services | 0.085 s | 0.046 s | −46.2% |
| Public call, 50 services | 0.156 s | 0.087 s | −44.3% |
| Public call, 100 services | 0.279 s | 0.159 s | −43.0% |
| **Public call, 200 services (P1)** | **0.585 s** | **0.302 s** | **−48.4%** |
| Public call, 200 services, 1 thread | 0.800 s | 0.623 s | −22.1% |
| Public call, 400 services | 1.108 s | 0.626 s | −43.5% |
| Python: lower | 68.3 ms | 44.4 ms | −34.9% |
| Python: encode as JSON | 10.6 ms | 10.7 ms | +1.2% |
| Core: parse | 17.9 ms | 19.1 ms | +6.6% |
| Core: validate | 389.5 ms | 165.4 ms | −57.5% |
| Core: evaluate the rules | 61.9 ms | 51.8 ms | −16.4% |
| Core: evaluate the rules, 1 thread | 329.7 ms | 251.8 ms | −23.6% |
| Core: merge | 0.85 ms | 0.87 ms | +2.4% |
| Core: lint | 1.25 ms | 1.28 ms | +2.0% |
| Core: complete analysis | 493.9 ms | 236.5 ms | −52.1% |

| Report | 100 nodes | Change | 2,000 nodes | Change |
|---|---:|---:|---:|---:|
| `Analysis.report()` | 0.844 s | −0.1% | 5.227 s | −0.1% |
| Prepare data and world | 2.3 ms | +2.5% | 171.3 ms | +8.9% |
| Typst layout | 0.768 s | −0.8% | 3.910 s | −1.4% |
| PDF export | 43.8 ms | +0.8% | 0.830 s | +3.1% |

- B1 and B4 both affect validation, B3 and B4 both affect evaluation. This run
  doesn't separate them.
- B2 has no effect here, since the workload has no assumptions. Its gain is the
  size of the result (see above).
- Two phases of the large report are slower by more than the noise. The cause
  isn't known: in `src/report`, only the format version changed outside the
  tests. The whole report didn't get slower.
