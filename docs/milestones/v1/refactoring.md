# Work package 7: refactoring

**Status: assessment, nothing is decided.** The maintainer picks the findings to
apply. No code has changed yet.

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

### D. Tests

| ID | Finding | Benefit | Size | Output |
|---|---|---|---|---|
| D1 | **Shared helpers for the Rust tests.** `golden`, `problems` and `run` are copied into 13 to 16 files, `entry`, `rating`, `bare` and others into 3 to 6. Make the 16 files in `tests/` modules of one test binary with a common module | An IR change touches one place. One binary to link instead of 16. (A common module in separate binaries would warn about unused helpers) | M | no |
| D2 | **One minimal IR document.** `schema.rs` (twice), `rating/steps.rs` and `tests/rules.rs` each write one by hand, with the version | A new required key is added once | S | no |
| D3 | **Files named after their history**: `assumption_results.rs`, `manual_threat_results.rs`, `test_report_wp2.py`, `test_rating_scheme_gaps.py`. Merge them into the file of their topic | Tests are found where one looks for them | M, moved | no |
| D4 | **Shared helpers for pytest** (`problems_of`, `lowering_problems`, `text_of`, copied into 4 to 5 files) | As D1, smaller | S | no |

### E. Public Python API

After 1.0 each of these would break users.

| ID | Finding | Benefit | Size | Output |
|---|---|---|---|---|
| E1 | **Categories and control kinds come back as strings.** A user passes `Stride.TAMPERING` and gets `Category(enum_id=..., variant="TAMPERING")`, while rating factors come back as members. Return the member | `threat.category is Stride.TAMPERING` works, and is typed. `Category` goes away | M | no |
| E2 | **No common base class** of `ModelError`, `ReportError` and `LintError` | `except ThreatWeaverError` in scripts and CI | S | no |
| E3 | **`request_response` has no `assets`**, though `Flow` has | Pairs can name assets without building both flows by hand | S | no |
| E4 | **`Profile.extended` is `derive(add=...)`**. Remove it | One way to do it. Only tests and one document use it | S | no |
| E5 | **Names that don't fit**: `Element.explicit_props` is public but only for lowering. `PairExpr` and `Treatment` aren't exported, `Expr`, `ListExpr` and all four treatments are | The reference (work package 8) shows only what users need | S | no |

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

## Recommendation

Do A1 to A4, B1 to B5, C1 to C4, C6, D1, D2, and E1 to E5. Leave C5 and D3 for
when these files are touched anyway, and D4 as well.

If that is too much, the ones that matter most are A1 and A4 (required), B2 (a
defect), B1 (half of P1 for a small change), E1 and E2 (not possible after 1.0),
and C1 (the largest obstacle to further work).

Order, one finding per change and every change green:

1. D1, D2: the tests first, while the code under them is unchanged.
2. C1 with C4 and A3, then C2 and C3: moves, before anything edits these files.
3. A1, A2, then E1 to E5: behavior and API, with chapters 8.1, 8.4 and 8.11.
4. B2, B4, B1, B3, B5, then C6.
5. `just bench --baseline wp7`, then A4.

Moves and performance changes must leave the golden files and the PDF bytes of
both examples identical. For B1 and B3 to B5, the threats and findings of all
benchmark sizes must be identical, too.

## Questions for the maintainer

1. Which findings are applied?
2. **P1 target.** The rule in [benchmarks.md](benchmarks.md#decisions) (the
   median plus 50%, rounded up) gives 1 s for today's 0.585 s. After B1 it may
   allow 0.5 s. Set it from the measurement at the end, as planned?
3. **A1**: should the message suggest the nearest declared property (`did you
   mean 'encrypted'?`), as orphaned entries do? Recommended: yes.
4. **E1**: does `Category` go away, or stay next to the member? Recommended: it
   goes away.
5. **E4**: remove `Profile.extended`? Recommended: yes.
