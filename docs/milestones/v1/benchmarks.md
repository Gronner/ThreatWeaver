# Work package 4: benchmarks

[SR-PERF-01](../../requirements/stakeholder-requirements.md) calls for
interactive analysis of thousands of elements with hundreds of rules.
[Scenario P1](../../design/10_quality_requirements.md) measures the public
Python call. The other measurements explain its cost or describe the report,
which is outside P1. The [results](#results) are at the end of this document.

## Decisions

1. Time `analyze(model, assessment)` with its defaults. The default deny check
   reads `Analysis.lints` before returning. `Analysis.threats` is lazy. Count
   the former in P1, not the latter. Never add phase medians to obtain P1.
2. Use Criterion for both languages. A Rust executable embeds CPython with
   PyO3 and calls the installed release wheel. Only the harness calls Python;
   the engine still evaluates declarative rules without callbacks
   ([ADR-0005](../../adr/0005-declarative-rules-without-python-callables.md)).
3. Generate workloads by index, without randomness. Hold the rule count fixed
   when varying the DFD size. Use fewer rules for reports to control the
   length of the document independently of the analysis benchmark.
4. Run by hand on an idle machine. No benchmark or timing assertion in CI or
   `just test`. Normal tests cover small inputs and measurement setup only.
5. WP4 checks that the measurements work. Record observations here for WP7;
   do not choose optimizations or a numerical target. WP7 takes a baseline
   before refactoring, repeats the same cases afterward and sets and checks
   the target. Neither P1 nor SR-PERF-01 closes in WP4.

For WP7, use the post-refactoring all-thread P1 median on the reference
machine. Allow a margin for run-to-run variation (start with 50% and round
up). If that would no longer be interactive, flag the gap for review rather
than relaxing the goal. Document the chosen margin and fixed limit in
chapter 10. Check it manually before releases, not on shared CI runners.

## Workloads

DFD elements include both nodes and flows. The overview diagram limits nodes
and flows separately; trust boundaries count toward neither limit.

One service has a client outside a component, a gateway exposed as a port,
a worker and a data store. Two request/response pairs connect client to
gateway and gateway to worker. Two unpaired flows read and write the store.
Only the client pair crosses a trust boundary. Clients share a public zone;
each component has its own zone nested in the internal zone. The component
owns an audit control on the worker and a classified order record named by
the client, carried by all six flows and held in the store.

### Analysis

Use 100 service domains. Service `i` (starting at zero) belongs to domain
`i % 100`. Each domain gets five rules with distinct IDs, titles containing
`{{ target.name }}` and these conditions. Use typed properties for the
service domain and logging, and the domain's protocol on each flow.

| Target | Condition in addition to the domain or protocol match | Matches per service |
|---|---|---:|
| Client | An affected order record has this domain (`of_type`, `any`). | 1 |
| Process | Audit logging is off (gateway only). | 1 |
| Data store | A stored record in the domain has at least medium integrity. | 1 |
| Flow | `crosses_boundary` | 2 |
| Flow | `pair.is_set()` and the counterpart is authenticated (`pair.where`). | 4 |

Use the simple rating scheme. Rate the client and gateway threats and, for
`i % 4 == 0`, the store threat. Give each a medium rating with a rationale;
accept alternate entries in construction order, starting with the first.
Build entries from rule and element references, not an earlier analysis.
Only `unassessed-threat` fires. Expect no undecided threats or orphans.

| Services | Nodes | Flows | DFD elements | Type-compatible rule/element pairs | Threats | Entries | Findings |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 25 | 100 | 150 | 250 | 40,000 | 225 | 57 | 168 |
| 50 | 200 | 300 | 500 | 80,000 | 450 | 113 | 337 |
| 100 | 400 | 600 | 1,000 | 160,000 | 900 | 225 | 675 |
| 200 (P1) | 800 | 1,200 | 2,000 | 320,000 | 1,800 | 450 | 1,350 |
| 400 | 1,600 | 2,400 | 4,000 | 640,000 | 3,600 | 900 | 2,700 |

### Reports

Both report sizes use the same three rules in total, shared by all domains:
a client reminder, missing gateway logging and boundary crossings. Rate only
the client threats as above. Count nodes separately from flows as in chapter
[8.9](../../design/08_crosscutting_concepts.md#89-reporting).
Only the overview diagram is subject to the 100-node and 200-flow limits.

| Services | Nodes | Flows | Threats | Entries | Findings | Diagram |
|---:|---:|---:|---:|---:|---:|---|
| 25 | 100 | 150 | 100 | 25 | 75 | `drawn` |
| 500 | 2,000 | 3,000 | 2,000 | 500 | 1,500 | `too_large`, notice instead of the diagram |

## How to measure

`just bench` runs all groups. `just bench analyze`, `just bench scaling` and
`just bench report` select one. Run cases sequentially. In a full run,
use the all-thread P1 result in both the scaling and thread comparisons.

- Build a locked `release` wheel into a fresh directory under `target/` and
  install it with the locked test dependencies into a fresh environment.
  Neither the editable installation nor `release-quick` qualifies. Use the
  same CPython installation for linking and loading the interpreter. Set the
  interpreter home to its base prefix and use the fresh environment's package
  path. Exclude user packages and inherited search paths. Check the resolved
  paths of both `threatweaver` and `_core` before timing anything.
- Build the Criterion target with the release profile, separately from the
  extension. Start separate processes with `RAYON_NUM_THREADS` set to one and
  to the available logical CPU count for P1 and the engine. Use all available
  threads for the other cases. Keep thread counts in benchmark IDs.
- Warm up each case. Use at least ten samples, flat sampling for long cases,
  one large input at a time. Exclude build, import, setup and result disposal
  from the timed operation. Consume results and verify them outside timing.
  Keep Criterion samples and named baselines under `target/`. Record median
  and minimum per iteration, sample count, revision, hardware, OS, Python,
  Rust, Criterion, profile, thread count and workload counts. Do not treat
  the middle number on the console as a median.
- Time construction, lowering with scales, JSON encoding, the public call,
  first reads of threats and lints, and construction through consumption of
  both views. Use fresh handles for first reads and `raise_on_deny=False`
  only to prepare an uncached lint read. Scaling times the public call.
- Use the same JSON for Rust parsing, validation (including template checks),
  evaluation, merge, lint settings and checks, and complete core analysis.
  Prepare each phase's inputs outside its timer. Compare the diagnostic path
  with the real analysis, including threat IDs, ratings and findings.
- Time `Analysis.report()` returning bytes from a prepared analysis. Use the
  default template, English, PDF/UA and December 21, 2026. Separately time
  data preparation including serialization and world setup, Typst layout and
  PDF export. Use benchmark-only access to the existing private functions.
  Clear Typst's cache between documents as `report::generate` does. Count
  pages with pypdf and record bytes outside timing. On Linux record the peak
  RSS of a separate process per report size before PDF inspection, not a
  claimed allocation count for Typst alone.

### Flamegraphs

`just flamegraph [analyze|report-small|report-large] [iterations] [frequency]`
profiles only the core on the IR of P1 or of a report workload, without
Criterion or Python in the graph. It needs Linux, `perf` and
`cargo-flamegraph`, and `kernel.perf_event_paranoid` at 1 or lower. The SVG and
`perf.data` are written to `target/flamegraphs/`. The `profiling` profile is
`release` with symbols, and frame pointers are on. Use the graphs to find where
the time goes, and `just bench` to measure it.

## Prototype

A throwaway Criterion 0.8.2 executable embedded CPython 3.12.11 with PyO3
0.30.1 on the
[reference desktop](../../design/10_quality_requirements.md#measuring-p1).
It imported both modules from an isolated release wheel of `4e497c8c` on
December 21, 2026. Rust was 1.101.0-nightly (4ebd25825). These are feasibility
measurements, not a baseline for refactoring. Each row used a fresh process,
warm-up and ten flat samples. Times exclude inspection of the result. The
median empty Python call in this harness was 28 ns.

| Operation | Rayon threads | Median | Minimum | Pages | Bytes | Peak RSS (KiB) |
|---|---:|---:|---:|---:|---:|---:|
| P1 | 1 | 10.314 s | 10.166 s | – | – | 333,280 |
| P1 | 24 | 9.864 s | 9.694 s | – | – | 335,412 |
| Report, 100 nodes | 24 | 0.936 s | 0.918 s | 49 | 1,353,541 | 290,920 |
| Report, 2,000 nodes | 24 | 85.906 s | 84.364 s | 764 | 25,521,484 | 3,108,152 |

The small PDF contained the diagram. The large PDF named both counts in the
omission notice and continued with the tables. The prototype left two
questions to the phase measurements: how much of P1 lies outside parallel
evaluation, and how much of the large report is layout rather than export.
The [results](#results) answer both.

## Variations

The first four are small correctness tests. The rest are checks of the local
release recipe, not timing tests in the normal test suite.

| # | Case | Expected result |
|---|---|---|
| 1 | Build twice at the same size, with a different size in between. | Identical canonical IR and result IDs. |
| 2 | Two services, analysis rules. | 20 DFD elements, 500 rules, 18 threats, 5 entries, 13 findings. The gateway matches the logging rule, the worker does not. |
| 3 | Inspect a client pair, an internal pair and a store flow. | Only the first pair crosses a boundary. Both pairs match the counterpart rule; the unpaired flow does not. |
| 4 | One service, report rules. | Four threats, one entry, three findings. A default PDF includes the diagram. |
| 5 | Run from a checkout with a dev installation. | Both Python modules come from the fresh environment. Reject a wrong import before collecting samples. The dev installation is unchanged. |
| 6 | Run the analysis group. | Both thread counts match the 200-service row in the analysis table and yield identical threat IDs and findings. Sample the public call and engine at both thread counts, the remaining phases at the full thread count. |
| 7 | Read views repeatedly. | Each timed first read starts uncached. A second read on the same handle returns the cached tuple and is not timed. |
| 8 | Run the scaling group. | All five rows match, with 500 rules throughout. Reject a count mismatch rather than reporting a faster run. |
| 9 | Render the small and large cases. | Both rows match. Check diagram status and PDF contents, including the omission notice and the last service in the large report. Record pages, bytes and peak RSS. |
| 10 | Save a baseline, then repeat against it. | Compare like cases only. Keep the saved baseline. A time difference alone does not fail WP4. |

## Order of implementation

Each step has its own review. The design is reviewed before step 1.

1. `bench-generator`: `benchmarks/workload.py`, the import and type-checking
   paths in `pyproject.toml` and `tests/python/test_benchmark_workload.py`.
   Cover variations 1 to 4. Check mutations of counts and determinism.
2. `bench-recipe`: `benchmarks/run.py` for build and process setup,
   `benchmarks/measure.py` for Python operations, `benchmarks/main.rs` for
   Criterion and the core phases, `Cargo.toml`, `Cargo.lock`, `justfile` and
   `tests/python/test_benchmarks.py`. Register a `harness = false` bench
   target and a Criterion dev-dependency. Check variations 5 to 8 and 10,
   mutations of any statistics we calculate and the wheel from the sdist.
   Run `just audit`, `just sbom`, `just notices` and `just notices-check`.
   Review any changes to `THIRD-PARTY-LICENSES.md`. Add a new license to
   `deny.toml` only after checking its compatibility with Apache-2.0.
   Keep the benchmarks outside distribution artifacts.
3. `bench-report`: extend the same harness, recipes and tests with variation
   9. In `Cargo.toml` and `src/report/mod.rs`, gate access to layout and
   export behind a non-default benchmark feature. No new Python API or change
   to the default template. Verify the wheel without that feature.
4. `bench-results`: run the complete recipe. Record the results and WP7
   investigation points here. Update [the trace](README.md) with the actual
   recipe and test names. Both rows remain partial until WP7.

## Results

`just bench --save-baseline wp4` ran on December 22, 2026 on the
[reference desktop](../../design/10_quality_requirements.md#measuring-p1), at
revision `6ff90e1c` without local changes. It took 65 minutes, 42 of them for
the samples and phases of the large report. Versions: Linux 7.0.0-48, glibc
2.43, CPython 3.12.11, Rust 1.101.0-nightly (4ebd25825 2026-10-15), Criterion
0.8.2, release profile. The desktop session stayed open, with a load average
of 0.28 before the start, and the CPU frequency governor was `powersave`.

Every case has ten samples. All workload counts match the tables above, and
both thread counts gave identical threats and findings. The samples stay in
`target/benchmarks/baselines/wp4` on that machine and aren't committed. WP7
takes its own baseline before it changes the code.

### Analysis

The public call, with the difference of a second run (`just bench scaling
--baseline wp4`, same revision, shortly afterward):

| Services | DFD elements | Rayon threads | Median | Minimum | Median of the second run |
|---:|---:|---:|---:|---:|---:|
| 25 | 250 | 24 | 1.086 s | 1.071 s | 1.149 s (+5.8%) |
| 50 | 500 | 24 | 2.167 s | 2.158 s | 2.164 s (−0.1%) |
| 100 | 1,000 | 24 | 4.377 s | 4.360 s | 4.402 s (+0.6%) |
| 200 (P1) | 2,000 | 24 | 9.260 s | 9.194 s | 8.975 s (−3.1%) |
| 200 | 2,000 | 1 | 9.598 s | 9.464 s | – |
| 400 | 4,000 | 24 | 19.044 s | 18.878 s | 19.472 s (+2.2%) |

The operations for 200 services. They overlap, so they don't add up to P1:

| Operation | Rayon threads | Median | Minimum |
|---|---:|---:|---:|
| Python: construct the model and assessment | 24 | 31.1 ms | 30.1 ms |
| Python: lower | 24 | 63.6 ms | 62.6 ms |
| Python: encode as JSON | 24 | 10.5 ms | 10.4 ms |
| Python: first read of `threats` | 24 | 18.7 ms | 18.5 ms |
| Python: first read of `lints` | 24 | 5.6 ms | 5.3 ms |
| Python: construct, analyze and read both views | 24 | 9.380 s | 9.269 s |
| Core: parse | 24 | 18.2 ms | 18.2 ms |
| Core: validate | 24 | 9.156 s | 9.122 s |
| Core: evaluate the rules | 24 | 64.5 ms | 63.8 ms |
| Core: evaluate the rules | 1 | 358.7 ms | 349.8 ms |
| Core: merge | 24 | 0.86 ms | 0.86 ms |
| Core: lint | 24 | 1.28 ms | 1.28 ms |
| Core: complete analysis | 24 | 9.311 s | 9.246 s |

### Report

| Operation, 24 Rayon threads | 100 nodes, median | Minimum | 2,000 nodes, median | Minimum |
|---|---:|---:|---:|---:|
| `Analysis.report()` | 0.946 s | 0.913 s | 82.758 s | 80.991 s |
| Prepare data and world | 2.3 ms | 2.2 ms | 163.7 ms | 162.0 ms |
| Typst layout | 0.877 s | 0.875 s | 73.181 s | 72.307 s |
| PDF export | 41.6 ms | 41.1 ms | 0.803 s | 0.765 s |

| Nodes | Diagram | Pages | Bytes | Peak RSS (KiB) |
|---:|---|---:|---:|---:|
| 100 | `drawn` | 50 | 1,320,200 | 170,228 |
| 2,000 | `too_large` | 820 | 24,878,657 | 1,590,092 |

### After the first two fixes

Flamegraphs of these workloads showed one dominant cause for each slow path.
Both were fixed right away instead of in WP7, without changing any output:

- **Analysis.** 93% of the samples were in rendering the rule templates during
  validation, nearly all of it building and converting the same variables for
  every rule, title and description. `ElementContext` in `src/render.rs` now
  builds them once per element and adds only `relevant_controls` per rule.
  Validation still renders every compatible pair, so rendering a threat still
  can't fail afterwards (chapter 8.4).
- **Report.** 91% of the samples were hashing. Typst memoizes calls of template
  functions and hashes their arguments, so each name lookup hashed the table of
  all elements. `namer` in the default template captures the table instead,
  which hashes it once.

`just bench --baseline wp4` at revision `72306d3c`, on the same day and machine
with the same versions, took 14 minutes:

| Operation | Rayon threads | Before, median | After, median | After, minimum | Change |
|---|---:|---:|---:|---:|---:|
| Public call, 25 services | 24 | 1.086 s | 0.085 s | 0.084 s | −92.1% |
| Public call, 50 services | 24 | 2.167 s | 0.159 s | 0.155 s | −92.7% |
| Public call, 100 services | 24 | 4.377 s | 0.303 s | 0.294 s | −93.1% |
| Public call, 200 services (P1) | 24 | 9.260 s | 0.612 s | 0.598 s | −93.4% |
| Public call, 200 services | 1 | 9.598 s | 0.879 s | 0.860 s | −90.8% |
| Public call, 400 services | 24 | 19.044 s | 1.236 s | 1.187 s | −93.5% |
| Core: validate, 200 services | 24 | 9.156 s | 0.437 s | 0.422 s | −95.2% |
| `Analysis.report()`, 100 nodes | 24 | 0.946 s | 0.841 s | 0.823 s | −11.1% |
| `Analysis.report()`, 2,000 nodes | 24 | 82.758 s | 8.585 s | 8.425 s | −89.6% |
| Typst layout, 2,000 nodes | 24 | 73.181 s | 6.932 s | 6.801 s | −90.5% |

Threats and findings are byte-identical to the baseline at all five sizes, and
so are both PDFs before and after the template change. Peak RSS of the large
report is about the same (1,563,744 KiB). The short operations that the fixes
don't touch were up to 12% slower in this run, so don't read differences of
that size as an effect of the code.

### Observations for WP7

These are starting points for the assessment, not decisions.

- P1 takes 0.6 s, within the few seconds of the goal in chapter 10. WP7 sets the
  numerical target.
- Validation is still the largest part of P1, about 70%, and runs on one thread.
  Evaluating the rules takes about 0.07 s with 24 threads and 0.36 s with one.
- Lowering and encoding take about 13% of P1 together.
- The public call grows about linearly with the elements while the rules stay
  fixed. The effect of the number of rules wasn't measured.
- Layout is 81% of the large report. Twenty times the nodes take 9 times the
  layout time for 16 times the pages, but only the small report contains the
  diagram, which takes about half of its samples.
- The three report phases leave 0.7 s of the large public call unexplained
  (8.6 s before the fix). Clearing Typst's cache and releasing the document
  don't explain it: before the fix, everything outside layout and export was
  0.6% of the samples. The phases run in the benchmark executable, the public
  call in the wheel. Whether that matters wasn't checked.
- The two baseline runs differ by up to 6%. Earlier trial runs of
  the analysis on the same day had P1 medians between 9.5 and 12.6 s, so
  close other programs and repeat a surprising result.
