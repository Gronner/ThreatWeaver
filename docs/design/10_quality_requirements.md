# 10. Quality Requirements

<!-- arc42: Quality requirements in the form of a quality tree and concrete scenarios. -->

## 10.1 Quality Tree

```text
Quality
├── Usability
│   ├── U1 Type-checked modeling
│   ├── U2 Reuse via functions and components
│   └── U3 Actionable diagnostics
├── Traceability and stability
│   ├── T1 Stable threat IDs
│   └── T2 No silent loss of assessment data
├── Extensibility
│   ├── E1 Specialized element types
│   └── E2 Custom rating schemes and templates
├── Auditability
│   └── A1 Reproducible ratings and residual risk
├── Performance
│   └── P1 Analysis time for large models
└── Portability
    └── O1 Installation without system dependencies
```

## 10.2 Quality Scenarios

| ID | Scenario | Expected response |
|----|----------|-------------------|
| U1 | A user misspells a property name or assigns a string to a boolean property. | The type checker reports the error in the IDE before the model runs. If type checking is skipped, validation reports it with the element ID. |
| U2 | A user models two identical backend regions. | A single component function is instantiated twice. Element IDs are namespaced automatically and don't collide. |
| U3 | A model has three duplicate IDs and one dangling reference. | One analysis run reports all four problems with their IDs. |
| T1 | A rule's wording or condition is revised. The model is unchanged. | The IDs of all threats the rule still produces stay the same, and their assessment entries remain attached. |
| T2 | An element is renamed. Entries still name the old threat IDs as strings. | The entries are reported as orphaned with up to three suggestions each. `Eliminate` entries are listed as eliminated instead. Object references resolve to the current IDs. |
| E1 | A user needs a `KeyStore` element with HSM-related properties. | The user subclasses `DataStore` and a property schema in their own code. No change to the library is needed. Existing `DataStore` rules match the new type. |
| E2 | An organization uses its own 4×4 risk matrix and a corporate report layout. | The matrix is defined as data in Python. The layout is a custom Typst template. No change to the library is needed. |
| A1 | An auditor asks why a threat has residual risk *medium*. | The report shows the original factors with their rationales, the factor changes made by the treatment with their rationales, and the recomputed result. |
| P1 | A developer calls `analyze(model, assessment)` on 2,000 DFD elements (800 nodes and 1,200 flows) with 500 rules. | Interactive response: the median is at most 0.5 s on the reference machine, measured as described [below](#measuring-p1). |
| O1 | A user installs ThreatWeaver from a compatible prebuilt wheel on a machine without Rust, Graphviz or TeX and without network access to anything but the package index. | Installation and report generation succeed. |

### Measuring P1

Measure the median wall time from the public Python call to its return on an
idle reference machine, with a release wheel and all available Rayon threads.
The model and partial assessment already exist. Lowering, JSON encoding, core
analysis and the default check for denied lint findings count. Building the
model, reading the lazy threat views and generating a PDF do not.

The goal is interactive use on a developer laptop. The reference machine is a
desktop (Ryzen 9 3900X, 12 cores, 24 hardware threads, 31 GiB usable RAM,
Ubuntu 26.04.1 LTS), not a measurement of laptop performance. Record the
software versions and workload with each comparison. The one-thread run and
phase measurements help explain the result; they have no targets of their own.

**Target.** The median of `200-24/public` in `just bench analyze` is at most
0.5 s. It was 0.302 s after the refactoring (December 23, 2026, revision
`56ab0ab8`). The target adds 50% to that for variation between runs and is
rounded up to the next tenth of a second. For 1.0.0-rc.1, the median was 0.327 s
(December 26, 2026, revision `2dc4826f`). The target doesn't cover
`Analysis.report()`, which is measured separately and has no target.

**Check before a release.** Run `just bench analyze` by hand on the idle
reference machine, at the revision to be released, and compare the median with
the target. It isn't part of CI, since shared runners vary too much. If the
median is above the target, repeat the run once. If it stays above, find the
cause before the release. Raising the target needs a reason, recorded here.
