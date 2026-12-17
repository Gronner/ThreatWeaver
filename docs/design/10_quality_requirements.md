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
| T2 | An element is renamed (new ID). | The old threats' assessment entries are reported as orphaned, with suggestions for the new threat IDs. None are silently discarded. `Eliminate` entries are the exception: they aren't orphaned and are listed as eliminated (see the [roadmap](../roadmap.md)). |
| E1 | A user needs a `KeyStore` element with HSM-related properties. | The user subclasses `DataStore` and a property schema in their own code. No change to the library is needed. Existing `DataStore` rules match the new type. |
| E2 | An organization uses its own 4×4 risk matrix and a corporate report layout. | The matrix is defined as data in Python. The layout is a custom Typst template. No change to the library is needed. |
| A1 | An auditor asks why a threat has residual risk *low*. | The report shows the original factors with their rationales, the factor changes made by the treatment with their rationales, and the recomputed result. |
| P1 | A model with about 2,000 elements and 500 rules is analyzed on a typical developer laptop. | *Target to be determined by benchmarking.* The goal is interactive response times (a few seconds at most, excluding PDF rendering). |
| O1 | A user installs ThreatWeaver on a machine without Rust, Graphviz or TeX and without network access to anything but the package index. | Installation and report generation succeed. |
