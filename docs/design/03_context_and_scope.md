# 3. Context and Scope

<!-- arc42: Delimits the system from its communication partners (neighboring systems and users) and specifies its external interfaces. -->

## 3.1 Business Context

<!-- arc42: All communication partners with explanations of domain-specific inputs and outputs. -->

```text
                    model + assessment (Python)
  Threat modeler  ─────────────────────────────┐
  Architect/Dev   ───── model parts ───────────┤
                                               ▼
  Rule / profile  ── rules, element types, ┌──────────────┐  PDF report    ┌───────────────┐
  author             schemes, templates ──▶│ ThreatWeaver │──────────────▶ │ Reviewer,     │
                                           │              │                │ product owner │
                                           └──────┬───────┘                └───────────────┘
                                                  │ check findings, structured results
                                                  ▼
                                           ┌──────────────┐
                                           │ CI pipeline  │
                                           └──────────────┘

  Related documents (requirements, tickets, safety/security cases)
        ── reference element and threat IDs ──▶ ThreatWeaver model and report
```

| Partner                  | Input to ThreatWeaver | Output from ThreatWeaver |
|--------------------------|-----------------------|--------------------------|
| Threat modeler           | Model and assessment as Python code | Check findings, PDF report, structured results |
| System architect / developer | Model parts, components, specialized element types | Check findings |
| Rule and profile author  | Rules, element types, property schemas, rating schemes, lint defaults, report templates (as Python packages; templates in Typst) | — |
| Reviewer / assessor      | — | PDF report |
| Project / product owner  | — | Mitigation status overview in the report |
| CI pipeline              | Executes the model program | Check findings (can fail the build), PDF report as artifact |
| Related documents        | — | Stable element and threat IDs to reference |

Out of scope:

- Editing models graphically. Models are code.
- Storing state outside the model and assessment sources, e.g. in a database or
  a lock file. Version control covers history.
- Interchange formats such as OTM and a CLI. These are on the
  [roadmap](../roadmap.md).
- Comparing model versions. Version control covers it.

## 3.2 Technical Context

<!-- arc42: Technical interfaces (channels and transmission media) linking the system to its environment. -->

```text
┌──────────────────────────── Python 3.14+ interpreter ─────────────────────────────┐
│                                                                                   │
│  user code (model.py)  ──imports──▶  threatweaver (pure Python front end)         │
│                                              │ lowers model once (PyO3 call)      │
│                                              ▼                                    │
│                                     threatweaver._core (native Rust extension)    │
│                                              │                                    │
└──────────────────────────────────────────────┼────────────────────────────────────┘
                                               │ writes
                                               ▼
                                   file system: PDF report, JSON results
```

| Interface | Technology | Description |
|-----------|------------|-------------|
| Python API | Python package `threatweaver` | The public API for models, rules, assessments, profiles and report generation. |
| Native boundary | PyO3 extension module `threatweaver._core` | Internal. Receives the lowered model and assessment, returns results. |
| Report output | PDF file | Produced by the embedded Typst compiler. |
| Results output | JSON file (planned) | Structured analysis results (SR-RPT-07). |
| Templates and fonts | Bundled in the wheel; user-supplied directories | Typst templates and fonts. No network access. |
