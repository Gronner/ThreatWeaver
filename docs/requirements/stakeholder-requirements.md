# Stakeholder Requirements

This document lists ThreatWeaver's high-level stakeholder requirements. They
describe *what* stakeholders need, not *how* ThreatWeaver will provide it. The
architecture documentation in [`docs/design`](../design/README.md) and the
[architecture decision records](../adr/README.md) cover the how.

## Conventions

- Requirement IDs have the form `SR-<AREA>-<NN>`. IDs are never reused or
  renumbered, so gaps are expected. Requirements that are postponed or dropped
  are not listed here. Postponed features are tracked in the
  [roadmap](../roadmap.md).
- Priorities follow MoSCoW: **Must**, **Should**, **Could**.
- The [requirement trace](requirement-trace.md) says for each requirement what
  meets it, which tests show that and what is missing.
- Domain and technical terms are defined in the
  [glossary](../design/12_glossary.md).
- "The library" means the ThreatWeaver Python package including its native core.
- "The user" stands for every stakeholder below except the contributor /
  maintainer. Contributors are named explicitly where a requirement is theirs.

## Stakeholders

| Stakeholder                  | Description                                                             | Main interest                                                           |
|------------------------------|-------------------------------------------------------------------------|-------------------------------------------------------------------------|
| Threat modeler               | Security engineer or analyst who creates and maintains threat models    | Expressive, readable, reusable models; low-effort, traceable assessment |
| System architect / developer | Knows the system under analysis, contributes model parts                | Modeling in a familiar language with IDE support                        |
| Reviewer / assessor          | Reviews or audits the threat model, internally or externally            | Comprehensible report, traceable and auditable ratings and treatments   |
| Project / product owner      | Responsible for the system's risk posture                               | Overview of the current mitigation status                               |
| Rule and profile author      | Writes threat rules, element types or standard-specific profiles        | Extending the library without modifying its source                      |
| Contributor / maintainer     | Develops ThreatWeaver itself                                            | Maintainable, well-documented, strongly typed code base                 |
| Author of related documents  | Writes requirements, tickets or safety/security cases that cite threats | Identifiers that stay valid when the model is regenerated               |

## Requirements

### Modeling (MOD)

| ID | Requirement | Priority |
|----|-------------|----------|
| SR-MOD-01 | The user shall describe the threat model in Python. | Must |
| SR-MOD-02 | The library shall provide the DFD elements external entity, process, data store and flow. | Must |
| SR-MOD-03 | The user shall be able to declare model elements as ordinary Python values, so they can be reused across models and combined with Python language constructs such as functions, loops and modules. | Must |
| SR-MOD-04 | The user shall be able to model the direction of data transfers. | Must |
| SR-MOD-04.1 | Every flow shall be one-way. | Must |
| SR-MOD-04.2 | The user shall be able to mark two flows as a request/response pair. | Must |
| SR-MOD-05 | The user shall be able to structure the model with trust boundaries. | Must |
| SR-MOD-05.1 | Trust boundaries shall be nestable containers for DFD nodes and other trust boundaries. | Must |
| SR-MOD-05.2 | The library shall derive from the model whether a flow crosses a trust boundary. The user shall not have to state it. | Must |
| SR-MOD-06 | The user shall be able to model assets as separate model elements, including assets that don't appear in the data flow graph, such as user safety or firmware IP. | Must |
| SR-MOD-07 | The user shall be able to assign assets to the flows that carry them and the data stores that store them. | Must |
| SR-MOD-08 | The user shall be able to define reusable components: groups of elements that can be instantiated several times within a model. | Must |
| SR-MOD-09 | The user shall be able to define specialized DFD element types derived from the built-in ones (e.g. a key store derived from data store) that come with predefined typed properties. | Must |
| SR-MOD-10 | The user shall be able to document assumptions as first-class model elements, including their validation status (unvalidated, validated or invalid) and the model elements they relate to. | Must |
| SR-MOD-11 | The user shall be able to document existing security controls and attach them to DFD elements. | Must |

### Properties (PROP)

| ID | Requirement | Priority |
|----|-------------|----------|
| SR-PROP-01 | Unknown properties and values of the wrong type shall be detectable by standard Python tooling (static type checkers, IDEs) before the model is analyzed. | Must |
| SR-PROP-02 | The user shall be able to extend DFD elements and assets with custom typed properties without modifying the library. | Must |
| SR-PROP-03 | Property schemas shall control which values an element must or may have. | Must |
| SR-PROP-03.1 | Property schemas shall support default values. | Must |
| SR-PROP-03.2 | Property schemas shall support required properties. | Must |
| SR-PROP-04 | When the model is analyzed, the library shall validate property values against the types in their schemas and report violations with the affected model element's ID. | Must |

### Identifiers (ID)

| ID | Requirement | Priority |
|----|-------------|----------|
| SR-ID-01 | Every model element shall have a unique, user-provided, stable identifier. | Must |
| SR-ID-02 | A component shall be instantiable several times in one model without its element identifiers colliding. | Must |
| SR-ID-03 | Threat identifiers shall support long-lived references from assessments and from related documents. | Must |
| SR-ID-03.1 | Generated threats shall automatically receive human-readable identifiers. | Must |
| SR-ID-03.2 | Threat identifiers shall be deterministic: analyzing the same model with the same rules always yields the same identifiers. | Must |
| SR-ID-03.3 | A threat's identifier shall not change when other parts of the model are added, removed or reordered, or when the wording of the rule that produced the threat is revised. | Must |
| SR-ID-03.4 | If the DFD element or rule a threat belongs to is renamed, the threat gets a new identifier. Assessment entries under the old identifier shall be reported (see SR-ASM-11), not silently lost. | Must |
| SR-ID-04 | Manual threats shall have user-provided identifiers and be identified in the same way as generated threats. | Must |

### Threat generation (GEN)

| ID | Requirement | Priority |
|----|-------------|----------|
| SR-GEN-01 | The library shall generate threats for DFD elements from rules that match on DFD element types and properties. | Must |
| SR-GEN-02 | The user shall be able to define rules using Python only, without learning a separate rule language or configuration format. | Must |
| SR-GEN-03 | Each rule shall have a stable identifier. | Must |
| SR-GEN-04 | Each generated threat shall name the assets it affects. | Must |
| SR-GEN-05 | The library shall ship a default rule set (e.g. STRIDE per element) that users can extend or replace. | Must |
| SR-GEN-06 | The user shall be able to add custom rules and manual threats without modifying the library. | Must |
| SR-GEN-07 | Existing controls shall be documented without hiding threats. | Must |
| SR-GEN-07.1 | Existing controls shall not suppress threat generation. | Must |
| SR-GEN-07.2 | Threats covered by controls shall still be documented, and their treatment shall show that a control is in place. | Must |

### Assessment (ASM)

| ID | Requirement | Priority |
|----|-------------|----------|
| SR-ASM-01 | The user shall document the assessment of a model in code. | Must |
| SR-ASM-01.1 | The user shall write the assessment in Python. | Must |
| SR-ASM-01.2 | The library shall treat model and assessment as separate concepts. | Must |
| SR-ASM-01.3 | The user shall be able to declare model and assessment in the same project or file. | Must |
| SR-ASM-02 | The user shall be able to add a rating, a treatment and a rationale to each threat. | Must |
| SR-ASM-03 | The user shall be able to triage a threat without rating it. | Must |
| SR-ASM-03.1 | The user shall be able to triage a threat as not applicable, with a justification. | Must |
| SR-ASM-03.2 | The user shall be able to triage a threat as a duplicate of another threat, referencing that threat, with a justification. | Must |
| SR-ASM-04 | The user shall be able to record how a threat is treated. | Must |
| SR-ASM-04.1 | The library shall support the treatment decisions accept, mitigate, eliminate and transfer. | Must |
| SR-ASM-04.2 | Each treatment decision shall carry a description of how it addresses the threat. | Must |
| SR-ASM-05 | For mitigate, eliminate and transfer, the user shall be able to state a residual risk, expressed as a modification of the threat's original rating. | Must |
| SR-ASM-06 | An elimination shall stay documented and appear in the report after the threat is no longer generated because the model has changed. | Must |
| SR-ASM-07 | Treatments shall be able to reference controls. One control may address several threats. | Must |
| SR-ASM-08 | Treatments shall be able to depend on assumptions. | Must |
| SR-ASM-08.1 | Treatments shall be able to reference the assumptions they rely on. | Must |
| SR-ASM-08.2 | If an assumption is marked invalid, the treatments that rely on it shall be flagged. | Must |
| SR-ASM-09 | The library shall derive each threat's status (identified, triaged, rated, treated, verified or eliminated) from the assessment. | Must |
| SR-ASM-11 | Assessment entries that don't match any current threat shall be reported, unless they document an elimination. | Must |
| SR-ASM-11.1 | Duplicate triages whose referenced threat doesn't match any current threat shall be reported the same way. | Must |
| SR-ASM-12 | The user shall be able to attach references to external artifacts (e.g. tickets, requirements, decision records) to treatments and assumptions. | Should |
| SR-ASM-13 | The user shall be able to mark a mitigation, transfer or elimination as verified, i.e. confirmed as implemented, with evidence references, so that implementation progress can be tracked. | Must |

### Rating (RAT)

| ID | Requirement | Priority |
|----|-------------|----------|
| SR-RAT-01 | Rating schemes shall be pluggable. | Must |
| SR-RAT-02 | Rating schemes shall yield results that can be compared and reported uniformly. | Must |
| SR-RAT-02.1 | Every rating scheme shall produce an ordered risk level (e.g. low, medium, high, critical). | Must |
| SR-RAT-02.2 | A rating scheme shall be able to define likelihood and impact as factors from which it computes the risk level. Standards may name these factors differently. | Must |
| SR-RAT-02.3 | A rating scheme shall be able to produce a numerical risk value in addition to the risk level, e.g. a CVSS score or a risk value from 1 to 5 in ISO/SAE 21434. | Must |
| SR-RAT-03 | The library shall provide a simple scheme in which the user assigns the risk level directly. | Must |
| SR-RAT-04 | The library shall provide a configurable likelihood × impact matrix scheme. | Must |
| SR-RAT-05 | The library shall support risk assessment according to ISO/SAE 21434, including damage scenarios. | Should |
| SR-RAT-06 | The library shall support risk assessment according to IEC 62443. | Should |
| SR-RAT-07 | The library shall provide CVSS-based rating. | Must |
| SR-RAT-07.1 | The library shall support the Base metrics of CVSS v3.1. | Must |
| SR-RAT-07.2 | The library shall support the Base metrics of CVSS v4.0. | Must |
| SR-RAT-07.3 | The library shall support the Temporal and Environmental metrics of CVSS v3.1 and the Threat, Environmental and Supplemental metrics of CVSS v4.0. | Should |
| SR-RAT-08 | The user shall be able to define custom rating schemes using only Python, without modifying the library. | Must |
| SR-RAT-09 | Each model shall use exactly one rating scheme. | Must |
| SR-RAT-10 | Ratings and residual risks shall be auditable. The report shall show the inputs of each rating, and each residual risk shall follow from documented changes to those inputs rather than being set freely. | Must |
| SR-RAT-11 | The user shall be able to give a rationale for each rated input value (for schemes without factors, for the risk level itself), in both the original and the residual rating. | Must |
| SR-RAT-12 | Rating input values shall be typed so that static type checkers can detect values that don't belong to the model's rating scheme. | Must |

### Profiles (PRF)

| ID | Requirement | Priority |
|----|-------------|----------|
| SR-PRF-01 | The library shall be usable without reference to any specific standard. | Must |
| SR-PRF-02 | Profiles shall be able to bundle element types, property schemas, asset types, rules, a rating scheme, lint defaults and report templates to provide a tailored experience for a standard. | Must |
| SR-PRF-03 | The user shall be able to create custom profiles without modifying the library. | Must |
| SR-PRF-04 | A model shall use at most one profile. Profiles cannot be combined. | Must |

### Lints (CHK)

| ID | Requirement | Priority |
|----|-------------|----------|
| SR-CHK-01 | The library shall lint the model and the assessment. Findings shall name the IDs of the affected model elements or threats, except for aggregate findings and findings about the whole model. | Must |
| SR-CHK-02 | Lints shall be configurable. | Must |
| SR-CHK-02.1 | The user shall be able to configure which lints run. | Must |
| SR-CHK-02.2 | The user shall be able to configure how severe each lint is. | Must |
| SR-CHK-03 | The library shall provide at least the following lints. | Must |
| SR-CHK-03.1 | Unassessed threats. | Must |
| SR-CHK-03.2 | Missing required properties (see SR-PROP-03.2). | Must |
| SR-CHK-03.3 | Orphaned assessment entries (see SR-ASM-11). | Must |
| SR-CHK-03.4 | Assumptions that are unvalidated or invalid (see SR-ASM-08.2). | Must |
| SR-CHK-03.5 | Disconnected DFD elements. | Must |
| SR-CHK-03.6 | Flows without data. | Must |
| SR-CHK-04 | The user shall be able to make lint findings fail an automated pipeline (CI). | Should |

### Reporting (RPT)

| ID | Requirement | Priority |
|----|-------------|----------|
| SR-RPT-01 | The library shall generate a PDF report. | Must |
| SR-RPT-02 | The report shall visualize the model's data flow, including trust boundaries. | Must |
| SR-RPT-03 | The report shall present the identified threats and their assessment. | Must |
| SR-RPT-03.1 | The report shall list the identified threats. | Must |
| SR-RPT-03.2 | The report shall trace each threat to its rating and residual risk. | Must |
| SR-RPT-03.3 | The report shall trace each threat to its treatments, controls and assumptions. | Must |
| SR-RPT-04 | The report shall contain an overview of the threat model's current mitigation status, including which treatments are verified. | Must |
| SR-RPT-05 | The report shall be customizable. | Must |
| SR-RPT-05.1 | The report shall be customizable through templates. | Must |
| SR-RPT-05.2 | The library shall ship a default template that also serves as an example. | Must |
| SR-RPT-07 | The analysis results shall be exportable in a structured, machine-readable format. | Should |
| SR-RPT-08 | The generated PDF report shall be accessible, i.e. usable with assistive technologies such as screen readers (tagged document structure, alternative text for diagrams, document title and language). | Should |

### Usage (USE)

| ID | Requirement | Priority |
|----|-------------|----------|
| SR-USE-01 | The user shall be able to analyze a model, run lints and generate the report by executing the model as an ordinary Python program. | Must |
| SR-USE-02 | The library's public interfaces shall be documented in an API documentation. | Must |
| SR-USE-02.1 | The Python interface shall be documented, including its extension points (rules, element types, properties, rating schemes, profiles, templates). | Must |
| SR-USE-02.2 | The Rust interface shall be documented for contributors. | Must |
| SR-USE-03 | The library shall have a user guide that introduces modeling, assessment, rating, lints and reports with examples that run. | Must |

### Performance (PERF)

| ID | Requirement | Priority |
|----|-------------|----------|
| SR-PERF-01 | Analyzing a medium to large model (on the order of thousands of elements and hundreds of rules) shall be fast enough for interactive use. | Must |

### Distribution and licensing (DIST)

| ID | Requirement | Priority |
|----|-------------|----------|
| SR-DIST-01 | The library shall be installable with standard Python package tools, using prebuilt packages. Users shall not need a compiler toolchain, in particular no Rust toolchain. | Must |
| SR-DIST-02 | The library shall be built for a Python version that is currently supported by the Python core team (not end of life). | Must |
| SR-DIST-03 | Generating reports, including their diagrams, shall not require system dependencies such as Graphviz or a TeX installation, or any external diagram renderer. | Must |
| SR-DIST-04 | Generating reports shall not require network access. | Must |
| SR-DIST-06 | The library shall be open source under a permissive license that allows commercial use and redistribution. | Must |
| SR-DIST-07 | Prebuilt wheels shall be provided for Linux on x86_64 and aarch64 (glibc- and musl-based distributions), macOS on arm64, and Windows on x86_64. | Must |
| SR-DIST-08 | Prebuilt wheels shall be provided for Windows on arm64. | Should |
| SR-DIST-09 | Prebuilt wheels shall be provided for macOS on x86_64. | Could |
| SR-DIST-10 | A source distribution shall be published, so platforms without prebuilt wheels can build the library with a Rust toolchain. | Should |

## Out of scope

The following are deliberately not requirements of the library:

- Comparing two versions of a model or assessment. Version control covers this.
- Importing threat libraries or catalogs (e.g. CAPEC, MITRE ATT&CK). See the
  [roadmap](../roadmap.md).
