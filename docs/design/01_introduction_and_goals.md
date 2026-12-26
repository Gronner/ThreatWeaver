# 1. Introduction and Goals

<!-- arc42: Describes the relevant requirements and the driving forces that architects and developers must consider. -->

## 1.1 Requirements Overview

<!-- arc42: Short description of the functional requirements and driving forces. -->

ThreatWeaver is a threat-modeling-as-code library. Users describe a system as a
data flow model in Python. ThreatWeaver generates threats from declarative rules,
lets users assess these threats in Python, and produces a PDF report.

Core capabilities:

1. **Modeling**: external entities, processes, data stores, one-way flows and
   nested trust boundaries, plus assets, controls, assumptions and
   reusable components. DFD elements and assets can carry custom typed
   properties.
2. **Threat generation**: declarative rules match DFD element types and
   properties and produce at most one threat per rule and DFD element. Each threat
   gets a stable, human-readable ID (`<rule-id>@<full-element-id>`). Manual
   threats use their own ID with the component path instead of the rule ID.
3. **Assessment**: triage, rating with a pluggable rating scheme, treatment
   decisions (accept, mitigate, eliminate, transfer), residual risk and
   verification of implemented treatments.
   Everything is written in Python and kept separate from the model.
4. **Status tracking and checks**: the threat lifecycle status is derived
   automatically, and configurable lints flag unassessed threats, orphaned
   entries, invalid assumptions and modeling
   mistakes.
5. **Reporting**: a customizable PDF report with data flow diagrams, threats
   traced to treatments and controls, and a mitigation status overview.

The full list of requirements is in the
[stakeholder requirements](../requirements/stakeholder-requirements.md).

## 1.2 Quality Goals

<!-- arc42: The top quality goals for the architecture whose fulfillment matters most to the major stakeholders. -->

| Priority | Quality goal               | Motivation |
|----------|----------------------------|------------|
| 1        | Usability of the modeling language | Models must be readable, reusable and checked by standard Python tooling (type checkers, IDE completion). This is the main differentiator from YAML-based tools and from registry-based Python tools. |
| 2        | Traceability and stability | Element and threat IDs must stay stable across regenerations, because assessments and external documents reference them. |
| 3        | Extensibility              | Users must be able to add element types, properties, rules, rating schemes, profiles and report templates without modifying the library. |
| 4        | Auditability               | Ratings, residual risks and status must be reproducible from the documented inputs. |
| 5        | Performance                | Threat generation must stay fast for medium to large models with many rules. |

## 1.3 Stakeholders

<!-- arc42: Overview of the stakeholders of the system and their expectations regarding the architecture. -->

| Role                         | Expectations regarding the architecture |
|------------------------------|-----------------------------------------|
| Threat modeler               | A concise, typed Python API. Fast feedback from checks. Assessment beside the model. |
| System architect / developer | Familiar Python constructs, IDE support, components for reusable building blocks. |
| Reviewer / assessor          | A report that traces threats to treatments, with auditable ratings. |
| Project / product owner      | A mitigation status overview. |
| Rule and profile author      | Documented extension points that work without changes to the library. |
| Contributor / maintainer     | A strongly typed Rust core with a small, clearly defined boundary to Python. Architecture documentation and recorded decisions. |
| Author of related documents  | IDs that remain valid over time. |
