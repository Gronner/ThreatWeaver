# Roadmap

This roadmap records where ThreatWeaver is headed, and in particular the
features and decisions we have deliberately **postponed**, so they aren't
forgotten. Items move into the
[stakeholder requirements](requirements/stakeholder-requirements.md) and, where
needed, into [architecture decision records](adr/README.md) once they're
scheduled.

## v1: initial release

v1 contains every Must requirement of the
[stakeholder requirements](requirements/stakeholder-requirements.md), and the
Should and Could requirements that aren't in "Planned after v1" below. The
[requirement trace](requirements/requirement-trace.md) says which of them are
done and what is missing. The library itself has all features of v1. The
[architecture documentation](design/README.md) describes them.

The release candidate 1.0.0-rc.1 is published. What is left is the final release
([chapter 7.2](design/07_deployment_view.md#release-process)).

The notes of 1.0.0 need the section "Before you update" from the
[notes of 1.0.0-rc.1](https://github.com/Gronner/ThreatWeaver/releases/tag/1.0.0-rc.1),
adapted to 1.0.0, since the changelog leaves these out:

- a report can need a font with `fonts=`;
- the full texts of the breaking changes `63b8b8b` (undeclared properties) and
  `a66733e` (categories as enum members);
- the breaking changes that aren't marked as such.

Remove this list when 1.0.0 is published.

## Maintenance with a deadline

| Item | Due | Description | Notes |
|------|-----|-------------|-------|
| Move off the macOS 15 runners | Before November 1, 2027 | Change the runners of the macOS wheels from `macos-15` to `macos-26` and from `macos-15-intel` to `macos-26-intel` (matrix in `wheels.yaml`, the runner table in 7.2), then do a dry run of `release.yaml`. | GitHub deprecates the macOS 15 images on August 2, 2027 (longer queue times), lets their jobs fail during brownouts from November 1 to 24 and retires them on November 29, 2027 ([announcement](https://github.com/actions/runner-images/issues/15456)). The wheel tag `macosx_15_0` comes from the deployment target in the `justfile` and doesn't change with the runner, but the wheels are then no longer tested on the oldest macOS they support. |

## Planned after v1

| Item | Description | Notes |
|------|-------------|-------|
| ISO/SAE 21434 profile | Element types, asset extensions with damage scenarios, impact (S/F/O/P) and attack feasibility rating, report template | SR-RAT-05. Not scheduled yet. |
| IEC 62443 profile | Zones/conduits vocabulary, security levels (SL-T, SL-C), owner-defined risk matrix | SR-RAT-06. Not scheduled yet. |
| CVSS Threat, Environmental and Supplemental metrics | Rate with CVSS-BT, CVSS-BE and CVSS-BTE (v4.0) and the Temporal and Environmental scores (v3.1), and show the Supplemental metrics of v4.0 | SR-RAT-07.3. v1 rates with the Base metrics only (chapter 8.6). The `cvss` crate already computes the other groups ([ADR-0028](adr/0028-cvss-scores-from-the-cvss-crate.md)). Needs factors that can stay Not Defined. |
| Structured result export | JSON export of the analysis result | SR-RPT-07. Uses the report data model. |
| DOT export | The DOT text of the overview diagram, to render with a system Graphviz in any format and without the size limit | The core generates the DOT for the report anyway. |
| Diagram-only export | The overview diagram as a PDF (and perhaps SVG) of its own, for use outside the report | Compiles a document with only the diagram. SVG needs the `typst-svg` crate, whose size isn't measured. |
| Layout with graphviz-pure | Replace diagraph by graphviz-pure, a port of Graphviz to Rust, once it has matured | 20 to 30 times faster with the same layouts, no memory limit. Young project, and it links EPL-2.0 code into the native module ([ADR-0014](adr/0014-pdf-reports-with-embedded-typst.md)). |
| Hierarchical diagrams | One diagram per top-level boundary or component, linked from an overview, for models above the size limit of the single overview diagram | Layout in WebAssembly is slow and fails for large graphs, and large diagrams are hard to read ([ADR-0014](adr/0014-pdf-reports-with-embedded-typst.md), risk R2). |

## Postponed features

| Item | Description | Context |
|------|-------------|---------|
| Short threat IDs with lock file | Short, stable aliases (e.g. `TM-0042`) mapped to canonical threat IDs in a lock file committed to version control. Append-only; retired IDs are never reused. | Canonical IDs only for now ([ADR-0007](adr/0007-canonical-human-readable-threat-ids.md)). |
| Rule versioning and re-review | Rules get a version. Each assessment entry records the rule version it was made against (e.g. `a.threat("...", rule_version=1)`). If the current version differs, the threat is flagged "needs re-review" and a lint reports it. Rules keep a short changelog (e.g. `changes={2: "Now also matches UDP flows"}`) so the lint can say what changed. Threat IDs stay version-free. | Postponed as too cumbersome for v1. Until then, revised rules don't automatically trigger a review of existing assessment entries. |
| Assessment skeleton generation | Write Python assessment entries for all unassessed threats to a file (e.g. `analysis.write_assessment_skeleton("todo.py")`), so users don't have to type threat IDs by hand. Would also fill in rule versions once rule versioning exists. | Proposed together with rule versioning. Useful on its own. |
| Bulk assessment | Apply a rating or treatment to many threats through a selector (e.g. "accept all threats against external entity X"), with individual entries taking precedence. | Postponed in favor of per-threat entries. Also reduces the effort of assessing threats covered by controls ([ADR-0010](adr/0010-controls-do-not-suppress-threats.md)). |
| Python callable rules | An escape hatch for conditions the expression vocabulary can't express. Slower, and prevents parallel evaluation for these rules. | Left out of v1 ([ADR-0005](adr/0005-declarative-rules-without-python-callables.md)). |
| CLI wrapper | A command-line interface (e.g. `threatweaver check/report model.py`) on top of the Python API. | Python API only in v1 ([ADR-0020](adr/0020-python-api-as-sole-entry-point-for-v1.md)). |
| Threat library import | Import threats or threat catalogs from external libraries (e.g. CAPEC, MITRE ATT&CK) as rules or manual threats. | Out of scope for now. Rules and manual threats are written in Python. |
| OTM export | Export to the Open Threat Model format for interoperability with other tools. | Future goal. |
| Rename detection for eliminations | Report why an `Eliminate` entry's threat is gone (unknown element, unknown rule, rule doesn't match) and suggest current threat IDs, as for orphans. After a rename, the old entry silently becomes *eliminated* while the renamed element's threat is *identified*. | Left out of the v1 design. Until then, the `unassessed-threat` lint and review are expected to catch it. |
| Automatic element IDs | Revisit user-provided element IDs, e.g. generated or derived IDs, or assisted renaming that re-keys assessment entries. | User-provided IDs for now ([ADR-0006](adr/0006-user-provided-element-ids-with-component-namespaces.md)). |
| Additional report formats | Formats other than PDF (e.g. HTML). | PDF only for now ([ADR-0014](adr/0014-pdf-reports-with-embedded-typst.md)). |
| Bundled plotting package | Vendor lilaq, so that custom templates can plot without copying packages. | Left out of v1: six packages, pre-1.0, and the default report draws its own charts ([ADR-0030](adr/0030-report-templates-from-facts-and-blocks.md)). Until then, template authors copy it into their template directory ([chapter 8.9](design/08_09_reporting.md#other-typst-packages)). To be reconsidered if they ask for it. |
| Links in the report | The blocks link the ID of a threat to its details. A block checks whether the details are in the report and shows plain text otherwise, so every template can use it. An argument turns the links on, off by default, so that only templates that want them pay for the lookup per ID. | Left out of v1: without the check, a template that shows the tables but not the details fails with a missing label. To be measured on a large model. If the details are in the report twice, one of them has to be chosen. |
| Overview of open risks | A short list of the open threats with the highest risk at the start of the report, and one row for all unassessed threats in the lint table. | Found in the review before 1.0. Threats are sorted by element, so an open critical one doesn't stand out. |
| Reason for undecided threats | Name the value that is missing, e.g. "asset 'orders' has no value for 'availability'". | Found in the review before 1.0. The engine has to carry the reason through the evaluation. |
| Faster templates and suggestions | Build the template variables once per element instead of once per threat, and speed up the suggestions for orphans after a large rename. | Found in the review before 1.0. The target of P1 is met without it ([chapter 10](design/10_quality_requirements.md#measuring-p1)). |
| Free-threaded Python wheels | Separate wheels for free-threaded CPython builds (3.13t and newer), which can't use abi3 wheels. | [ADR-0015](adr/0015-python-3-12-and-abi3-wheels.md). |
| pyrefly as type checker | Test the typing with pyrefly instead of, or next to, pyright. It is fast, and the typing prototype of the rating classes passes it with the same errors as pyright. | pyright is the checker we test with; mypy and pyrefly are best effort ([ADR-0004](adr/0004-typed-extensible-property-schemas.md)). |
| Licensing review | Reconsider copyleft (e.g. AGPL) or dual licensing to protect against proprietary integration without contribution. Dual licensing would require contributor agreements, ideally introduced before significant outside contributions. | Apache-2.0 for now ([ADR-0016](adr/0016-apache-2-0-license.md)). |

## Far future

| Item | Description | Context |
|------|-------------|---------|
| Multi-hop path rules | Rules over paths through the graph (e.g. "untrusted data reaches a data store without passing a validating process"). | Hard to express generically and specific to individual systems. Until then, such cases are expected to be found in manual review and recorded as manual threats. |