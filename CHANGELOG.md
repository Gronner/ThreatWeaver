# Changelog

All notable changes to ThreatWeaver are listed here, generated from the commit
messages (Conventional Commits) with git-cliff. Versions follow Semantic
Versioning; the Python package uses the PEP 440 form of pre-releases (`0.1.0rc1`
for `0.1.0-rc.1`).

## [0.1.0-rc.1](https://github.com/Gronner/ThreatWeaver/releases/tag/0.1.0-rc.1) - 2026-12-19

### Features

- **core:** generate the DOT of the overview diagram
- **core:** build the report data model
- add the default report template
- **core:** compile the report with an offline Typst world
- generate the report from Python
- count closed-by-triage threats apart from the complete ones
- **core:** add the lint configuration to the IR (version 3)
- **core:** add the lint registry and findings
- configure lints and read their findings in Python
- **report:** add the lint summary
- assumptions in the model and in treatments, IR version 4
- assumption results and the relies-on-invalid-assumption flag
- **lints:** unvalidated-assumption and treatment-relies-on-invalid-assumption
- **report:** assumptions in the report data and the default template
- manual threats in the model, the IR and the core
- assess manual threats and name them in orphans
- **report:** show manual threats
- **scripts:** build, check and test wheels with just recipes

### Fixes

- **core:** refuse a symlink that leads out of the template directory
- polish the default template and the data model
- **core:** check the template path before saying it is a directory
- compare whole versions and identifiers in the SBOM merge
- accept the end of a sentence after a version, reject suffixes
- read the version of a purl from its end
- **lints:** apply the review findings 1 to 3
- **lints:** keep LintConfig picklable, align the definition of identified
- report a wrong assumption reference once per treatment
- a string where a list of objects is expected is one wrong item
- wrong items in data, components and profiles are problems, not crashes
- copy the evidence of an assumption, deduplicate wrong items by message
- prefix manual threat IDs with the component of their element, report non-string IDs once
- report a '/' in the local ID of a manual threat as an ID syntax problem
- **scripts:** report broken files instead of raising, and take pytest arguments only after --

### Documentation

- Graphviz is licensed under EPL-2.0
- record the result of the Typst and diagraph spike
- accept the advisories in Typst's dependency tree
- document the Typst spike and the layout engine survey
- describe the report
- fix the building block view of the report
- rely on Typst's PDF/UA validator
- wrap 8.13, add the triage terms to the glossary, reword SOURCE.md
- put Settled after Scale in the glossary
- describe the lints, the lint summary and IR version 3
- say no valid entry in the remaining identified definitions
- **design:** specify assumptions
- specify manual threats
- **adr:** add ADR-0026 (wheel builds) and ADR-0027 (releases on PyPI)
- **design:** document wheel builds, the release process and the wheel layout
- generate CHANGELOG.md from the Conventional Commits with git-cliff
- describe installation and building in the README
- **design:** list the actions the repository allows
- **requirements:** require a user guide with examples that run (SR-USE-03)
- **milestones:** add the v1 milestone with the state of every requirement
- **roadmap:** plan the rest of v1 in work packages and link the v1 milestone
- record the v1 decisions on Sphinx, GitHub Pages, profile templates and boundary crossings

### Refactoring

- tidy the lint tests, docs and doc comments

### Tests

- cover the branches of the report template and the diagram text
- a symlink must not lead out of the template directory (xfail)
- cover the closed-by-triage statistics in the data model
- cover the status sentence and the SBOM and notices checks
- assert the closed-by-triage counts in the existing statistics test
- **lints:** cover explicit residuals, eliminated residuals and non-mitigations
- **lints:** add strict xfail tests for the review findings
- **lints:** a lint config can be copied and pickled
- cover assumptions on every treatment kind, eliminations of present threats and validation of orphans
- manual threats in the lints
- more manual threat tests
- a manual threat with a non-string ID is reported once (xfail)
- a slash in the local ID of a manual threat is reported as such (xfail)
- measure the main thread's longest pause instead of counting sleeps in the GIL test
- cover the dist checker's options and each of its conditions, the wheel test script's steps and the agreement of workflows, justfile and docs
- expect the dist checker to report broken files and the wheel test script to refuse several wheels
- drop assertions that only restate the code

### Build and CI

- add Typst, set the release profile and accept its licenses and advisories
- ship the third-party notices in the wheel
- generate the license texts of the Rust crates
- add the bundled components to the SBOM
- leave no-attribution licenses out of the notices
- include upstream wasmi license texts
- record the reviewed crates without a license file
- record the expat version inside the diagraph module
- warn about crates without a license file in CI
- assume emscripten 3.1.46 and review crates by name
- limit the source distribution, check out text with LF, add build and test dependency groups
- build, test and release the wheels on GitHub Actions
- publish as ThreatWeaverLib, since PyPI rejects threatweaver as too similar to threat-weaver

### Maintenance

- bundle diagraph, the fonts and their license notices
## [0.0.1-m0](https://github.com/Gronner/ThreatWeaver/releases/tag/0.0.1-m0) - 2026-12-17

### Features

- add the front end model, rules and lowering to the IR
- **core:** validate the IR, evaluate rules and expose analyze()
- add Control
- add rating scales and the simple scheme
- add the assessment front end
- lower controls, the rating scheme and the assessment (IR version 2)
- **core:** validate controls, the rating scheme and assessment entries
- **core:** merge the assessment into the threats
- read statuses, ratings, eliminations and orphans, and print them
- **core:** render rule titles and descriptions

### Fixes

- address the review findings of the front end
- address the review findings of the core
- address review findings on the M0 assessment
- address review findings on rule rendering

### Documentation

- add initial README
- add stakeholder requirements
- add roadmap with postponed features
- **design:** add initial arc42 design documentation
- **adr:** add ADR template and index
- **adr:** Create ADRs for already made decisions
- **roadmap:** add M0 vertical slice and example model
- **roadmap:** check typing with pyright only
- document testing, CI and SBOM
- apply descriptor typing spike findings
- use == in examples, mark typing spike done
- use ~ for negated boolean properties in examples
- document front end lowering and the IR
- record the unset semantics and the front end review decisions
- **design:** specify assessment entries, derived status and orphans
- **design:** specify the simple rating scheme
- **design:** add controls, the rating scheme and the assessment to the IR
- **design:** define assessment entry and derived status in the glossary
- **roadmap:** include minimal controls in M0
- **milestones:** specify the M0 assessment scenario
- apply the assessment design review decisions
- generate only formula-based scales and reject strings for string lists
- **milestones:** settle the entry that records nothing
- address the assessment design review findings
- settle eliminations after renames, M0 scope and the optional profile
- state that Accept has no residual rating of its own
- spell out what the M0 assessment implementation settled
- answer the assessment questions of M0
- **design:** note that eliminations survive renames in scenario T2
- write the M0 findings back into the design
- **design:** describe rule templates
- **roadmap:** rule titles are rendered now
- mark the current state as milestone M0

### Refactoring

- **core:** move schema and enum lookups into a schema module
- **core:** use descriptive names instead of abbreviations

### Tests

- cover untested lowering, expression and typing paths
- add strict xfail tests for front end bugs found in review
- **core:** cover the rule operators and the remaining validation checks
- add xfail tests for the m0-core review findings
- cover assessment result metadata
- cover more of the rule rendering
- mark an undefined name in an if as a known bug

### Build and CI

- add lint, test, audit and SBOM workflows
- add Dependabot for actions, cargo and uv
- generate CycloneDX 1.7 SBOMs

### Maintenance

- add Apache-2.0 license
- scaffold maturin/PyO3 crate and Python package
- add justfile and cargo-deny policy
- remove descriptor typing spike

