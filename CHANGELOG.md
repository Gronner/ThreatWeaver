# Changelog

All notable changes to ThreatWeaver are listed here, generated from the commit
messages (Conventional Commits) with git-cliff. Versions follow Semantic
Versioning; the Python package uses the PEP 440 form of pre-releases (`0.1.0rc1`
for `0.1.0-rc.1`).

## [1.0.0-rc.1](https://github.com/Gronner/ThreatWeaver/releases/tag/1.0.0-rc.1) - 2026-12-26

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
- **scripts:** prepare a release with just prepare-release
- generic rating classes, model-chosen schemes and the simple profile
- IR version 6 with composed rating schemes, values and the elimination rule
- lints for values, scheme-dependent thresholds and factors per rating
- report data format version 5 and the scheme in the default report
- CVSS v3.1 and v4.0 Base metrics with generated scales and vector strings
- the generic profile rates with CVSS v4.0
- request/response pairs (WP2 change 2)
- assets (WP2 change 3)
- component ownership of controls and assets (WP2 change 4)
- control kinds, evidence and addressed_by (WP2 change 5)
- report shows pairs, relevant controls and affected assets (WP2 change 6)
- **profiles:** Profile.derive and the template of a profile
- **profiles:** the generic profile has STRIDE per element
- **profiles:** Analysis.report uses the template of the profile
- **examples:** the locker shop and the CVSS web shop as v1 examples
- **benchmarks:** generate deterministic analysis and report workloads
- **benchmarks:** measure release-wheel analysis and core phases with Criterion
- **benchmarks:** measure and verify PDF reports and their core phases
- **benchmarks:** add flamegraphs of the core on the benchmark workloads
- **report:** color risk and lint levels in the default report
- **report:** add bars and risk heat maps to the status section
- **report:** add the highest risk per element to the report data
- **report:** color the overview diagram by risk on request
- **report:** put the mitigation status before the threats
- **report:** add blocks for the tables, the scope and the overview diagram
- **report:** add blocks for the mitigation status
- **report:** say in the report data whether a threat is open
- **report:** add blocks for the threats and their details
- **report:** add a template example built from blocks and document them
- **report:** end every block with a paragraph break
- **lower:** report misspelled properties with their element (**breaking**): a property that a schema or an asset doesn't declare no longer raises TypeError in the constructor. Catch the ModelError of `analyze` instead. Public attributes set on a schema object or an asset on purpose are problems
- **analysis:** return categories and control kinds as enum members (**breaking**): `Category` is gone from `threatweaver`. Compare with the member
- **errors:** add ThreatWeaverError, the base class of all exceptions
- **model:** let request_response name assets
- **profiles:** remove Profile.extended (**breaking**): write `profile.derive("shop", add=[rule])` instead of `profile.extended("shop", rule)`.
- export PairExpr and Treatment, make explicit_props internal (**breaking**): `Element.explicit_props()` is gone, it was only meant for lowering. Read `element.props`, and ask `element.props.is_set(name)` whether a property has a value.
- **lint:** count the threats in one finding on a first run
- **profiles:** make Profile.rules a read-only tuple (**breaking**): `Profile.rules` is a tuple and can't be assigned. Replace `profile.rules.append(rule)` by `profile.derive("my-id", add=[rule])`, and `profile.rules + [rule]` by `[*profile.rules, rule]`.
- **model:** check that boundary IDs have the syntax of element IDs (**breaking**): the ID of a `Boundary` consists of lowercase letters, digits and `-`, and starts with a letter or a digit, like the ID of an assumption. Rename IDs such as `Cloud` or `eu/dmz`, e.g. to `cloud` and `eu-dmz`.
- **report:** show all details of eliminated threats
- **lints:** warn if a model has neither rules nor manual threats
- **lints:** warn if a data store stores no asset
- **report:** set the version of the default report package to 1.0.0 (**breaking**)
- define the public names of every module (**breaking**): `Triage` and `ThreatReference` are internal and no longer in `threatweaver.assessment.__all__`. Use the methods of `Entry`.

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
- rating scheme review findings
- residual vectors need a Base metric, factor labels, scheme ID doc, core test for partial sums
- plainer scale and rationale messages
- optional factor annotations are a types.UnionType before Python 3.14
- review findings for pairs (doc comment, variation traceability)
- review findings for assets (docs, AssetBase out of the IR)
- review findings for control kinds (docs, closure names)
- review findings for the report (kinds order, flow order, comments)
- **profiles:** review findings for derive
- **examples:** review findings for the examples
- **benchmarks:** handle plain Cargo invocations and release failed baseline names
- add missing utf-8 encoding specification
- **benchmarks:** preserve report rules, check diagram limits and lint report phases
- **report:** wrap long level and factor names and correct the alternative texts
- **report:** narrow the risk column only for long levels that are shown
- **report:** take from the core whether a rating is the level itself
- **report:** show the factor of a rating whose level is looked up
- apply the review of session 1
- **lower:** report every repeated wrong item once
- **lower:** report misplaced objects and list values once
- **lower:** name the object of a wrong text, condition or endpoint
- **lower:** report a string in in_ and a cached property as an argument
- **lower:** tell classes apart by identity in the caches
- **analysis:** keep the views read-only
- **lower:** release the model right after lowering
- **lower:** check the schema of every element type
- **lower:** report a property without Prop[T] once
- **core:** read the floats of a model and its rules exactly
- **core:** compare large integers with floats exactly
- **core:** treat an optional bool that is None as unknown in a condition
- **rules:** reject Flow.pair and Flow.data as truth values and in ==
- **core:** check nested list literals of a rule in any order
- **rules:** accept long chains of conditions
- **core:** check the weights of the CVSS risk levels
- **rules:** reject Flow.pair and Flow.data on both sides of ==
- **rules:** accept long chains with a deeply nested condition
- **schemas:** report declarations in a schema that aren't properties
- **schemas:** reject one property that is bound to two names
- **rules:** treat members of StrEnum and IntEnum as enum members
- **rating:** reject table keys that are members of another scale
- **rating:** reject a residual class of another rating class
- **schemas:** reject a property declared again with another type
- **model:** report arguments of the wrong type instead of raising
- **model:** report numbers and texts that the core cannot read
- **rating:** report a scheme that is nested too deeply
- **assessment:** never suggest the own threat of an orphaned duplicate
- **model:** explain two objects with the same ID in the messages
- **model:** report wrong input that still raised or was rejected by mistake
- **rating:** accept matrices with named flags and unknown constant types
- **lints:** reject lint IDs that aren't strings
- **errors:** keep the message of a pickled or copied ModelError and ReportError
- **errors:** keep pickling and copying subclasses with their own constructor
- **core:** name the first character of an ID in the messages about its syntax
- **core:** let analyze and report run in a forked process
- **report:** accept enum names that start with a non-ASCII letter
- **report:** fit the overview diagram on the page
- **report:** list the characters that no font has in one problem
- **model:** accept a list default that holds model objects after it was read
- **model:** report a string or a single asset assigned to data or assets once
- **model:** say that a flow can't be a port
- **report:** correct the spacing of the CVSS note and vector
- **report:** name a package that isn't bundled
- **model:** copy the lists inside of tuples in a default, too
- **report:** keep every missing character and hint at the fonts of a template
- **report:** give the details of eliminated threats the full width
- **report:** keep long IDs and control and flow details inside their tables
- **report:** distinguish repeated names in references and diagram nodes
- **report:** show 0 % and 100 % only if no or every threat is settled
- **report:** show flow properties and descriptions of flows and boundaries
- **report:** wrap IDs with digits after hyphens and text without spaces in tables
- **report:** keep the details of a flow or control on the page of its entry
- **report:** distinguish controls and assumptions with the same name in the threats
- **scripts:** name the dry run and the check of P1 as release steps
- **scripts:** remind of the README before a release
- **scripts:** refuse release versions with leading zeros
- **scripts:** restore the files if cargo refuses to prepare a release
- **examples:** check message authentication on every locker shop flow
- **examples:** describe forged locker commands as a possibility
- **profiles:** base STRIDE.T.flow on message authentication, not encryption, changing which flows match
- **profiles:** avoid claiming that undecided flows send confidential data in the clear
- **profiles:** ask about evidence rather than assuming external actions cannot be proved
- **profiles:** list carried data separately in flow disruption threats
- **examples:** show both the MAC and authorization check for forged locker commands
- **report:** say in the lint table that a lint without a fitting threshold did not run
- **assessment:** keep the control of an orphaned mitigation planned
- **model:** reject an asset property that hides Asset.component
- **model:** resolve the schema of generic element types through their type parameters
- **model:** find the schema after a variadic type parameter
- **report:** keep long entries complete and words inside cells of any style
- **build:** audit the documentation tools on every Python
- **assessment:** name the justification in the message of duplicate_of
- **docs:** show the type variables of generic types in the reference
- **report:** say that information is missing for undecided threats

### Performance

- **report:** look up names without hashing every element per call
- **validate:** build the template context once per element
- **assessment:** keep only the IDs of assumptions in treatments (**breaking**): the report data has format version 9. In custom report templates, `treatment.assumptions` is a list of IDs and no longer of assumptions. Look them up in `data.assumptions`: with `#let assumptions = data.assumptions.map(a => (a.id, a)).to-dict()`, write `assumptions.at(id).name` for `assumption.name`.
- **core:** index the elements by type
- **core:** check the templates of rules in parallel
- **core:** stop evaluating & and | when the left side decides
- **lower:** look up what is known about a class once per lowering
- **engine:** stop any and all at the item that decides
- reduce lowering overhead and skip entry measurement in large report tables
- **report:** measure only the cells whose words may be too wide
- **report:** find the places to wrap long words in Rust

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
- **milestones:** add speeding up the CI pipelines to v1
- **milestones:** record the 0.1.0-rc.1 release in the v1 trace
- record the faster pipelines in 7.2, ADR-0026, chapter 11 and the v1 trace
- consistent build times and the cached SBOM tool in the wording
- **roadmap:** schedule the move off the macOS 15 runners
- **adr:** amend ADR-0012, ADR-0013 and ADR-0024 for the rating schemes
- **adr:** add ADR-0028, CVSS scores from the cvss crate
- **design:** rating schemes: matrix, combination vocabulary, CVSS, typing
- **roadmap:** rating schemes, CVSS metric groups and pyrefly
- **milestones:** worked example of the rating schemes and decision 5
- apply the review of the rating design
- factor-without-rationale per rating, CVSS requirements narrowed to Base metrics
- rating design nits: distinct example IDs, matrix residual, lint test changes
- decide the rating package and parsing vector strings in Python
- name the builder of custom schemes composed_scheme
- **design:** threatweaver.rating as a package
- **design:** rating design nits: aligned typing block, vector problems raised at the call
- v1 trace of the rating requirements
- design model and rule features (WP2)
- say which text an invalid owned ID is reported with
- trace work package 2 (assets, ownership, kinds, pairs, report)
- review findings for the trace (roadmap list, decision 7)
- retire the M0 example document
- keep the reasons for the chained assessment API (review fixes)
- **design:** profiles carry a template and are derived (ADR-0029)
- **v1:** design work package 3, the generic profile and the v1 examples
- **v1:** the web shop fixture gets copies of the three rules
- **v1:** review fixes for the profile design
- **v1:** review fixes for the test profile step
- **benchmarks:** define the v1 workloads and defer the P1 target to refactoring
- **benchmarks:** clarify P1 acceptance and benchmark workloads after review
- **benchmarks:** record the WP4 results and observations for the refactoring
- **benchmarks:** record the results after the template fixes
- **milestones:** update the trace after the acceptance tests
- **design:** describe the inside of the building blocks (5.3)
- **design:** describe error handling and diagnostics (8.11)
- mark the missing design sections as written
- correct error handling details after the review
- **milestones:** report misspelled properties in work package 7
- **milestones:** decide on colors and charts in the default report
- describe the colors and charts of the default report
- **milestones:** note a hashing cost in the threats section for the refactoring
- **milestones:** design the building blocks for report templates
- **milestones:** add the threats by element and open threats to the block design
- **milestones:** assess the code for the refactoring
- **milestones:** add consolidation findings to the refactoring
- **milestones:** decide the findings and sessions of the refactoring
- correct wrong statements about the project
- **milestones:** record session 1 of the refactoring
- **milestones:** record session 2 of the refactoring
- **readme:** show a small model with its output
- **milestones:** record session 3 of the refactoring
- **milestones:** record session 4 of the refactoring
- **design:** set the performance target for the analysis
- **adr:** complete the ADRs before 1.0
- **requirements:** keep the requirement trace as a living document
- **design:** write down decisions that only the milestone had
- **benchmarks:** add a how-to for the benchmarks
- **adr:** accept ADR-0026 to ADR-0029
- delete the documents of the finished work packages
- **roadmap:** keep only what is ahead
- **design:** split chapter 8 into one file per section
- **design:** shorten chapter 8
- **adr:** keep one index of the ADRs
- finish the refactoring (work package 7)
- correct what the review of the refactoring found
- **benchmarks:** correct why the IR version is checked first
- **ir:** correct what the comments say about parsing
- **adr:** accept ADR-0030 and ADR-0031
- **design:** record the time of the CI pipelines
- **milestones:** note the review findings for work package 8
- **milestones:** plan the fixes of the review findings
- **milestones:** postpone the links in the report
- **design:** limit the checks of wrong input to plausible mistakes
- **milestone:** decide which API changes come before 1.0
- describe model and profile IDs and how to change a rule
- **milestone:** decide what part 1 of the report step fixes
- **report:** show how to add a printable table of contents
- **milestone:** note the report benchmark and the font hint for the release
- **milestone:** decide the fixes of the release process
- **design:** limit what re-runs and manual runs of a release do
- **milestones:** decide on the new lints
- **milestones:** record the built-in profile review decisions
- **profiles:** explain rule thresholds and how updates can orphan assessments
- **profiles:** set authenticated for STRIDE.T.flow; encrypted=True alone now leaves boundary crossings undecided
- **design:** align rule, rating and lint examples with the built-in profiles
- **design:** say that a lint also needs to be applicable to run
- name the SBOM in the wheel and correct the path of the notices
- say that only the full ID of a manual threat must differ from rule IDs
- **milestones:** plan the message and docstring of duplicate_of in work package 8
- **design:** list the asset property component among the mistakes that raise at once
- **milestones:** record the explanations for the user guide and the names reserved in 1.x
- **adr:** record what a style for a single row can do to a long entry
- **adr:** accept ADR-0032
- **milestones:** move the release candidate behind the user documentation
- **design:** define what stays stable from 1.0 on
- **adr:** accept ADR-0033 and name the operators of rules as public
- **design:** make the promises of the stability policy precise
- **design:** keep the rule set of generic fixed and STRIDE IDs open to users
- say how entries, expressions and results are created
- **milestones:** finish the stability policy and the public names
- **milestones:** split the user documentation into steps
- add a guide for contributors
- add the guide for working on the code
- add a security policy
- link the guide for contributors and the security policy
- **milestones:** finish the repository files
- say which users need no Rust toolchain
- ask for Python 3.12 for all recipes
- **adr:** propose Sphinx and GitHub Pages for the documentation
- add the documentation site and just docs
- **design:** describe the documentation site and its hosting
- **milestones:** finish the documentation site
- complete the docstrings of the model, the properties and the rules
- complete the docstrings of the profiles, ratings, assessment and analysis
- **site:** add the reference of the public Python API
- finish the reference of the public Python API
- correct the docstrings after the review
- **adr:** accept ADR-0034
- model and assess a parcel locker in a tested quickstart
- check untreated risk in CI and compose a status report
- extend the locker with a typed API, a profile and a risk matrix
- explain modeling decisions and review of agent-written models
- demonstrate eleven results that can mislead reviewers
- distinguish PyPI from the checkout and link the guide
- record the user guide in the milestone, the trace and the design
- show how to triage a threat in the guide
- correct what None means and name the package in the guide
- document the types and functions of the Rust core
- complete the docstrings of the internal Python modules
- **site:** add the internal API
- record the internal API in the design and the contributor files
- record the internal API in the milestone and the trace
- **requirements:** clarify boundaries, properties, verification and lint IDs
- **adr:** align accepted decisions with the implementation
- **design:** correct the architecture and repository map
- **design:** specify model collection, rule conditions and assessment results
- **report:** describe the report data and template behavior
- clarify the native boundary and diagnostics
- align deployment and testing with the workflows
- trace requirements to named tests and enforce evidence
- close work package 8 and hand off the release checks
- correct the tag check, undecided threats and marked factors

### Refactoring

- tidy the lint tests, docs and doc comments
- **tests:** rename the M0 web shop fixture to webshop
- **tests:** the tests use their own copies of the three first rules
- **ir:** require the kinds, evidence and addressed_by keys
- **lower:** split the lowering into a package
- **lower:** build full IDs and report repeated problems in one place
- **validate:** move the type checker for rule conditions to its own module
- give treatment kinds an enum and share small helpers in the core
- **analysis:** cache the views with functools.cached_property
- **schemas:** resolve annotations only with get_type_hints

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
- check the faster pipelines (cache scope, gates, profiles)
- gap tests for rating scheme validation, CVSS and the lints
- strict xfails for the rating scheme review findings
- **profiles:** review findings for derive (xfail until fixed)
- **profiles:** stronger checks of the generic descriptions (review)
- **profiles:** pin the report data and the relative template path (review)
- **examples:** review findings for the examples, tests first
- **benchmarks:** cover domain wraparound in services and assessment entries
- **benchmarks:** reproduce Cargo panics and baseline leaks and check summaries
- **benchmarks:** cover diagram guards, report reconstruction and node limits
- cover the scenarios T1, U3 and E1 and run the examples as scripts
- run the container tests of the wheels without network
- check the IPv4 and the IPv6 probe of the offline wheel test
- **core:** share the helpers of the integration tests
- **core:** keep one minimal IR document for all tests
- name the test files after their topic
- **python:** share the helpers of the pytest files
- describe behavior instead of work packages and variations
- find every malformed reference in the requirement trace
- **lower:** check a wrong annotation without a value, too
- **profiles:** name what a profile does with its rules
- run the examples in the docstrings
- cover model reuse, profile limits and renamed threats
- **report:** verify serialized scales and risk counts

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
- build the editable install with the dev profile
- optimize dependencies in dev builds
- add the release-quick profile for wheels that aren't released
- build one cached quick wheel on pull requests, all wheels in releases
- cache the crate registry for the notices check
- restore the cargo tools of a release from the cache
- **release:** attest and publish only for a pushed tag
- **changelog:** list everything since the last final version
- **changelog:** show how to migrate from breaking changes
- add the tools for the documentation as a dependency group
- assemble the versions of the documentation site
- build the documentation for every pull request
- **release:** attach the documentation to the release
- publish the documentation on GitHub Pages
- **docs:** check that the reference has all public names
- **docs:** document the Rust core with rustdoc

### Maintenance

- bundle diagraph, the fonts and their license notices
- add code owners and templates for pull requests and bugs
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

