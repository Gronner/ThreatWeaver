# v1 Milestone

**Status: planned.** This document traces the
[stakeholder requirements](../../requirements/stakeholder-requirements.md) and
the [quality scenarios](../../design/10_quality_requirements.md) to the code as
it is on `main` after the CI wheel builds and the release of 0.1.0-rc.1
(December 2026), and plans the work that is left until ThreatWeaver 1.0. The
[roadmap](../../roadmap.md) links it.

Each work package below becomes a task of its own that starts with a plan, as
the lints, assumptions, manual threats and CI wheels did. Where a package
needs design work first, it says so.

## Scope

v1 contains every **Must** requirement, and the **Should** and **Could**
requirements that are already done or listed here:

- in v1: SR-ASM-12, SR-CHK-04, SR-RPT-08, SR-DIST-08, SR-DIST-09, SR-DIST-10;
- after v1, as planned in the roadmap: SR-RAT-05 (ISO/SAE 21434), SR-RAT-06
  (IEC 62443), SR-RAT-07.3 (the CVSS metric groups beyond the Base metrics)
  and SR-RPT-07 (structured export). They stay in the requirements, since
  they are planned and not postponed.

Five steps aren't requirements but are part of v1 all the same: a refactoring
before 1.0 as a quality step (work package 7), benchmarks for scenario P1 and
report generation (work package 4), faster CI pipelines (work package 10),
colors and charts in the default report (work package 11), and building blocks
for report templates (work package 12).

## State of the requirements

Status: *done* (implemented and tested), *partial* (the gap says what is
missing), *missing*, *after v1*. Evidence names the module and one or more
tests; Python modules are in `python/threatweaver/`, Python tests in
`tests/python/`, Rust tests in `tests/` and in the modules under `src/`. WP is
the work package that closes the gap.

### Modeling (MOD)

| ID | Status | Evidence | Gap | WP |
|----|--------|----------|-----|----|
| SR-MOD-01 | done | `model.py` `Model`, `analysis.py` `analyze`; `test_analysis.py::test_the_web_shop_yields_exactly_the_four_expected_threats` | | |
| SR-MOD-02 | done | `model.py` `ExternalEntity`, `Process`, `DataStore`, `Flow`; `test_lowering.py::test_web_shop_type_chains_and_schemas` | | |
| SR-MOD-03 | done | plain constructors, no registry; `test_lowering.py::test_the_same_component_twice_gets_distinct_prefixes`, `::test_the_ir_does_not_depend_on_the_order_of_the_model_inputs` | | |
| SR-MOD-04 | done | `Flow(source, destination)`; `webshop.rs::nested_boundaries_count_as_crossings` | | |
| SR-MOD-04.1 | done | `Flow` has one source and one destination | | |
| SR-MOD-04.2 | done | `Flow(pair=...)`, `pair_with`, `request_response(...)`, core checks in `src/validate.rs`; `test_model.py::test_flow_pairing_is_symmetric`, `webshop.rs::a_flow_must_be_paired_back_and_not_with_itself`, `test_pairs.py::test_request_response_creates_two_paired_flows_in_opposite_directions` | | |
| SR-MOD-05 | done | `Boundary`; `test_lowering.py::test_web_shop_boundaries_and_pairs` | | |
| SR-MOD-05.1 | done | nested boundaries, cycle checks; `test_lowering.py::test_nested_boundaries_give_the_innermost`, `webshop.rs::boundary_cycles_are_reported_once` | | |
| SR-MOD-05.2 | done | `Flow.crosses_boundary`, `src/model.rs`; `rules.rs::a_flow_between_elements_outside_any_boundary_does_not_cross` | | |
| SR-MOD-06 | done | one `Asset` class with optional levels and typed subclasses, `assets=` on every element and `Model(assets=)`, `Element.assets` and `Element.affected_assets`; `test_assets.py::test_model_assets_are_part_of_the_model_and_an_assumption_can_name_them`, `::test_a_subclass_takes_typed_properties_after_the_id_and_the_name`, `assets.rs::element_affected_assets_holds_carried_stored_and_named_assets` | | |
| SR-MOD-07 | done | `Asset`, `Flow.data`, `DataStore.data`; `test_lowering.py::test_data_stores_list_the_assets_they_store` | | |
| SR-MOD-08 | done | `Component` with ports; `test_lowering.py::test_nested_components_get_nested_prefixes`, `webshop.rs::components_are_validated` | | |
| SR-MOD-09 | done | `Element[PropsT]`, type chains in the IR; `rules.rs::a_rule_matches_subtypes_of_its_target_but_not_parents` | | |
| SR-MOD-10 | done | `Assumption`, `AssumptionStatus`; `test_assumptions.py`, `assumptions.rs`; `test_assets.py::test_model_assets_are_part_of_the_model_and_an_assumption_can_name_them` | | |
| SR-MOD-11 | done | `Control` with `kinds` and `evidence`, `controls=[...]`, `Component(controls=[...])`; `test_lowering.py::test_controls_are_lowered_by_id_and_attached_by_id`, `test_control_kinds.py::test_kinds_are_enum_values_sorted_and_without_repeats`, `test_ownership.py::test_an_owning_component_prefixes_its_controls_and_assets` | | |

### Properties (PROP)

| ID | Status | Evidence | Gap | WP |
|----|--------|----------|-----|----|
| SR-PROP-01 | done | `Prop[T]` descriptors, `Props` with `dataclass_transform`; `test_typing.py::check_misuse_is_rejected` (pyright), `test_props.py::test_unknown_property_is_rejected` | | |
| SR-PROP-02 | done | `Props` subclasses, `element_schema`; `test_props.py::test_inherited_property_keeps_its_defining_schema` | | |
| SR-PROP-03 | done | `prop(default=..., required=...)`, `src/schema.rs`; `test_lowering.py::test_schema_ir_describes_types_defaults_and_required` | | |
| SR-PROP-03.1 | done | defaults; `test_props.py::test_default_applies_until_overridden`, `rules.rs::a_default_is_used_and_a_set_value_wins_over_it` | | |
| SR-PROP-03.2 | done | lint `missing-required-property`; `test_lints.py::test_a_missing_required_property_is_denied_by_default` | | |
| SR-PROP-04 | done | value checks in lowering (`_lower/schemas.py`) and `src/validate.rs`; `webshop.rs::property_values_are_checked_against_the_schema` | | |

### Identifiers (ID)

| ID | Status | Evidence | Gap | WP |
|----|--------|----------|-----|----|
| SR-ID-01 | done | duplicate checks in `_lower/collect.py`, `src/ids.rs`; `webshop.rs::duplicate_ids_are_reported_per_kind`, `::id_syntax_is_checked` | | |
| SR-ID-02 | done | component prefixes for elements, and for the controls and assets a component owns; `test_lowering.py::test_the_same_component_twice_gets_distinct_prefixes`, `test_ownership.py::test_without_ownership_the_second_instance_has_duplicate_ids`, `::test_an_owning_component_prefixes_its_controls_and_assets`, `ownership.rs::an_owned_control_has_the_path_of_its_component_in_front` | | |
| SR-ID-03 | done | `src/ids.rs` `threat_id`; `test_assessment.py::test_threat_takes_a_rule_and_an_element_or_an_id` | | |
| SR-ID-03.1 | done | `<rule-id>@<element-id>`; `test_analysis.py::test_a_threat_has_its_rule_data` | | |
| SR-ID-03.2 | done | `test_analysis.py::test_the_analysis_is_deterministic`, `webshop.rs::the_same_input_gives_the_same_json_every_time` | | |
| SR-ID-03.3 | done | the ID depends on the rule ID and the element ID only (`src/ids.rs`); `test_acceptance.py::test_t1_revising_the_wording_of_a_rule_keeps_ids_and_entries`, `::test_t1_revising_the_condition_keeps_ids_and_entries_of_what_still_matches`, `::test_t1_adding_removing_and_reordering_elements_keeps_ids_and_entries` | | 5 |
| SR-ID-03.4 | done | orphans with suggestions in `src/assessment.rs`; `webshop.rs::renaming_an_element_changes_its_threat_ids`, `test_assessment.py::test_a_renamed_element_orphans_the_entry_and_suggests_the_new_id` | | |
| SR-ID-04 | done | `ManualThreat`; `test_manual_threats.py`, `manual_threats.rs` | | |

### Threat generation (GEN)

| ID | Status | Evidence | Gap | WP |
|----|--------|----------|-----|----|
| SR-GEN-01 | done | `Rule(target, when)`, `src/engine.rs`; `rules.rs` (one test per operator) | | |
| SR-GEN-02 | done | `Expr` operators; `test_analysis.py::test_every_operator_of_the_rule_language_reaches_the_core`; `Flow.pair.where(...)`, `Flow.pair.is_set()` and `of_type(...)`: `pairs.rs::where_evaluates_the_predicate_on_the_counterpart`, `assets.rs::of_type_keeps_the_assets_of_the_class_and_skips_the_others` | | |
| SR-GEN-03 | done | `Rule.id`, `src/ids.rs`; `webshop.rs::id_syntax_is_checked` | | |
| SR-GEN-04 | done | `Threat.affected_assets` (carried, stored and named assets); `webshop.rs::threats_carry_their_rule_data_and_affected_assets`, `assets.rs::the_threat_lists_carried_stored_and_named_assets_once_and_sorted` | | |
| SR-GEN-05 | done | `profiles/generic.py` (15 rules, STRIDE per element), `Profile.derive` to extend or replace; `test_generic_profile.py::test_the_generic_profile_has_the_15_rules_in_order`, `::test_the_web_shop_has_the_13_expected_threats`, `test_profiles.py::test_replace_puts_the_new_rule_in_the_place_of_the_old_one` | | |
| SR-GEN-06 | done | `Rule`, `ManualThreat`, `Profile.extended`; `test_manual_threats.py::test_manual_threats_work_without_a_profile` | | |
| SR-GEN-07 | done | controls never hide threats; `Threat.controls` and `Threat.relevant_controls`; `test_control_kinds.py::test_the_relevant_controls_of_a_rule_with_a_category`, `control_kinds.rs::a_control_is_relevant_if_one_of_its_kinds_is_addressed` | | |
| SR-GEN-07.1 | done | the engine never reads controls; `assessment.rs::a_control_may_come_from_another_element` | | |
| SR-GEN-07.2 | done | control states planned/implemented; `assessment.rs::an_unverified_mitigation_makes_the_control_planned` | | |

### Assessment (ASM)

| ID | Status | Evidence | Gap | WP |
|----|--------|----------|-----|----|
| SR-ASM-01 | done | `Assessment`, `src/assessment.rs` `merge`; `assessment.rs::the_example_gives_the_expected_statuses_and_order` | | |
| SR-ASM-01.1 | done | `Assessment`, `Entry`; `test_assessment.py::test_methods_record_and_return_the_entry` | | |
| SR-ASM-01.2 | done | `analyze(model, assessment)`; `test_assessment.py::test_an_assessment_of_another_model` | | |
| SR-ASM-01.3 | done | `tests/python/webshop.py` has both | | |
| SR-ASM-02 | done | `Entry.rate`, `Entry.treat`; `test_assessment.py::test_the_views_of_the_mitigated_threat` | | |
| SR-ASM-03 | done | `Triage`; `test_assessment.py::test_triage_records_its_kind_and_target` | | |
| SR-ASM-03.1 | done | `Entry.not_applicable`; `assessment_problems.rs::empty_text_is_a_problem` | | |
| SR-ASM-03.2 | done | `Entry.duplicate_of`; `test_assessment.py::test_a_duplicate_of_the_right_target_is_triaged` | | |
| SR-ASM-04 | done | `Entry.treat`; `test_assessment.py::test_treatments_have_a_kind_and_keyword_fields` | | |
| SR-ASM-04.1 | done | `Accept`, `Mitigate`, `Transfer`, `Eliminate`; `assessment.rs::a_transfer_without_a_residual_keeps_the_rating` | | |
| SR-ASM-04.2 | done | required rationale; `assessment_problems.rs::empty_text_is_a_problem` | | |
| SR-ASM-05 | done | residuals, `src/rating.rs`; `assessment.rs::the_mitigation_has_a_computed_residual_and_keeps_its_verification`, `rating_schemes.rs::a_matrix_gives_the_level_and_the_residual_changes_one_factor` | | 1 |
| SR-ASM-06 | done | eliminations; `assessment.rs::an_elimination_survives_its_threat_and_other_entries_do_not`, `test_report.py::test_the_assessment_branches_of_the_default_template` | | |
| SR-ASM-07 | done | `Mitigate(controls=...)`; `assessment.rs::one_verified_mitigation_is_enough_to_implement_a_control` | | |
| SR-ASM-08 | done | `assumptions=` on all treatments; `test_assumptions.py::test_every_treatment_kind_flags_a_threat_that_relies_on_an_invalid_one` | | |
| SR-ASM-08.1 | done | `TreatmentView.assumptions`; `assumptions.rs` | | |
| SR-ASM-08.2 | done | flag and lint; `test_assumptions.py::test_an_eliminated_threat_carries_the_flag` | | |
| SR-ASM-09 | done | derived status; `assessment.rs::the_status_follows_the_entry_when_the_threat_is_generated` | | |
| SR-ASM-11 | done | `Analysis.orphans`; `assessment.rs::a_renamed_element_orphans_its_entry_with_a_suggestion` | | |
| SR-ASM-11.1 | done | `assessment.rs::a_duplicate_of_a_misspelled_target_is_orphaned_and_the_threat_stays_identified` | | |
| SR-ASM-12 | done | `references` on treatments, `evidence` on assumptions; `test_assessment.py::test_treatment_views_keep_their_rationale_and_references` | | |
| SR-ASM-13 | done | `Verification`; `assessment_problems.rs::verification_needs_evidence_and_a_valid_date` | | |

### Rating (RAT)

| ID | Status | Evidence | Gap | WP |
|----|--------|----------|-----|----|
| SR-RAT-01 | done | `RatingScheme[R, X]` in `rating/__init__.py`, `Profile(rating_scheme=...)`, `Model(rating_scheme=...)`; `tests/integration/rating_schemes.rs`, `test_rating_schemes.py` | | 1 |
| SR-RAT-02 | done | `RatingView.level`, risk counts in the report; `test_rating_schemes.py`, `test_cvss.py` | | 1 |
| SR-RAT-02.1 | done | ordered levels by weight; `test_rating.py::test_risk_level_weights_order_the_levels`, the schemes of `test_rating_schemes.py` | | |
| SR-RAT-02.2 | done | `matrix(...)`, `MatrixRating`; `tests/integration/rating_schemes.rs`, `test_rating_schemes.py` (section 1) | | 1 |
| SR-RAT-02.3 | done | risk `value` as decimal string and `Decimal`; `test_rating_schemes.py` (section 3), `test_cvss.py::test_score_level_and_vector_are_in_the_views`, `test_report.py` | | 1 |
| SR-RAT-03 | done | `SimpleRating`, `rating.simple`; `test_rating.py::test_the_simple_scheme_describes_itself` | | |
| SR-RAT-04 | done | `matrix(...)`; `tests/integration/rating_schemes.rs`, `test_rating_schemes.py`, report matrix table (E2) | | 1 |
| SR-RAT-05 | after v1 | | Roadmap: ISO/SAE 21434 profile. | |
| SR-RAT-06 | after v1 | | Roadmap: IEC 62443 profile. | |
| SR-RAT-07 | done | `tests/integration/cvss_modules.rs`, `test_cvss.py` | Base metrics only (SR-RAT-07.3 is after v1). | 1 |
| SR-RAT-07.1 | done | `cvss31.py`, core table `src/rating/cvss.rs`; `test_cvss.py[cvss31]` | Base metrics. | 1 |
| SR-RAT-07.2 | done | `cvss40.py`; `test_cvss.py[cvss40]` (variations 9, 10, 14) | Base metrics; the crate rounds 522 of 104,976 vectors 0.1 above FIRST's web calculator (ADR-0028). | 1 |
| SR-RAT-07.3 | after v1 | | The other metric groups of both versions; planned in the roadmap. | |
| SR-RAT-08 | done | `composed_scheme(...)` and the vocabulary; `tests/integration/rating_schemes.rs`, `test_rating_schemes.py` (section 3, variations 18 to 21) | | 1 |
| SR-RAT-09 | done | `Model(rating_scheme=...)`; `test_rating_schemes.py`, `test_lints.py` (variations 15 to 17, 25, 26) | | 1 |
| SR-RAT-10 | done | residual recomputed from changed factors, `changed` marks; `test_report.py`/`test_rating_schemes.py` (scenario A1) | | 1 |
| SR-RAT-11 | done | `Scale.because`, lint `factor-without-rationale`; `test_rating.py::test_because_pairs_a_member_with_its_rationale` | | |
| SR-RAT-12 | done | generic `Profile`, `Model`, `Assessment`; `test_typing.py` (variations 7 to 9, 22, section 4) | Checked with pyright; mypy and pyrefly are best effort. | 1 |

### Profiles (PRF)

| ID | Status | Evidence | Gap | WP |
|----|--------|----------|-----|----|
| SR-PRF-01 | done | optional profile; `test_lowering.py::test_a_model_without_a_profile_has_no_rules` | | |
| SR-PRF-02 | done | `Profile(rules, rating_scheme, lints, template)`; `test_profile_template.py::test_the_template_of_the_profile_is_used`, `::test_a_missing_template_of_the_profile_is_a_report_error`, `::test_a_profile_template_changes_neither_the_ir_nor_a_report_of_a_call` | Element types, property schemas and asset types stay package exports (decision 2). | |
| SR-PRF-03 | done | public `Profile`, `Profile.derive` (add, replace, remove, scheme, lints, template; ADR-0029); `test_profiles.py::test_derive_adds_rules_after_those_of_the_parent`, `::test_remove_by_rule_and_by_id_give_the_same_rules`, `::test_derive_collects_every_problem_in_one_model_error`; `test_lowering.py::test_a_wrong_rule_in_a_profile_is_a_problem` | | |
| SR-PRF-04 | done | `Model(profile=...)` takes one profile | | |

### Lints (CHK)

| ID | Status | Evidence | Gap | WP |
|----|--------|----------|-----|----|
| SR-CHK-01 | done | `src/lint.rs`, `Analysis.lints`; `lints.rs::every_lint_finds_what_it_is_for_and_names_the_ids` | | |
| SR-CHK-02 | done | `LintConfig` layers; `test_lints.py::test_the_layers_are_the_profile_then_the_model_then_the_call` | | |
| SR-CHK-02.1 | done | `test_lints.py::test_allow_runs_nothing` | | |
| SR-CHK-02.2 | done | `LintLevel`; `lints.rs::every_level_can_be_set` | | |
| SR-CHK-03 | done | 15 lints, the same as the table in 8.8; `lints.rs::the_registry_has_stable_ids_and_the_documented_default_levels`. Beyond the six below, `paired-flows-not-opposite` is the 15th (pairs): `lints.rs::a_pair_that_runs_in_opposite_directions_and_unpaired_flows_have_no_finding`, `test_pairs.py::test_a_pair_that_runs_in_one_direction_is_a_finding` | | |
| SR-CHK-03.1 | done | `unassessed-threat` | | |
| SR-CHK-03.2 | done | `missing-required-property` | | |
| SR-CHK-03.3 | done | `orphaned-assessment` | | |
| SR-CHK-03.4 | done | `unvalidated-assumption`, `treatment-relies-on-invalid-assumption` | | |
| SR-CHK-03.5 | done | `disconnected-element` | | |
| SR-CHK-03.6 | done | `flow-without-data` | | |
| SR-CHK-04 | done | `LintError`; `test_lints.py::test_deny_raises_with_all_findings_and_the_analysis` | | |

### Reporting (RPT)

| ID | Status | Evidence | Gap | WP |
|----|--------|----------|-----|----|
| SR-RPT-01 | done | `Analysis.report`, `src/report/`; `test_report.py::test_the_web_shop_report_is_a_pdf` | | |
| SR-RPT-02 | done | `src/report/dot.rs`, `blocks/diagram.typ`; `test_report.py::test_the_diagram_text_is_in_the_pdf` | Above 100 elements or 200 flows there is a notice instead of the diagram, as specified (8.9); hierarchical diagrams are planned after v1. | |
| SR-RPT-03 | done | sections `threats`, `details`, `eliminated` | | |
| SR-RPT-03.1 | done | `test_report.py::test_the_web_shop_report_is_a_pdf` | | |
| SR-RPT-03.2 | done | `test_report.py::test_hostile_text_in_descriptions_and_the_assessment` | Ratings with several factors are covered by `test_rating_schemes.py` and `test_cvss.py` (report tests). | |
| SR-RPT-03.3 | done | `test_report.py::test_the_assessment_branches_of_the_default_template`, `::test_the_report_lists_the_assumptions_and_what_relies_on_them`; relevant controls, affected assets and pairs: `::test_relevant_controls_come_before_the_others`, `::test_a_named_asset_is_an_affected_asset_of_the_threat`, `::test_the_flows_of_a_pair_follow_each_other_and_name_the_counterpart`, the golden texts in `tests/data/report/` | | |
| SR-RPT-04 | done | `blocks/status.typ`; `test_report.py::test_the_status_section_counts_complete_closed_and_open_threats`, `test_v1_examples.py::test_the_locker_shop_reports` (the "Treated, not verified" and "Verified" rows); progress bar, bars and heat maps in `charts.typ`: `report/tests.rs::the_heat_maps_count_the_threats_per_cell_before_and_after_treatment`, `report/tests.rs::bars_are_as_long_as_their_part_of_all_threats` | | 5, 11 |
| SR-RPT-05 | done | `template=`, `fonts=`, `language=` | | |
| SR-RPT-05.1 | done | custom template directory in `src/report/world.rs`; `test_report.py::test_a_custom_template`; a block for each part of the report in `blocks/`: `report/tests/blocks.rs::a_block_alone_has_no_other_heading_and_no_page_break`, `report/tests/blocks.rs::the_details_show_the_threats_the_filter_selects` | | 12 |
| SR-RPT-05.2 | done | `resources/templates/default`, the default report package with sections built from blocks; `examples/templates/status-report`: `test_v1_examples.py::test_the_status_report_template_with_the_assessment` | Its role as an example isn't explained to users yet (SR-USE-03). | 8, 12 |
| SR-RPT-07 | after v1 | | Roadmap: structured result export. | |
| SR-RPT-08 | done | PDF/UA-1; `report/tests.rs::the_default_template_conforms_to_pdf_ua`, `test_report.py::test_the_pdf_is_tagged_and_has_a_language`; no meaning by color alone: `report/tests.rs::the_diagram_shows_the_highest_level_in_color_and_as_text`, `report/tests.rs::the_ramp_gets_darker_with_every_level_and_text_on_it_is_readable`, `test_report.py::test_the_progress_bar_has_a_text_alternative_with_the_numbers` | Typst's own checker only; no external validator. | 11 |

### Usage (USE)

| ID | Status | Evidence | Gap | WP |
|----|--------|----------|-----|----|
| SR-USE-01 | done | `analyze`, `LintError`, `Analysis.report`; `test_v1_examples.py::test_an_example_runs_as_a_script` | | 5 |
| SR-USE-02 | missing | | No generated API documentation, no docs build. | 8 |
| SR-USE-02.1 | missing | docstrings on 57 of 62 exported names and 34 of 44 public methods | No rendered reference; the four `*Props` base classes have no docstrings; `RatingScheme` isn't public yet (WP1). | 8 |
| SR-USE-02.2 | missing | `//!` docs on every Rust module, `///` on about 130 of 203 `pub` items | No `cargo doc` build and no `missing_docs` lint. | 8 |
| SR-USE-03 | missing | | No user guide. | 8 |

### Performance (PERF)

| ID | Status | Evidence | Gap | WP |
|----|--------|----------|-----|----|
| SR-PERF-01 | partial | parallel evaluation with the GIL released (`src/engine.rs`, `src/bindings.rs`); `just bench` with the [results](benchmarks.md#results); `test_benchmark_workload.py`, `test_benchmarks.py` | 2,000 elements with 500 rules take 0.6 s. Set and check the P1 target after refactoring. | 7 |

### Distribution and licensing (DIST)

| ID | Status | Evidence | Gap | WP |
|----|--------|----------|-----|----|
| SR-DIST-01 | done | abi3 wheels, `wheels.yaml`, `release.yaml`; every wheel tested from a fresh environment (`scripts/test_wheel.py`); 0.1.0-rc.1 on PyPI as `threatweaverlib` and on GitHub, installs with `pip install threatweaverlib` | | |
| SR-DIST-02 | done | `requires-python >=3.12`, tests on 3.12 and 3.15 | | |
| SR-DIST-03 | done | bundled fonts and diagraph (`src/report/world.rs`); wheel tests in a bare Alpine image | | |
| SR-DIST-04 | done | no network code in the world or the dependencies; `just test-wheel-container` runs the whole suite, reports included, in containers without network (`scripts/test_wheel.py --offline`); `test_workflows.py::test_the_container_tests_run_without_network`, `test_scripts.py::test_offline_is_refused_with_a_network` | | 5 |
| SR-DIST-06 | done | Apache-2.0, `just audit`, notices, license files checked in wheel and sdist | | |
| SR-DIST-07 | done | the six wheels are built and tested on GitHub; published with 0.1.0-rc.1 on PyPI as `threatweaverlib` and on GitHub | | |
| SR-DIST-08 | done | Windows arm64 wheel built, tested and published with 0.1.0-rc.1 | | |
| SR-DIST-09 | done | macOS x86_64 wheel built, tested and published with 0.1.0-rc.1 | | |
| SR-DIST-10 | done | sdist built, a wheel built from it and tested; published with 0.1.0-rc.1 | | |

### Quality scenarios (chapter 10)

| ID | Status | Evidence | Gap | WP |
|----|--------|----------|-----|----|
| U1 | partial | `test_typing.py::check_misuse_is_rejected`, `test_lowering.py::test_values_of_the_wrong_type_are_reported` | Without a type checker, a misspelled property isn't reported with the element ID: the constructor of the schema raises a `TypeError` without it, and an assignment (`props.encryptd = True`) goes unnoticed (8.11). Decided: report both with the element ID. | 7 |
| U2 | done | `test_lowering.py::test_the_same_component_twice_gets_distinct_prefixes` | | |
| U3 | done | `test_acceptance.py::test_u3_three_duplicate_ids_and_a_dangling_reference_in_one_run`, `webshop.rs::three_duplicate_ids_and_a_dangling_reference_are_reported_in_one_run`, `::problems_are_collected_not_stopped_at_the_first` | The front end and the core each collect their problems, but the core runs only if the front end finds none (8.10). | 5 |
| T1 | done | `test_acceptance.py::test_t1_revising_the_wording_of_a_rule_keeps_ids_and_entries`, `::test_t1_revising_the_condition_keeps_ids_and_entries_of_what_still_matches` | | 5 |
| T2 | done | `assessment.rs::a_renamed_element_orphans_its_entry_with_a_suggestion`, `::an_elimination_survives_its_threat_and_other_entries_do_not` | | |
| E1 | done | `test_acceptance.py::test_e1_a_key_store_is_a_data_store_with_properties_of_its_own`, `rules.rs::a_rule_matches_subtypes_of_its_target_but_not_parents` | | 5 |
| E2 | done | `test_rating_schemes.py::test_the_report_shows_the_matrix_and_the_marked_changes`, `::test_a_custom_template_reads_the_matrix`; `test_report.py::test_a_custom_template` | | 1 |
| A1 | done | `test_rating_schemes.py::test_the_report_shows_the_matrix_and_the_marked_changes`, `test_v1_examples.py::test_the_locker_shop_reports` (the original and changed factors with their rationales, and the residual level) | | 1 |
| P1 | partial | `just bench analyze` with the [results](benchmarks.md#results); `test_benchmark_workload.py::test_analysis`, `test_benchmarks.py::test_counts` | The median is 0.6 s, within the goal of a few seconds. The numerical target and its check follow the refactoring. | 7 |
| O1 | done | `just test-wheel-container` runs the whole suite, reports included, in containers without network (`scripts/test_wheel.py --offline`), which refuses to run next to Rust, Graphviz or TeX; `test_workflows.py::test_the_container_tests_run_without_network`, `test_scripts.py::test_offline_is_refused_with_a_network`, `::test_offline_is_refused_next_to_a_tool_users_dont_need`; 0.1.0-rc.1 installed from PyPI into a fresh environment and run by hand | Shown on Linux only; the macOS and Windows runners have a network and build tools. | 5 |

## Work packages

The order follows the dependencies: the rating schemes change the IR, and the
profile builds on the rating schemes and the model features. The first release
candidate, 0.1.0-rc.1, ran the tag-only release jobs; further candidates (work
package 9) can be published at any time. Faster pipelines (work package 10)
depend on nothing and speed up every other package, so they come first. Colors
and charts in the report (work package 11) and the building blocks for
templates (work package 12) come before the refactoring (work package 7), which
uses the report bytes as its safety net.

### 1. Rating schemes

The likelihood × impact matrix (SR-RAT-04), then CVSS v3.1 and v4.0 (SR-RAT-07),
with the numeric risk value (SR-RAT-02.3), residuals that change single factors,
the lints and the report. Also the remaining items of 8.6: a model that chooses
another scheme than its profile's (SR-RAT-09), custom schemes from the
combination vocabulary (SR-RAT-08), and `Profile`, `Model` and `Assessment`
generic over the rating class, which 8.6 plans together with the matrix scheme
(SR-RAT-12). mypy and pyrefly are best effort (decision 5). IR version 6.

**Design first.** Chapter 8.6 specifies the simple scheme only. Not specified
yet:

- the configuration of a matrix (scales, cells, level mapping) and the scheme
  object;
- the combination vocabulary (Sum, Max, Min, Lookup, Matrix, Thresholds):
  semantics, rounding, boundaries, IR encoding (8.10 defers it to "the next
  version bump");
- CVSS: metrics and scales, input as fields or as a vector string, the score,
  the score-to-level thresholds, which metric groups of v4.0 count, which
  metrics a residual may change, and how the Python enums are generated from
  the core (8.6);
- where the numeric value goes in the result, the views and the report data;
- the level of an elimination for schemes that compute their level;
- whether schemes share one level scale (8.6 expects `RiskLevel` to be
  reworked) and how report statistics compare levels;
- the type parameters of the generic classes and how the views type `level`.

So the package starts with a design change to 8.6, 8.10 and a worked example
in this folder, reviewed before the code, as the assessment was for the first
milestone. The design is in chapter 8.6 and
[ADR-0028](../../adr/0028-cvss-scores-from-the-cvss-crate.md), the worked
example, its variations and the order of the implementation in
[rating-schemes.md](rating-schemes.md).

### 2. Model and rule features

- Assets outside the diagram (SR-MOD-06, SR-GEN-04, ADR-0017): one `Asset`
  class instead of `Asset` and `DataAsset`. Elements name the assets they
  affect (`assets=[...]`) next to the ones a flow carries or a data store
  stores, `Model(assets=[...])` adds unnamed ones, rules navigate with
  `Element.assets` and `of_type`, and `relates_to` and properties can reference
  them. Standards-specific asset classes (a safety asset) are subclasses that
  the ISO/SAE 21434 and IEC 62443 profiles ship. The core ships none, the
  worked example has one.
- Controls: `kinds` (the six security properties, coarse on purpose) and
  `evidence` on a control, `addressed_by` on rules with the STRIDE default, and
  `Threat.relevant_controls` (8.4, SR-GEN-07). Component ownership of controls
  and assets (`Component(controls=, assets=)`), so that component functions
  that create them can be instantiated twice (SR-ID-02, 8.1, 8.3).
- Request/response pairs (ADR-0019): `request_response(...)`, navigation with
  `Flow.pair.where(...)` and `Flow.pair.is_set()` in rule conditions (8.4), the
  lint `paired-flows-not-opposite`, and pairs shown together in the report
  (8.1, 8.9).

**Done** (merged into `main`, December 2026): the changes were pairs, assets,
component ownership, control kinds and the report, each on its own bookmark.
The trace above says which tests show each requirement.

IR version 7, report data format version 6. The design is in chapters 8.1, 8.3
and 8.4, with changes to 8.5 and 8.8 to 8.10, and in
[model-features.md](model-features.md), the worked example with its variations
and the order of the implementation. Decided by the maintainer on 2026-12-20:
one `Asset` class, explicit component ownership, `Flow.pair.where`, one IR
bump for the package, and only one pair lint.

### 3. Profiles and the v1 example

The design is in chapter 8.7 (with small changes to 8.4, 8.8 and 8.9),
[ADR-0013](../../adr/0013-profiles-on-a-standard-agnostic-core.md) (amended),
[ADR-0029](../../adr/0029-derived-profiles-and-the-generic-rule-set.md) and
[profiles.md](profiles.md), the rule table, the two worked examples, 35
variations and the order of the implementation. No IR change (IR 7, report
data format 6). Decided by the maintainer on 2026-12-21: STRIDE per element
after Shostack with 15 rules, reminders for processes and external entities,
no new properties, new rule IDs `STRIDE.<letter>.<element-type>`,
`Profile.derive`, a `template` on `Profile`, lint defaults for the built-in
profiles, and a second example with CVSS.

- The `generic` profile with STRIDE per element (SR-GEN-05, 8.7): rules for
  every element type and the STRIDE categories that apply to it, rated with
  CVSS v4.0, and lint defaults. The `simple` profile has the same rules and
  the simple scheme.
- What a `Profile` carries (SR-PRF-02, decision 2): a `template`. Overriding
  parts of a profile with `Profile.derive` (SR-PRF-03, 8.7, ADR-0013,
  ADR-0029).
- A v1 example model like the web shop fixture: the generic profile, a
  component used twice, a request/response pair, assets outside the diagram, a
  control with a kind, an assumption, a manual threat and an assessment with
  the matrix scheme, with its expected threats and report. It is the
  acceptance test of v1 and the running example of the user guide. A second,
  smaller example rates with CVSS.
- The examples live in `examples/` (`locker_shop.py`, `web_shop_cvss.py`, with
  an `examples/README.md`), so that users find them. They aren't in the wheel or
  the sdist. The tests import them (`test_v1_examples.py`).

### 4. Benchmarks

The [benchmark design](benchmarks.md) specifies the workloads, measurements,
acceptance tests and order of implementation. Measure the public `analyze`
call on 2,000 DFD elements including flows and 500 rules, and the default
report on 100 nodes with the diagram and 2,000 nodes without it. Run the
release benchmarks by hand, not in CI. Verify the measurements and record
observations for work package 7 without choosing optimizations or a target.

**Done** (December 2026): the workloads, the `just bench` recipe, the report
measurements and the [results](benchmarks.md#results), flamegraphs and fixes for
the two dominant costs they showed. SR-PERF-01 and P1 stay partial until work
package 7 sets and checks the target.

### 5. Acceptance tests

**Done** (December 2026): tests for the gaps the trace found, where no other
package closes them:

- T1 and SR-ID-03.3: revising a rule's title, description or condition, and
  adding or removing unrelated elements, keeps the IDs and the attached
  entries;
- U3: three duplicate IDs and one dangling reference in one run;
- E1: a `DataStore` subclass with its own properties is matched by the
  existing `DataStore` rules;
- SR-USE-01: a model file runs as `python model.py`;
- SR-RPT-04: the "Verified" and "Treated, not verified" rows of the status
  section;
- SR-DIST-04 and O1: the wheel tests of the Linux images run without network
  (7.2).

### 6. Missing design sections

**Done** (December 2026): chapter
[5.3](../../design/05_building_block_view.md#53-level-3) describes the inside of
the lowering, the analysis pipeline, the rating and the report, and chapter
[8.11](../../design/08_crosscutting_concepts.md#811-error-handling-and-diagnostics)
the exceptions, the stages that raise them, the mistakes that raise at once and
panics. They describe the code as it is, so the refactoring can rely on them.
Decided by the maintainer on 2026-12-22: messages name IDs and not the place in
the Python source.

### 7. Refactoring (quality step)

Before 1.0, after the features and before the user documentation, so the guide
describes the final API. It may change everything, the public Python API
included, since there is no stable release yet.

It starts with an assessment, not with edits: module sizes, duplication,
long functions, unclear names, test structure and repeated fixtures (e.g. the
hand-written IR), in Python and Rust. The result is a list of findings with
cost and benefit, and the maintainer picks the ones to do. Rules for the
edits: one finding per change, every change green, the golden files and the
report bytes as the safety net unless a finding changes them on purpose.
The baseline and the findings are in [refactoring.md](refactoring.md).

One change is already decided (by the maintainer, 2026-12-22), to meet scenario
U1: a misspelled property is a problem that names the element, whether it is
given to the constructor of the schema or assigned later. Lowering can report
it, since it knows the element a schema object belongs to. The same goes for
the properties of assets. Chapter 8.11 describes the current behavior and
changes with it.

Capture a baseline with `just bench` right before changing the code (it also
measures the charts of work package 11 for the first time) and include
observations from [work package 4](benchmarks.md) in the assessment. Repeat the
measurements after refactoring. Set the numerical P1 target in chapter 10, add a
manual check against it and record the result for SR-PERF-01 and P1.

### 8. User documentation

- A user guide in Markdown (SR-USE-03, chapter 2): getting started, concepts
  (model, rules, assessment, rating, lints, report), how-tos (element types,
  rules, rating schemes, profiles, templates, lints in CI), built on the v1
  example. Its examples run as tests. The how-to for templates composes a
  report from the building blocks (work package 12) and has a section on
  using other Typst packages, e.g. for plots (decision 7, 8.9): copy the package
  and everything it imports into the template directory, change the
  `@preview/...` imports to paths in that directory, and mind the license of
  the package.
- A Python API reference generated from the docstrings and stubs
  (SR-USE-02.1) with Sphinx (decision 1). Missing docstrings are written
  first.
- Rust API documentation with `cargo doc` for contributors (SR-USE-02.2), with
  the `missing_docs` lint.
- A docs build in CI, and versioned docs on GitHub Pages (decision 6).

### 9. Release 1.0

- Release candidates through `release.yaml` (chapter 7.2). The first one,
  0.1.0-rc.1, is published: it ran the tag-only jobs (PyPI with attestations,
  the GitHub release, Dependency-Track) and made SR-DIST-01 and SR-DIST-07 to
  10 true. Its release notes also list four documentation commits that
  aren't in the release (the changelog was generated on top of them).
- The stability policy (decision 4), the ADRs still *Proposed* decided, and
  the step from "amended in place" to "superseded" for ADRs.

### 10. Faster CI pipelines

The pipelines slow down testing and merging: a pull request that touches the
native code waits about 22 minutes for `wheels.yaml` and 7 for `ci.yaml`, and
a release takes about 45 minutes. Medians of the last six successful runs
(December 2026):

| Workflow / job | Time | Of which |
| --- | --- | --- |
| `wheels.yaml`, wall clock | 22 min | sdist, then the Linux x86_64 wheel, then the other seven in parallel |
| Wheel macOS x86_64 | 14.5 min | 12.4 min build |
| Wheel Windows x86_64 / arm64 | 11.7 / 10.6 min | 9.2 / 7.9 min build |
| Wheel macOS arm64 | 8.5 min | 7.1 min build |
| Wheels Linux (four) | 6–7 min | about 5 min build, 1–1.5 min test in the container |
| Wheel from the sdist | 5.6 min | |
| `ci.yaml` Test (Python 3.12) | 6.7 min | 3.2 min `just setup`, 3.0 min `just test` |
| `release.yaml`, wall clock | 45 min | 26 min for the tag run of 0.1.0-rc.1; the two manual dry runs (46 and 53 min) waited about 17 min for the wheels run of the push to `main` (same concurrency group) |

The time goes into compiling: the release profile uses fat LTO, one codegen
unit and `opt-level = "s"`, the wheel workflows use no cache (7.2), and the
staged gate puts one Linux build before the slowest ones. The tests of a wheel
take about a minute.

The package starts with a plan that weighs the options against what they cost
in confidence or supply-chain safety, for example:

- a faster profile for wheels on pull requests (thin LTO, more codegen units),
  with the release profile kept for `main` and tags;
- a Rust cache for wheel builds on pull requests, never in `release.yaml`
  (7.2 and ADR-0026 exclude caches today, so this amends them);
- fewer platforms on pull requests (e.g. one per operating system) and the
  full matrix on `main`, before a merge or for tags, which touches ADR-0025 and
  ADR-0026;
- a different gate: all wheels at once, or gated on lint and the tests instead
  of a first wheel;
- in `ci.yaml`, not building the native module twice (`just setup` and
  `maturin develop` in `just test`), and caching the dev environment;
- faster runners or a merge queue, if the free ones aren't enough.

The target is set in the plan, e.g. pull-request feedback in about 10 minutes.
Each measure is measured before and after on GitHub, and chapter 7.2 and the
affected ADRs are updated with it.

Measured locally (Rust 1.100.1, two cores per build, close to a GitHub
runner: the cold release build took 5.1 min against 4.8 min there), the
causes were:

- `just setup` built the editable install with the release profile, a full
  fat-LTO build, before `just test` built the module again in debug.
- The debug tests ran unoptimized Typst: 110 s of Rust unit tests and 68 s of
  pytest.
- In the release build of the Linux wheel (305 s), the dependencies take
  142 s and the core with fat LTO 161 s. One codegen unit costs nothing under
  fat LTO (298 s with 16); thin LTO takes 208 s, no LTO about 224 s. Without
  LTO and with cached dependencies only the core is compiled: 9 s.
- macOS x86_64 was the slowest runner on its own (12.9 min build).

Decided by the maintainer and implemented (7.2,
[ADR-0026](../../adr/0026-wheel-builds-from-just-recipes.md), R11 in chapter
11):

- release builds only for releases (and later the benchmarks); pull requests
  and pushes to `main` build the Linux x86_64 wheel only, with the
  `release-quick` profile and the dependencies cached (written on `main`), so
  failures on other platforms show up in a release run or the manual dry run
  before the tag, which the release process now asks for;
- the source distribution and `just lint` gate the wheel builds;
- the editable install uses the dev profile, and dependencies are built with
  `opt-level = 1` in dev builds (locally: unit tests 110 to 16 s, pytest 68 to
  35 s);
- the notices check caches the downloaded crates, and a release restores its
  cargo tools from the cache instead of compiling them.

Merge queues need a repository owned by an organization, and larger runners
a paid plan, so neither is used.

Target: on pull requests with a warm cache, `wheels.yaml` takes at most
10 minutes and `ci.yaml` at most 4 (wall clock), the median of the first five
pull-request runs after the merge, read from the GitHub API. Runs after a
`Cargo.lock` change (partial cache) are reported separately. The estimate is
about 5 and 3 minutes; it is not measured yet.

### 11. Colors and charts in the default report

**Done** (December 2026). Decision 7 says what and why, chapter
[8.9](../../design/08_crosscutting_concepts.md#colors-and-charts) describes it.
It ran before work package 7:

- a palette by rank for the risk levels, an accent color for bars and lint
  levels, and a gray palette, as `palette` arguments of the sections;
- in the status section a progress bar, bars in the three tables and the matrix
  as heat maps before and after treatment;
- `Analysis.report(diagram_risk_colors=...)`. The core provides the DOT in
  pieces that name a level where a color belongs, and the highest level per
  element (report data format 7). The arrows are slightly thicker than the black
  ones and pale colors are darkened on them (decided by the maintainer on
  2026-12-22: the line instead of the label carries the color, the labels name
  the level, and an element with a rated and an unrated threat has the color of
  the rated one, which the legend explains).

The report wasn't benchmarked in this work package. In the prototype, the report
for 2,000 nodes took 8.4 to 9.0 s without charts and 8.7 to 8.8 s with them. The
baseline of work package 7 measures the final report (decided by the maintainer
on 2026-12-22).

### 12. Building blocks for report templates

**Done** (December 2026). The [design document](report-blocks.md) has the
decisions, the worked example and the tests, and chapter
[8.9](../../design/08_crosscutting_concepts.md#building-blocks) the spec. It ran
before work package 7 and its baseline, since it settles the interface of the
template package that the refactoring and the user guide build on:

- one function for each of the 23 parts of the report (tables, charts, diagram,
  threat details), which a custom template can place anywhere
  (`report/tests/blocks.rs`);
- the sections of the default template are built from them. The default reports
  of the example models have the same bytes as before (compared by hand), and
  the golden texts didn't change;
- each threat in the report data says whether it is `open` (format 8), so that
  a template can select the open threats without repeating the rule;
- the threats are sorted by element in a plain loop. The function per element
  that captured the table of all threats is gone, which makes the report for
  2,000 nodes about a third faster (11.7 to 7.7 s in a debug build);
- an example template that composes a short status report
  (`examples/templates/status-report/`).

## Done when

- every requirement in scope is *done* in the tables above;
- P1 is checked manually before release against the target set in work
  package 7; every other quality scenario is shown by a test;
- the v1 example gives its expected threats, statuses and report, from an
  installed wheel on every platform of the matrix;
- the default report has the colors and charts of work package 11, and a
  template can compose a report from the blocks of work package 12;
- the refactoring findings the maintainer chose are applied;
- the user guide and both API references build in CI, and the guide's
  examples run as tests;
- chapter 5.3 and 8.11 are written, and the decisions left to work packages
  are made;
- a release candidate is published on PyPI and installs and runs on a machine
  without Rust, Graphviz, TeX and network access beyond the package index;
- the pipelines meet the time target set in work package 10.

## Decisions

Decided by the maintainer on 2026-12-19:

1. **Sphinx for the documentation.** The Python API reference is generated
   with Sphinx; the guide is Markdown pages read by MyST (chapter 2). Sphinx is
   mature and widespread and has cross-references (`objects.inv`); the MkDocs
   line was the alternative, but MkDocs 1.x has had no release since 2024,
   Material for MkDocs reaches its end of life in May 2027 and Zensical is
   still at 0.0.x. Autodoc reads reStructuredText docstrings and ours follow
   Markdown conventions (single backticks), so work package 8 either converts
   the docstrings or uses a MyST docstring extension. An ADR records the
   choice in work package 8, together with the hosting (decision 6).
2. **A profile carries a report template.** `Profile` gets a `template`, which
   `Analysis.report` uses when it is given no `template` of its own; an
   explicit `template=` overrides the profile's, so customization stays
   possible. Element types, property schemas and asset types stay classes the
   profile package exports. Work package 3 implements it and amends 8.7 and
   ADR-0013 (SR-PRF-02).
3. **Flows cross boundaries as a boolean.** Rules read `crosses_boundary`; the
   core doesn't derive a list of crossed boundaries. Chapter 8.1 and ADR-0018
   say so now. A rule over a specific boundary would need a new decision.
4. **The stability policy for 1.0 is decided in work package 9**: semantic
   versioning of the Python API; which formats are public (the report data
   and the template interface; the IR stays internal); how deprecations work;
   accepted ADRs are superseded instead of amended from 1.0 on.
5. **pyright is the type checker we test with; mypy and pyrefly are best
   effort** (decided in work package 1, 2026-12-20). A prototype of the
   generic rating classes passes all three with the same errors, but mypy
   (2.5.0, strict) reports eight errors in the package and treats the code
   after `if FlowProps.encrypted:` as unreachable, so its users miss those
   errors. Running a second checker in CI would mean a second ignore comment
   on every misuse line of `test_typing.py`. A later switch to pyrefly is on
   the [roadmap](../../roadmap.md).
6. **GitHub Pages hosts the documentation, for now.** It needs no third-party
   service, shows no ads and keeps building and publishing in our pinned CI;
   the docs can be built from the tested wheel, so autodoc imports the real
   native module. Versions are directories (`/latest/` from `main`, one per
   release, `/stable/` for the newest) with a version switcher. The proposed
   way: each release attaches its built docs to the GitHub release, and a
   Pages workflow assembles the site from the releases and `main`, so it never
   writes to the repository. There are no preview builds for pull requests;
   CI still builds the docs with warnings as errors. The workflow adds three
   actions to the allow list (chapter 7.2). Work package 8 plans the details
   and records this with decision 1 in an ADR. Read the Docs (versions and
   previews without work, but ads and builds outside our CI) stays the
   alternative.
7. **The default report gets colors and charts, and lilaq isn't vendored**
   (decided on 2026-12-22 with a prototype). Work package 11 implements it,
   before the refactoring, so that the refactoring starts from the final report.
   - Charts: a progress bar, bars in the status, treatment and risk tables, and
     the matrix as heat maps before and after treatment, all in the status
     section. The bars and heat maps are tables with the numbers in them, so
     they are accessible without a text alternative.
   - Palette: pale yellow, orange, red and burgundy by the rank of the level.
     It gets darker with every level, so the order survives a grayscale print
     and color blindness. There is no green, since it implies "good" and a low
     risk is still a risk.
   - Changing the colors: a `palette` argument of the sections, with a gray
     palette included. There is no option in Python: colors are styling, and an
     option can be added later without breaking anything.
   - The overview diagram shows risk colors on request only
     (`Analysis.report(diagram_risk_colors=True)`), because elements without a
     rated threat stay white and could be read as safe. It is an option in
     Python, so that nobody needs a template of their own for it.
   - lilaq (0.7.0) is left out: our own charts read better and take about the
     same template code. It needs five more packages (elembic, tiptoe and zero,
     and komet and suiji, WebAssembly modules that box plots, contours and
     jitter load), 146 files and about 0.36 MB compressed, and it changes
     between 0.x releases. Template authors can use it without us by copying it
     into their template directory (tried with all six packages); the user
     guide explains how (work package 8). Vendoring it is on the
     [roadmap](../../roadmap.md) as postponed.
