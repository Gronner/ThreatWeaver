# Requirement Trace

This document traces each [stakeholder requirement](stakeholder-requirements.md)
and each [quality scenario](../design/10_quality_requirements.md) to the code
that meets it and to the tests that show it. It describes the state on `main`.

It is a living document. Update it in the same change that

- adds, changes or removes a requirement or a scenario;
- closes a gap, or opens one;
- renames, moves or removes a test or a file named here.

Before a release, read the Gap column. A gap that is still open there is a
decision for the release.

**Status** is one of these:

| Status | Meaning |
|--------|---------|
| done | Implemented and tested. The gap, if any, says what the tests don't show |
| missing | Not there, or not usable yet. The gap says what is missing |
| after v1 | Planned in the [roadmap](../roadmap.md). It stays a requirement, since it is planned and not postponed |

**Evidence** names the parts of the library and one or more tests. Write a
Python or Rust test as `<path>::<name>` with the path from the repository root.
If there is no test, write `No test:` and the reason in the Evidence column.
`tests/python/test_requirement_trace.py` checks this for every done row, checks
that the named files and tests exist and that each requirement and scenario has
one row. It can't check what a test demonstrates.

## Modeling (MOD)

| ID | Status | Evidence | Gap |
|----|--------|----------|-----|
| SR-MOD-01 | done | `python/threatweaver/model.py` `Model`, `python/threatweaver/analysis.py` `analyze`; `tests/python/test_analysis.py::test_the_web_shop_yields_exactly_the_four_expected_threats` | |
| SR-MOD-02 | done | `python/threatweaver/model.py` `ExternalEntity`, `Process`, `DataStore`, `Flow`; `tests/python/test_lowering.py::test_web_shop_type_chains_and_schemas`; `tests/python/test_lowering.py::test_the_ir_does_not_depend_on_the_order_of_the_model_inputs` | |
| SR-MOD-03 | done | plain constructors, no registry; `tests/python/test_lowering.py::test_the_same_component_twice_gets_distinct_prefixes`, `tests/python/test_lowering.py::test_the_ir_does_not_depend_on_the_order_of_the_model_inputs`; `tests/python/test_lowering.py::test_the_same_process_can_be_reused_in_two_models` | |
| SR-MOD-04 | done | `Flow` has a source and a destination; `tests/python/test_pairs.py::test_request_response_creates_two_paired_flows_in_opposite_directions` | |
| SR-MOD-04.1 | done | `Flow` has one source and one destination; `tests/python/test_lowering.py::test_web_shop_component_elements_are_namespaced` | |
| SR-MOD-04.2 | done | `Flow(pair=...)`, `pair_with`, `request_response(...)`, core checks in `src/validate.rs`; `tests/python/test_model.py::test_flow_pairing_is_symmetric`, `tests/integration/webshop.rs::a_flow_must_be_paired_back_and_not_with_itself`, `tests/python/test_pairs.py::test_request_response_creates_two_paired_flows_in_opposite_directions` | |
| SR-MOD-05 | done | `Boundary`; `tests/python/test_lowering.py::test_web_shop_boundaries_and_pairs` | |
| SR-MOD-05.1 | done | nested boundaries, cycle checks; `tests/python/test_lowering.py::test_nested_boundaries_give_the_innermost`, `tests/integration/webshop.rs::boundary_cycles_are_reported_once` | |
| SR-MOD-05.2 | done | `Flow.crosses_boundary`, `src/model.rs`; `tests/integration/rules.rs::a_flow_between_elements_outside_any_boundary_does_not_cross`; `tests/integration/webshop.rs::nested_boundaries_count_as_crossings` | |
| SR-MOD-06 | done | one `Asset` class with optional levels and typed subclasses, `assets=` on every element and `Model(assets=)`, `Element.assets` and `Element.affected_assets`; `tests/python/test_assets.py::test_model_assets_are_part_of_the_model_and_an_assumption_can_name_them`, `tests/python/test_assets.py::test_a_subclass_takes_typed_properties_after_the_id_and_the_name`, `tests/integration/assets.rs::element_affected_assets_holds_carried_stored_and_named_assets` | |
| SR-MOD-07 | done | `Asset`, `Flow.data`, `DataStore.data`; `tests/python/test_lowering.py::test_data_stores_list_the_assets_they_store`; `tests/python/test_assets.py::test_flow_assets_holds_the_named_assets_and_affected_assets_also_the_carried` | |
| SR-MOD-08 | done | `Component` with ports; `tests/python/test_lowering.py::test_nested_components_get_nested_prefixes`, `tests/integration/webshop.rs::components_are_validated`; `tests/python/test_lowering.py::test_the_same_component_twice_gets_distinct_prefixes` | |
| SR-MOD-09 | done | `Element[PropsT]`, type chains in the IR; `tests/integration/rules.rs::a_rule_matches_subtypes_of_its_target_but_not_parents`; `tests/python/test_model.py::test_a_generic_type_has_the_properties_of_its_schema` | |
| SR-MOD-10 | done | `Assumption`, `AssumptionStatus`; `tests/python/test_assumptions.py::test_an_assumption_is_lowered_with_its_related_ids_split_by_kind`, `tests/python/test_assumptions.py::test_every_status_is_lowered_and_the_list_is_sorted_by_id`, `tests/python/test_assets.py::test_model_assets_are_part_of_the_model_and_an_assumption_can_name_them` | |
| SR-MOD-11 | done | `Control` with `kinds` and `evidence`, `controls=[...]`, `Component(controls=[...])`; `tests/python/test_lowering.py::test_controls_are_lowered_by_id_and_attached_by_id`, `tests/python/test_control_kinds.py::test_kinds_are_enum_values_sorted_and_without_repeats`, `tests/python/test_ownership.py::test_an_owning_component_prefixes_its_controls_and_assets` | |

## Properties (PROP)

| ID | Status | Evidence | Gap |
|----|--------|----------|-----|
| SR-PROP-01 | done | `Prop[T]` descriptors, `Props` with `dataclass_transform`; `tests/python/test_typing.py::check_misuse_is_rejected` (pyright), `tests/python/test_props.py::test_an_undeclared_property_is_not_set` | |
| SR-PROP-02 | done | `Props` subclasses, `element_schema`; `tests/python/test_props.py::test_inherited_property_keeps_its_defining_schema`; `tests/python/test_model.py::test_a_generic_type_has_the_properties_of_its_schema`, `tests/python/test_assets.py::test_a_subclass_takes_typed_properties_after_the_id_and_the_name` | |
| SR-PROP-03 | done | `prop(default=..., required=...)`, `src/schema.rs`; `tests/python/test_lowering.py::test_schema_ir_describes_types_defaults_and_required` | |
| SR-PROP-03.1 | done | defaults; `tests/python/test_props.py::test_default_applies_until_overridden`, `tests/integration/rules.rs::a_default_is_used_and_a_set_value_wins_over_it` | |
| SR-PROP-03.2 | done | lint `missing-required-property`; `tests/python/test_lints.py::test_a_missing_required_property_is_denied_by_default` | |
| SR-PROP-04 | done | value checks in lowering (`python/threatweaver/_lower/schemas.py`) and `src/validate.rs`; `tests/integration/webshop.rs::property_values_are_checked_against_the_schema` | |

## Identifiers (ID)

| ID | Status | Evidence | Gap |
|----|--------|----------|-----|
| SR-ID-01 | done | duplicate checks in `python/threatweaver/_lower/collect.py`, `src/ids.rs`; `tests/integration/webshop.rs::duplicate_ids_are_reported_per_kind`, `tests/integration/webshop.rs::id_syntax_is_checked` | |
| SR-ID-02 | done | component prefixes for elements, and for the controls and assets a component owns; `tests/python/test_lowering.py::test_the_same_component_twice_gets_distinct_prefixes`, `tests/python/test_ownership.py::test_without_ownership_the_second_instance_has_duplicate_ids`, `tests/python/test_ownership.py::test_an_owning_component_prefixes_its_controls_and_assets`, `tests/integration/ownership.rs::an_owned_control_has_the_path_of_its_component_in_front` | |
| SR-ID-03 | done | `src/ids.rs` `threat_id`; `tests/python/test_assessment.py::test_threat_takes_a_rule_and_an_element_or_an_id` | |
| SR-ID-03.1 | done | `<rule-id>@<element-id>`; `tests/python/test_analysis.py::test_a_threat_has_its_rule_data` | |
| SR-ID-03.2 | done | `tests/python/test_analysis.py::test_the_analysis_is_deterministic`, `tests/integration/webshop.rs::the_same_input_gives_the_same_json_every_time` | |
| SR-ID-03.3 | done | the ID depends on the rule ID and the element ID only (`src/ids.rs`); `tests/python/test_acceptance.py::test_t1_revising_the_wording_of_a_rule_keeps_ids_and_entries`, `tests/python/test_acceptance.py::test_t1_revising_the_condition_keeps_ids_and_entries_of_what_still_matches`, `tests/python/test_acceptance.py::test_t1_adding_removing_and_reordering_elements_keeps_ids_and_entries` | |
| SR-ID-03.4 | done | orphans with suggestions in `src/assessment.rs`; `tests/integration/webshop.rs::renaming_an_element_changes_its_threat_ids`, `tests/python/test_assessment.py::test_a_renamed_element_orphans_the_entry_and_suggests_the_new_id`; `tests/python/test_assessment.py::test_renaming_a_rule_creates_a_new_threat_and_orphans_the_old_entry`, `tests/python/test_assessment.py::test_only_the_object_reference_follows_an_element_rename` | |
| SR-ID-04 | done | `ManualThreat`; `tests/python/test_manual_threats.py::test_a_manual_threat_is_a_threat_of_the_analysis`, `tests/python/test_manual_threats.py::test_an_entry_names_a_manual_threat_by_object` | |

## Threat generation (GEN)

| ID | Status | Evidence | Gap |
|----|--------|----------|-----|
| SR-GEN-01 | done | `Rule.target`, `Rule.when`, `src/engine.rs`; `tests/integration/rules.rs::a_rule_matches_subtypes_of_its_target_but_not_parents`, `tests/integration/rules.rs::a_bare_boolean_property_and_its_negation` | |
| SR-GEN-02 | done | `Expr` operators; `tests/python/test_analysis.py::test_every_operator_of_the_rule_language_reaches_the_core`; `Flow.pair.where(...)`, `Flow.pair.is_set()` and `of_type(...)`: `tests/integration/pairs.rs::where_evaluates_the_predicate_on_the_counterpart`, `tests/integration/assets.rs::of_type_keeps_the_assets_of_the_class_and_skips_the_others`; `tests/python/test_pairs.py::test_the_is_set_guard_leaves_only_the_decided_threat` | |
| SR-GEN-03 | done | `Rule.id`, `src/ids.rs`; `tests/integration/webshop.rs::id_syntax_is_checked`; `tests/python/test_acceptance.py::test_t1_revising_the_wording_of_a_rule_keeps_ids_and_entries` | |
| SR-GEN-04 | done | `Threat.affected_assets` (carried, stored and named assets); `tests/integration/webshop.rs::threats_carry_their_rule_data_and_affected_assets`, `tests/integration/assets.rs::the_threat_lists_carried_stored_and_named_assets_once_and_sorted` | |
| SR-GEN-05 | done | `python/threatweaver/profiles/generic.py` (15 rules, STRIDE per element), `Profile.derive` to extend or replace; `tests/python/test_generic_profile.py::test_the_generic_profile_has_the_15_rules_in_order`, `tests/python/test_generic_profile.py::test_the_web_shop_has_the_13_expected_threats`, `tests/python/test_generic_profile.py::test_flow_tampering_depends_on_message_authentication_and_a_crossing`, `tests/python/test_profiles.py::test_replace_puts_the_new_rule_in_the_place_of_the_old_one`; `tests/python/test_profiles.py::test_derive_adds_rules_after_those_of_the_parent` | |
| SR-GEN-06 | done | `Rule`, `ManualThreat`, `Profile.derive`; `tests/python/test_manual_threats.py::test_manual_threats_work_without_a_profile`; `tests/python/test_analysis.py::test_a_rule_on_a_flow_with_data_and_a_boundary_free_model` | |
| SR-GEN-07 | done | controls never hide threats; `Threat.controls` and `Threat.relevant_controls`; `tests/python/test_control_kinds.py::test_the_relevant_controls_of_a_rule_with_a_category`, `tests/integration/control_kinds.rs::a_control_is_relevant_if_one_of_its_kinds_is_addressed` | |
| SR-GEN-07.1 | done | Controls do not suppress threats; `tests/integration/assessment.rs::without_an_assessment_everything_is_identified`, `tests/integration/assessment.rs::a_control_may_come_from_another_element` | |
| SR-GEN-07.2 | done | control states planned/implemented; `tests/integration/assessment.rs::an_unverified_mitigation_makes_the_control_planned`; `tests/integration/assessment.rs::the_mitigation_has_a_computed_residual_and_keeps_its_verification` | |

## Assessment (ASM)

| ID | Status | Evidence | Gap |
|----|--------|----------|-----|
| SR-ASM-01 | done | `Assessment`, `src/assessment.rs` `merge`; `tests/integration/assessment.rs::the_example_gives_the_expected_statuses_and_order` | |
| SR-ASM-01.1 | done | `Assessment`, `Entry`; `tests/python/test_assessment.py::test_methods_record_and_return_the_entry` | |
| SR-ASM-01.2 | done | `analyze(model, assessment)`; `tests/python/test_assessment.py::test_an_assessment_of_another_model` | |
| SR-ASM-01.3 | done | `tests/python/webshop.py` has both; `tests/python/test_assessment.py::test_the_example_has_the_expected_statuses_and_no_elimination` | |
| SR-ASM-02 | done | `Entry.rate`, `Entry.treat`; `tests/python/test_assessment.py::test_the_views_of_the_mitigated_threat` | |
| SR-ASM-03 | done | `Triage`; `tests/python/test_assessment.py::test_triage_records_its_kind_and_target` | |
| SR-ASM-03.1 | done | `Entry.not_applicable`; `tests/integration/assessment.rs::the_triage_and_the_rating_are_in_the_result`, `tests/integration/assessment_problems.rs::empty_text_is_a_problem` | |
| SR-ASM-03.2 | done | `Entry.duplicate_of`; `tests/python/test_assessment.py::test_a_duplicate_of_the_right_target_is_triaged`; `tests/integration/assessment.rs::a_duplicate_of_the_right_target_is_triaged` | |
| SR-ASM-04 | done | `Entry.treat`; `tests/python/test_assessment.py::test_treatments_have_a_kind_and_keyword_fields` | |
| SR-ASM-04.1 | done | `Accept`, `Mitigate`, `Transfer`, `Eliminate`; `tests/python/test_assessment.py::test_treatment_views_keep_their_rationale_and_references` (all four), `tests/integration/assessment.rs::a_transfer_without_a_residual_keeps_the_rating` | |
| SR-ASM-04.2 | done | required rationale; `tests/integration/assessment_problems.rs::empty_text_is_a_problem` | |
| SR-ASM-05 | done | residuals, `src/rating.rs`; `tests/integration/assessment.rs::the_mitigation_has_a_computed_residual_and_keeps_its_verification`, `tests/integration/rating_schemes.rs::an_elimination_with_a_residual_is_computed_like_any_other`, `tests/integration/assessment.rs::a_transfer_without_a_residual_keeps_the_rating` (also with one), `tests/integration/rating_schemes.rs::a_matrix_gives_the_level_and_the_residual_changes_one_factor` | |
| SR-ASM-06 | done | eliminations; `tests/integration/assessment.rs::an_elimination_survives_its_threat_and_other_entries_do_not`, `tests/python/test_report.py::test_the_assessment_branches_of_the_default_template` | |
| SR-ASM-07 | done | `Mitigate(controls=...)`; `tests/integration/assessment.rs::one_verified_mitigation_is_enough_to_implement_a_control` | |
| SR-ASM-08 | done | `assumptions=` on all treatments; `tests/python/test_assumptions.py::test_every_treatment_kind_flags_a_threat_that_relies_on_an_invalid_one` | |
| SR-ASM-08.1 | done | `TreatmentView.assumptions`; `tests/integration/assumptions.rs::the_treatment_lists_the_assumptions_it_relies_on` | |
| SR-ASM-08.2 | done | flag and lint; `tests/python/test_assumptions.py::test_an_eliminated_threat_carries_the_flag` | |
| SR-ASM-09 | done | derived status; `tests/integration/assessment.rs::the_status_follows_the_entry_when_the_threat_is_generated` | |
| SR-ASM-11 | done | `Analysis.orphans`; `tests/integration/assessment.rs::a_renamed_element_orphans_its_entry_with_a_suggestion` | |
| SR-ASM-11.1 | done | `tests/integration/assessment.rs::a_duplicate_of_a_misspelled_target_is_orphaned_and_the_threat_stays_identified` | |
| SR-ASM-12 | done | `references` on treatments, `evidence` on assumptions; `tests/python/test_assessment.py::test_treatment_views_keep_their_rationale_and_references`; `tests/python/test_assumptions.py::test_the_assumption_view_of_each_status` | |
| SR-ASM-13 | done | `Verification`; `tests/python/test_assessment.py::test_the_views_of_the_mitigated_threat`, `tests/integration/assessment_problems.rs::verification_needs_evidence_and_a_valid_date` | |

## Rating (RAT)

| ID | Status | Evidence | Gap |
|----|--------|----------|-----|
| SR-RAT-01 | done | `RatingScheme[R, X]` in `python/threatweaver/rating/__init__.py`, `Profile(rating_scheme=...)`, `Model(rating_scheme=...)`; `tests/python/test_rating.py::test_a_model_rates_with_its_own_scheme_first`, `tests/python/test_rating_schemes.py::test_a_matrix_with_its_own_levels`, `tests/python/test_rating_schemes.py::test_a_custom_scheme_has_a_level_and_a_value` | |
| SR-RAT-02 | done | `RatingView.level`, risk counts in the report; `tests/python/test_rating_schemes.py::test_the_report_statistics_count_the_levels_of_the_scheme`, `tests/python/test_cvss.py::test_score_level_and_vector_are_in_the_views`; `src/report/data.rs::the_statistics_count_by_status_and_risk`, `src/report/data.rs::report_data_preserves_schema_ids_scale_ids_and_weights`, `tests/python/test_rating_schemes.py::test_the_report_shows_a_directly_rated_level_with_a_computed_value` | |
| SR-RAT-02.1 | done | ordered levels by weight; `tests/python/test_rating.py::test_risk_level_weights_order_the_levels`, `tests/python/test_rating_schemes.py::test_a_matrix_with_its_own_levels` | |
| SR-RAT-02.2 | done | `matrix(...)`, `MatrixRating`; `tests/integration/rating_schemes.rs::a_matrix_gives_the_level_and_the_residual_changes_one_factor`, `tests/python/test_rating_schemes.py::test_a_matrix_with_its_own_levels` | |
| SR-RAT-02.3 | done | risk `value` as decimal string and `Decimal`; `tests/integration/rating_schemes.rs::a_custom_scheme_gives_a_level_and_a_risk_value`, `tests/python/test_rating_schemes.py::test_a_custom_scheme_has_a_level_and_a_value`, `tests/python/test_rating_schemes.py::test_the_report_of_a_custom_scheme_shows_values`, `tests/python/test_cvss.py::test_score_level_and_vector_are_in_the_views` | |
| SR-RAT-03 | done | `SimpleRating`, `rating.simple`; `tests/python/test_rating.py::test_the_simple_scheme_describes_itself`; `tests/python/test_assessment.py::test_an_accepted_risk_is_treated_with_the_rating_as_residual` | |
| SR-RAT-04 | done | `matrix(...)`; `tests/integration/rating_schemes.rs::the_rows_of_a_matrix_are_checked`, `tests/integration/rating_schemes.rs::the_report_data_of_a_matrix_has_the_table_lowest_first`, `tests/python/test_rating_schemes.py::test_a_matrix_with_its_own_levels`, `tests/python/test_rating_schemes.py::test_the_report_shows_the_matrix_and_the_marked_changes` | |
| SR-RAT-05 | after v1 | | Roadmap: ISO/SAE 21434 profile. |
| SR-RAT-06 | after v1 | | Roadmap: IEC 62443 profile. |
| SR-RAT-07 | done | SR-RAT-07.1 and SR-RAT-07.2; `tests/integration/cvss_modules.rs::the_crate_parses_every_value_of_the_table`, `tests/integration/cvss_modules.rs::published_examples_of_first` | Base metrics only (SR-RAT-07.3 is after v1). |
| SR-RAT-07.1 | done | `python/threatweaver/rating/cvss31.py`, core table `src/rating/cvss.rs`; `tests/python/test_cvss.py::test_score_level_and_vector_are_in_the_views`, `tests/python/test_cvss.py::test_a_vector_gives_the_typed_rating`, `tests/python/test_cvss.py::test_a_v31_vector_takes_any_order_but_only_its_own_version` | Base metrics. |
| SR-RAT-07.2 | done | `python/threatweaver/rating/cvss40.py`, core table `src/rating/cvss.rs`; `tests/python/test_cvss.py::test_score_level_and_vector_are_in_the_views`, `tests/python/test_cvss.py::test_a_vector_gives_the_typed_rating`, `tests/python/test_cvss.py::test_a_cvss31_residual_in_a_v40_model_is_a_lowering_problem`, `tests/python/test_cvss.py::test_a_residual_with_the_same_level_and_a_higher_score_is_above_the_rating`, `tests/python/test_cvss.py::test_the_crate_rounding_difference_is_documented_by_the_value` | Base metrics; the crate rounds 522 of 104,976 vectors 0.1 above FIRST's web calculator (ADR-0028). |
| SR-RAT-07.3 | after v1 | | The other metric groups of both versions; planned in the roadmap. |
| SR-RAT-08 | done | `composed_scheme(...)` and the vocabulary; `tests/integration/rating_schemes.rs::a_custom_scheme_gives_a_level_and_a_risk_value`, `tests/python/test_rating_schemes.py::test_a_custom_scheme_has_a_level_and_a_value`, `tests/python/test_rating_schemes.py::test_a_factor_that_nothing_uses_is_reported_by_the_core`, `tests/python/test_rating_schemes.py::test_broken_steps_are_reported_by_the_core`, `tests/python/test_rating_schemes.py::test_a_sum_that_could_overflow_is_reported_by_the_core`, `tests/python/test_rating_schemes.py::test_rating_and_residual_classes_are_checked` | |
| SR-RAT-09 | done | `Model(rating_scheme=...)`; `tests/python/test_rating.py::test_a_model_rates_with_its_own_scheme_first`, `tests/python/test_lints.py::test_a_profile_threshold_on_the_scale_of_a_replaced_scheme_is_reported`, `tests/python/test_lints.py::test_a_threshold_that_is_not_enabled_is_no_finding`, `tests/python/test_lints.py::test_a_threshold_of_the_wrong_scale_from_the_model_is_a_problem`, `tests/python/test_lints.py::test_a_threshold_on_the_scale_of_the_scheme_runs_the_lint`, `tests/python/test_lints.py::test_a_profile_threshold_that_does_not_fit_its_own_scheme_is_a_problem` | |
| SR-RAT-10 | done | residual recomputed from changed factors, `changed` marks; `tests/integration/rating_schemes.rs::a_matrix_gives_the_level_and_the_residual_changes_one_factor`, `tests/integration/rating_schemes.rs::the_threats_of_the_report_data_carry_values_and_changed_factors`, `tests/python/test_rating_schemes.py::test_the_report_shows_the_matrix_and_the_marked_changes` | |
| SR-RAT-11 | done | `Scale.because`, lint `factor-without-rationale`; `tests/python/test_rating.py::test_because_pairs_a_member_with_its_rationale`, `tests/python/test_assessment.py::test_the_views_of_the_mitigated_threat` (in the rating and in the residual) | |
| SR-RAT-12 | done | generic `Profile`, `Model`, `Assessment`; `tests/python/test_typing.py::check_the_scheme_picks_the_rating_class`, `tests/python/test_typing.py::check_a_cvss_rating_of_another_version_is_rejected`, `tests/python/test_typing.py::check_another_scheme_is_rejected`, `tests/python/test_typing.py::check_a_matrix_is_typed_by_its_scales`, `tests/python/test_typing.py::check_a_custom_scheme_is_typed_by_its_classes` (pyright) | Checked with pyright; mypy and pyrefly are best effort. |

## Profiles (PRF)

| ID | Status | Evidence | Gap |
|----|--------|----------|-----|
| SR-PRF-01 | done | optional profile; `tests/python/test_lowering.py::test_a_model_without_a_profile_has_no_rules` | |
| SR-PRF-02 | done | `Profile(rules, rating_scheme, lints, template)`; `tests/python/test_profile_template.py::test_the_template_of_the_profile_is_used`, `tests/python/test_profile_template.py::test_a_missing_template_of_the_profile_is_a_report_error`, `tests/python/test_profile_template.py::test_a_profile_template_changes_neither_the_ir_nor_a_report_of_a_call`; `tests/python/test_profiles.py::test_derive_of_a_derived_profile_keeps_everything` | Element types, property schemas and asset types stay package exports ([ADR-0013](../adr/0013-profiles-on-a-standard-agnostic-core.md)). |
| SR-PRF-03 | done | public `Profile`, `Profile.derive` (add, replace, remove, scheme, lints, template; ADR-0029); `tests/python/test_profiles.py::test_derive_adds_rules_after_those_of_the_parent`, `tests/python/test_profiles.py::test_remove_by_rule_and_by_id_give_the_same_rules`, `tests/python/test_profiles.py::test_derive_collects_every_problem_in_one_model_error`; `tests/python/test_lowering.py::test_a_wrong_rule_in_a_profile_is_a_problem`; `tests/python/test_profiles.py::test_replace_puts_the_new_rule_in_the_place_of_the_old_one` | |
| SR-PRF-04 | done | `Model(profile=...)` takes one profile; `tests/python/test_wrong_input.py::test_a_model_rejects_a_list_of_two_profiles` | |

## Lints (CHK)

| ID | Status | Evidence | Gap |
|----|--------|----------|-----|
| SR-CHK-01 | done | `src/lint.rs`, `Analysis.lints`; `tests/integration/lints.rs::every_lint_finds_what_it_is_for_and_names_the_ids` | |
| SR-CHK-02 | done | `LintConfig` layers; `tests/python/test_lints.py::test_the_layers_are_the_profile_then_the_model_then_the_call` | |
| SR-CHK-02.1 | done | `tests/python/test_lints.py::test_allow_runs_nothing` | |
| SR-CHK-02.2 | done | `LintLevel`; `tests/integration/lints.rs::every_level_can_be_set` | |
| SR-CHK-03 | done | 17 lints, the same as the table in 8.8; `tests/integration/lints.rs::the_registry_has_stable_ids_and_the_documented_default_levels`. Beyond the six below, `paired-flows-not-opposite` (pairs): `tests/integration/lints.rs::a_pair_that_runs_in_opposite_directions_and_unpaired_flows_have_no_finding`, `tests/python/test_pairs.py::test_a_pair_that_runs_in_one_direction_is_a_finding`; `no-threat-sources`: `tests/python/test_lints.py::test_a_model_that_can_have_no_threats_has_a_finding`, `tests/python/test_lints.py::test_rules_that_match_nothing_are_no_finding`; `data-store-without-data`: `tests/python/test_lints.py::test_a_store_without_data_is_one_finding`, `tests/python/test_lints.py::test_a_store_needs_not_list_everything_its_flows_carry` | |
| SR-CHK-03.1 | done | `unassessed-threat`; `tests/integration/lints.rs::every_lint_finds_what_it_is_for_and_names_the_ids` | |
| SR-CHK-03.2 | done | `missing-required-property`; `tests/integration/lints.rs::every_lint_finds_what_it_is_for_and_names_the_ids` | |
| SR-CHK-03.3 | done | `orphaned-assessment`; `tests/integration/lints.rs::every_lint_finds_what_it_is_for_and_names_the_ids` | |
| SR-CHK-03.4 | done | `unvalidated-assumption`, `treatment-relies-on-invalid-assumption`; `tests/integration/lints.rs::every_lint_finds_what_it_is_for_and_names_the_ids`, `tests/integration/lints.rs::an_invalid_assumption_no_treatment_relies_on_is_not_reported` | Invalid assumptions are reported through treatments of current and eliminated threats (8.8). |
| SR-CHK-03.5 | done | `disconnected-element`; `tests/integration/lints.rs::every_lint_finds_what_it_is_for_and_names_the_ids` | |
| SR-CHK-03.6 | done | `flow-without-data`; `tests/integration/lints.rs::every_lint_finds_what_it_is_for_and_names_the_ids` | |
| SR-CHK-04 | done | `LintError`; `tests/python/test_lints.py::test_deny_raises_with_all_findings_and_the_analysis` | |

## Reporting (RPT)

| ID | Status | Evidence | Gap |
|----|--------|----------|-----|
| SR-RPT-01 | done | `Analysis.report`, `src/report/`; `tests/python/test_report.py::test_the_web_shop_report_is_a_pdf` | |
| SR-RPT-02 | done | `src/report/dot.rs`, `resources/packages/threatweaver-default-report-1.0.0/blocks/diagram.typ`; `tests/python/test_report.py::test_the_diagram_text_is_in_the_pdf`; `src/report/dot.rs::the_webshop`, `src/report/dot.rs::boundaries_nest_and_unbounded_elements_stay_at_the_top`, `src/report/tests.rs::above_the_limit_the_report_has_a_notice_and_no_diagram` | Above 100 elements or 200 flows there is a notice instead of the diagram, as specified (8.9); hierarchical diagrams are planned after v1. |
| SR-RPT-03 | done | sections `threats`, `details`, `eliminated`; `src/report/tests.rs::the_web_shop_report_is_a_pdf_with_every_section` | |
| SR-RPT-03.1 | done | `tests/python/test_v1_examples.py::test_the_locker_shop_reports`, `src/report/tests/blocks.rs::the_threats_by_element_name_every_element_with_threats_once` | |
| SR-RPT-03.2 | done | `src/report/data.rs::threats_carry_their_assessment_and_element`, `tests/python/test_rating_schemes.py::test_the_report_shows_the_matrix_and_the_marked_changes`, `tests/python/test_cvss.py::test_the_report_names_first_and_shows_score_and_vector`, `src/report/tests/blocks.rs::an_eliminated_threat_has_the_details_of_its_entry` | |
| SR-RPT-03.3 | done | `tests/python/test_report.py::test_the_assessment_branches_of_the_default_template`, `tests/python/test_report.py::test_the_report_lists_the_assumptions_and_what_relies_on_them`; relevant controls, affected assets and pairs: `tests/python/test_report.py::test_relevant_controls_come_before_the_others`, `tests/python/test_report.py::test_a_named_asset_is_an_affected_asset_of_the_threat`, `tests/python/test_report.py::test_the_flows_of_a_pair_follow_each_other_and_name_the_counterpart`, the golden texts in `tests/data/report/` | |
| SR-RPT-04 | done | `resources/packages/threatweaver-default-report-1.0.0/blocks/status.typ`; `tests/python/test_report.py::test_the_status_section_counts_complete_closed_and_open_threats`, `tests/python/test_v1_examples.py::test_the_locker_shop_reports` (the "Treated, not verified" and "Verified" rows); progress bar, bars and heat maps in `resources/packages/threatweaver-default-report-1.0.0/charts.typ`: `src/report/tests.rs::the_heat_maps_count_the_threats_per_cell_before_and_after_treatment`, `src/report/tests.rs::bars_are_as_long_as_their_part_of_all_threats` | |
| SR-RPT-05 | done | `template=`, `fonts=`, `language=`; `tests/python/test_report.py::test_a_custom_template`, `src/report/tests.rs::extra_fonts_are_loaded_and_unusable_ones_are_reported`, `tests/python/test_report.py::test_the_pdf_is_tagged_and_has_a_language` | |
| SR-RPT-05.1 | done | custom template directory in `src/report/world.rs`; `tests/python/test_report.py::test_a_custom_template`; a block for each part of the report in `blocks/`: `src/report/tests/blocks.rs::a_block_alone_has_no_other_heading_and_no_page_break`, `src/report/tests/blocks.rs::the_details_show_the_threats_the_filter_selects` | |
| SR-RPT-05.2 | done | `resources/templates/default`, the default report package with sections built from blocks; `examples/templates/status-report`: `tests/python/test_v1_examples.py::test_the_status_report_template_with_the_assessment`; `docs/site/guide/template.md`: `tests/python/test_guide.py::test_the_guide_reports`; `src/report/tests.rs::the_web_shop_report_is_a_pdf_with_every_section` | |
| SR-RPT-07 | after v1 | | Roadmap: structured result export. |
| SR-RPT-08 | done | PDF/UA-1; `src/report/tests.rs::the_default_template_conforms_to_pdf_ua`, `tests/python/test_report.py::test_the_pdf_is_tagged_and_has_a_language`; no meaning by color alone: `src/report/tests.rs::the_diagram_shows_the_highest_level_in_color_and_as_text`, `src/report/tests.rs::the_ramp_gets_darker_with_every_level_and_text_on_it_is_readable`, `tests/python/test_report.py::test_the_progress_bar_has_a_text_alternative_with_the_numbers`; `tests/python/test_report.py::test_only_the_section_says_that_tables_follow_the_diagram`, `tests/python/test_report.py::test_the_web_shop_report_is_a_pdf` | Typst's own checker only; no external validator. |

## Usage (USE)

| ID | Status | Evidence | Gap |
|----|--------|----------|-----|
| SR-USE-01 | done | `analyze`, `LintError`, `Analysis.report`; `tests/python/test_v1_examples.py::test_an_example_runs_as_a_script` | |
| SR-USE-02 | done | `just docs` builds the documentation site with the reference of the Python API and, for contributors, the internal API; `tests/python/test_check_reference.py::test_a_missing_name_is_reported`, `tests/python/test_rust_docs.py::test_what_rustdoc_reports_is_a_problem` | |
| SR-USE-02.1 | done | `docs/site/reference/`; `just docs` checks that it has every public name and member except the intentionally hidden members and constructors (`scripts/check_reference.py`), `tests/python/test_check_reference.py::test_a_missing_name_is_reported`, `tests/python/test_docstrings.py::test_an_example_in_a_docstring_gives_its_output`; template blocks in `docs/site/guide/template.md`, `tests/python/test_guide.py::test_the_guide_names_every_block` | |
| SR-USE-02.2 | done | `docs/site/internal/`; `just docs` runs `cargo doc` and checks that types and functions reachable from outside the crate have documentation and links from internal API pages into rustdoc resolve (`scripts/rust_docs.py`), `tests/python/test_rust_docs.py::test_what_rustdoc_reports_is_a_problem`, `tests/python/test_rust_docs.py::test_a_link_that_leads_nowhere_is_reported`; internal Python modules: `tests/python/test_check_reference.py::test_an_internal_module_without_a_page_is_reported` | Private items, `pub` items of private modules, fields and variants aren't checked. They have documentation where the name doesn't say enough. |
| SR-USE-03 | done | `docs/site/guide/`, `examples/quickstart.py`; `tests/python/test_guide.py::test_quickstart_matches_the_guide`, `tests/python/test_guide.py::test_ci_rejects_the_untreated_risk`, `tests/python/test_guide.py::test_the_guide_reports`, `tests/python/test_guide.py::test_extensions_build_on_the_locker`, `tests/python/test_guide.py::test_element_types_of_a_module`, `tests/python/test_guide.py::test_surprising_results` | |

## Performance (PERF)

| ID | Status | Evidence | Gap |
|----|--------|----------|-----|
| SR-PERF-01 | done | Parallel evaluation with the GIL released (`src/engine.rs`, `src/bindings.rs`). The tests check the workload and measurement tools; `tests/python/test_benchmark_workload.py::test_analysis`, `tests/python/test_benchmarks.py::test_counts`, `tests/python/test_benchmarks.py::test_processes`, `tests/python/test_benchmarks.py::test_summary` | Timing is manual (`just bench analyze`). The median was 0.327 s for 1.0.0-rc.1 (`2dc4826f`), within the [target](../design/10_quality_requirements.md#measuring-p1) of 0.5 s. |

## Distribution and licensing (DIST)

| ID | Status | Evidence | Gap |
|----|--------|----------|-----|
| SR-DIST-01 | done | abi3 wheels, `.github/workflows/wheels.yaml`, `.github/workflows/release.yaml`; 0.1.0-rc.1 published on PyPI and GitHub. Wheel isolation (`scripts/test_wheel.py`); `tests/python/test_scripts.py::test_a_package_from_outside_the_test_environment_is_refused`, `tests/python/test_scripts.py::test_offline_is_refused_next_to_a_tool_users_dont_need` | Installation from PyPI with `pip install --pre threatweaverlib` is checked by hand (O1). |
| SR-DIST-02 | done | `requires-python >=3.12`, tests on 3.12 and 3.15; `tests/python/test_check_dist.py::test_the_wheel_must_be_cp312_abi3`, `tests/python/test_check_dist.py::test_wheel_metadata_is_checked` | |
| SR-DIST-03 | done | bundled fonts and diagraph (`src/report/world.rs`); wheel tests in a bare Alpine image; `tests/python/test_scripts.py::test_offline_is_refused_next_to_a_tool_users_dont_need`, `tests/python/test_report.py::test_the_diagram_text_is_in_the_pdf` | |
| SR-DIST-04 | done | Reports work without network access; `just test-wheel-container` runs the whole suite, reports included, in containers without network (`scripts/test_wheel.py` with `--offline`); `tests/python/test_workflows.py::test_the_container_tests_run_without_network`, `tests/python/test_scripts.py::test_offline_is_refused_with_a_network`; `tests/python/test_report.py::test_the_diagram_text_is_in_the_pdf` | |
| SR-DIST-06 | done | Apache-2.0, `just audit`, notices, license files checked in wheel and sdist; `tests/python/test_check_dist.py::test_wheel_metadata_is_checked`, `tests/python/test_check_dist.py::test_a_license_text_must_be_the_one_of_the_repository`, `tests/python/test_check_dist.py::test_a_stale_top_level_license_file_in_the_sdist_is_reported` | |
| SR-DIST-07 | done | the six wheels are built and tested on GitHub; published with 0.1.0-rc.1 on PyPI as `threatweaverlib` and on GitHub; `tests/python/test_check_dist.py::test_a_complete_release_has_all_eight_wheels_and_one_sdist`, `tests/python/test_workflows.py::test_the_wheel_matrix_is_the_one_the_checker_expects` | |
| SR-DIST-08 | done | Windows arm64 wheel built, tested and published with 0.1.0-rc.1; `tests/python/test_check_dist.py::test_a_complete_release_has_all_eight_wheels_and_one_sdist` | |
| SR-DIST-09 | done | macOS x86_64 wheel built, tested and published with 0.1.0-rc.1; `tests/python/test_check_dist.py::test_a_complete_release_has_all_eight_wheels_and_one_sdist` | |
| SR-DIST-10 | done | sdist built, a wheel built from it and tested; published with 0.1.0-rc.1 (`.github/workflows/wheels.yaml` tests the wheel built from the sdist); `tests/python/test_check_dist.py::test_a_complete_release_has_all_eight_wheels_and_one_sdist` | |

## Quality scenarios

The scenarios of [chapter 10](../design/10_quality_requirements.md).

| ID | Status | Evidence | Gap |
|----|--------|----------|-----|
| U1 | done | `tests/python/test_typing.py::check_misuse_is_rejected`, `tests/python/test_lowering.py::test_values_of_the_wrong_type_are_reported`, `tests/python/test_lowering.py::test_misspelled_properties_are_problems_that_name_the_element`, `tests/python/test_assets.py::test_a_property_the_class_does_not_have_is_a_problem` | |
| U2 | done | `tests/python/test_lowering.py::test_the_same_component_twice_gets_distinct_prefixes` | |
| U3 | done | `tests/python/test_acceptance.py::test_u3_three_duplicate_ids_and_a_dangling_reference_in_one_run`, `tests/integration/webshop.rs::three_duplicate_ids_and_a_dangling_reference_are_reported_in_one_run`, `tests/integration/webshop.rs::problems_are_collected_not_stopped_at_the_first` | The front end and the core each collect their problems, but the core runs only if the front end finds none (8.10). |
| T1 | done | `tests/python/test_acceptance.py::test_t1_revising_the_wording_of_a_rule_keeps_ids_and_entries`, `tests/python/test_acceptance.py::test_t1_revising_the_condition_keeps_ids_and_entries_of_what_still_matches` | |
| T2 | done | `tests/integration/assessment.rs::a_renamed_element_orphans_its_entry_with_a_suggestion`, `tests/integration/assessment.rs::an_elimination_survives_its_threat_and_other_entries_do_not`; `tests/python/test_assessment.py::test_a_renamed_element_orphans_the_entry_and_suggests_the_new_id`, `tests/python/test_assessment.py::test_only_the_object_reference_follows_an_element_rename` | |
| E1 | done | `tests/python/test_acceptance.py::test_e1_a_key_store_is_a_data_store_with_properties_of_its_own`, `tests/integration/rules.rs::a_rule_matches_subtypes_of_its_target_but_not_parents` | |
| E2 | done | `tests/python/test_rating_schemes.py::test_the_report_shows_the_matrix_and_the_marked_changes`, `tests/python/test_rating_schemes.py::test_a_custom_template_reads_the_matrix`; `tests/python/test_report.py::test_a_custom_template` | |
| A1 | done | `tests/python/test_rating_schemes.py::test_the_report_shows_the_matrix_and_the_marked_changes`, `tests/python/test_v1_examples.py::test_the_locker_shop_reports` (the original and changed factors with their rationales, and the residual level) | |
| P1 | done | `just bench analyze`; `tests/python/test_benchmark_workload.py::test_analysis`, `tests/python/test_benchmarks.py::test_counts` | The median was 0.327 s for 1.0.0-rc.1 (`2dc4826f`). The target is 0.5 s ([Measuring P1](../design/10_quality_requirements.md#measuring-p1)). Checked by hand before each release, not in CI. |
| O1 | done | `just test-wheel-container` runs the whole suite, reports included, in containers without network (`scripts/test_wheel.py` with `--offline`), which refuses to run next to Rust, Graphviz or TeX; `tests/python/test_workflows.py::test_the_container_tests_run_without_network`, `tests/python/test_scripts.py::test_offline_is_refused_with_a_network`, `tests/python/test_scripts.py::test_offline_is_refused_next_to_a_tool_users_dont_need`; 0.1.0-rc.1 installed from PyPI into a fresh environment and run by hand | Shown on Linux only; the macOS and Windows runners have a network and build tools. |
