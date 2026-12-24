"""Profiles: `derive` and the template (chapter 8.7).

The tests use the three rules of `three_rules.py`, so they don't depend on the
rule set of the built-in profiles.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any, cast

import pytest

import three_rules
from helpers import (
    TWIN,
    analysis_problems,
    duplicate_id,
    lowering_problems,
    problems_of,
)
from threatweaver import (
    Assessment,
    ExternalEntity,
    Lint,
    LintConfig,
    LintLevel,
    Profile,
    RiskLevel,
    Rule,
    Scale,
    Stride,
    analyze,
)
from threatweaver._lower import lower
from threatweaver.model import Model
from threatweaver.profiles import KEEP, generic
from threatweaver.rating import cvss40, matrix
from threatweaver.rating import simple as simple_scheme
from three_rules import flow_tampering, spoofing, unencrypted_confidential_flow

AUDIT = Rule(
    id="SHOP.audit",
    category=Stride.REPUDIATION,
    target=ExternalEntity,
    title="{{ target.name }} is not audited",
)
OTHER_SPOOFING = Rule(
    id="STRIDE.S.external-entity",
    category=Stride.SPOOFING,
    target=ExternalEntity,
    title="{{ target.name }} is somebody else",
)


class AcmeLevel(Scale):
    LOW = 1
    HIGH = 2


class Likelihood(Scale):
    RARE = 1
    LIKELY = 2


class Impact(Scale):
    MINOR = 1
    MAJOR = 2


ACME = matrix(
    "acme.2x2",
    likelihood=Likelihood,
    impact=Impact,
    levels=AcmeLevel,
    cells={
        Likelihood.RARE: (AcmeLevel.LOW, AcmeLevel.LOW),
        Likelihood.LIKELY: (AcmeLevel.LOW, AcmeLevel.HIGH),
    },
)

WARN_FROM_HIGH = LintConfig(
    {Lint.UNTREATED_RISK_ABOVE: LintLevel.WARN},
    untreated_risk_above=RiskLevel.HIGH,
)


def parent() -> Profile[Any]:
    return Profile(
        "parent",
        rules=three_rules.RULES,
        rating_scheme=simple_scheme,
        lints=WARN_FROM_HIGH,
        template="templates/parent",
    )


def rule_ids(profile: Profile[Any]) -> list[str]:
    return [rule.id for rule in profile.rules]


# -- the rules -----------------------------------------------------------------


def test_the_rules_of_a_profile_cannot_be_changed() -> None:
    # A built-in profile is shared by all models of the process, so a change would
    # silently add or hide threats in the others.
    before = tuple(generic.profile.rules)
    rules: Any = generic.profile.rules
    with pytest.raises(AttributeError):
        rules.remove(generic.spoofing_process)
    with pytest.raises(AttributeError):
        rules.clear()
    profile: Any = generic.profile
    with pytest.raises(AttributeError):
        profile.rules += (AUDIT,)
    with pytest.raises(AttributeError):
        profile.rules = ()
    assert generic.profile.rules == before


def test_a_profile_takes_its_rules_from_any_iterable() -> None:
    items = [spoofing, AUDIT]
    given: list[Any] = [items, tuple(items), iter(items), dict.fromkeys(items)]
    for rules in given:
        assert Profile("p", rules=rules).rules == (spoofing, AUDIT)
    items.clear()
    assert Profile("p", rules=[*parent().rules, AUDIT]).rules == (
        *three_rules.RULES,
        AUDIT,
    )
    assert Profile("p").rules == ()


def test_a_copied_profile_has_the_same_number_of_rules() -> None:
    assert copy.copy(parent()).rules == parent().rules
    assert rule_ids(copy.deepcopy(parent())) == rule_ids(parent())


# -- add -----------------------------------------------------------------------


def test_derive_adds_rules_after_those_of_the_parent() -> None:
    base = parent()
    derived = base.derive("x", add=[AUDIT])
    assert derived.id == "x"
    assert derived.rules == (*base.rules, AUDIT)
    assert base.rules == tuple(three_rules.RULES)  # the parent is unchanged


def test_derive_is_the_only_way_to_add_rules() -> None:
    assert not hasattr(Profile, "extended")


def test_derive_keeps_scheme_lints_and_template() -> None:
    base = parent()
    derived = base.derive("x")
    assert derived.rules == base.rules
    assert derived.rules is not base.rules
    assert derived.rating_scheme is simple_scheme
    assert derived.lints == WARN_FROM_HIGH
    assert derived.template == Path("templates/parent")


# -- replace -------------------------------------------------------------------


def test_replace_puts_the_new_rule_in_the_place_of_the_old_one() -> None:
    derived = parent().derive("x", replace=[OTHER_SPOOFING])
    assert derived.rules == (
        OTHER_SPOOFING,
        flow_tampering,
        unencrypted_confidential_flow,
    )
    titles = [rule["title"] for rule in lower(_model(derived))["rules"]]
    assert "{{ target.name }} is somebody else" in titles
    assert "{{ target.name }} can be spoofed" not in titles


CUSTOMER = ExternalEntity("customer", "Customer")


def _model(profile: Profile[Any]) -> Model[Any]:
    return Model("m", "M", elements=[CUSTOMER], profile=profile)


def test_the_replaced_rule_object_is_not_in_the_derived_profile() -> None:
    derived = parent().derive("x", replace=[OTHER_SPOOFING])
    model = _model(derived)
    assessment = Assessment(model)
    assessment.threat(spoofing, CUSTOMER).not_applicable("No.")
    assert lowering_problems(model, assessment) == [
        "assessment entry 'STRIDE.S.external-entity@customer': "
        f"rule 'STRIDE.S.external-entity' is not in the profile 'x'{TWIN}"
    ]
    ok = Assessment(model)
    ok.threat(OTHER_SPOOFING, CUSTOMER).not_applicable("No.")
    lower(model, ok)


# -- remove --------------------------------------------------------------------


def test_remove_by_rule_and_by_id_give_the_same_rules() -> None:
    by_object = parent().derive("x", remove=[flow_tampering])
    by_id = parent().derive("x", remove=["STRIDE.T.flow-tampering"])
    assert by_object.rules == by_id.rules == (spoofing, unencrypted_confidential_flow)


def test_a_removed_rule_has_no_threats() -> None:
    derived = parent().derive("x", remove=[spoofing])
    analysis = analyze(_model(derived), raise_on_deny=False)
    assert analysis.threats == ()
    kept = analyze(_model(parent()), raise_on_deny=False)
    assert [threat.id for threat in kept.threats] == [
        "STRIDE.S.external-entity@customer"
    ]


# -- problems ------------------------------------------------------------------


def test_derive_collects_every_problem_in_one_model_error() -> None:
    base = parent()
    problems = problems_of(
        lambda: base.derive(
            "x",
            add=[spoofing, AUDIT, AUDIT, cast("Any", 1)],
            replace=[AUDIT, cast("Any", "STRIDE.S.external-entity")],
            remove=["NOPE", cast("Any", 2.5)],
        )
    )
    assert problems == [
        "profile 'x': remove: the profile 'parent' has no rule 'NOPE'",
        "profile 'x': remove: 2.5 is not a rule or a rule ID",
        "profile 'x': replace: the profile 'parent' has no rule 'SHOP.audit'",
        "profile 'x': replace: 'STRIDE.S.external-entity' is not a rule",
        "profile 'x': add: the profile 'parent' already has a rule "
        "'STRIDE.S.external-entity', use replace",
        "profile 'x': add: 1 is not a rule",
        "profile 'x': the rule ID 'SHOP.audit' is given twice",
    ]


def test_duplicate_ids_are_reported_in_the_order_they_are_first_repeated() -> None:
    def rule(rule_id: str) -> Rule[ExternalEntity]:
        return Rule(id=rule_id, target=ExternalEntity, title="t")

    problems = problems_of(
        lambda: parent().derive(
            "x", add=[rule("ZZ.one"), rule("AA.two"), rule("ZZ.one"), rule("AA.two")]
        )
    )
    assert problems == [
        "profile 'x': the rule ID 'ZZ.one' is given twice",
        "profile 'x': the rule ID 'AA.two' is given twice",
    ]


def test_a_rule_id_named_in_two_arguments_is_a_problem() -> None:
    base = parent()
    problems = problems_of(
        lambda: base.derive(
            "x", replace=[OTHER_SPOOFING], remove=["STRIDE.S.external-entity"]
        )
    )
    assert problems == [
        "profile 'x': the rule ID 'STRIDE.S.external-entity' is given twice"
    ]


def test_remove_by_a_rule_object_of_another_profile_is_a_problem() -> None:
    base = parent()
    problems = problems_of(lambda: base.derive("x", remove=[OTHER_SPOOFING]))
    assert problems == [
        "profile 'x': remove: the rule 'STRIDE.S.external-entity' is not the rule "
        "of that ID in the profile 'parent'"
    ]


def test_a_bare_string_is_one_rule_id() -> None:
    problems = problems_of(lambda: parent().derive("x", remove="NOPE"))
    assert problems == ["profile 'x': remove: the profile 'parent' has no rule 'NOPE'"]


# -- derive of a derived profile -----------------------------------------------


def test_derive_of_a_derived_profile_keeps_everything() -> None:
    first = parent().derive(
        "first",
        add=[AUDIT],
        rating_scheme=ACME,
        lints=LintConfig(
            {Lint.UNTREATED_RISK_ABOVE: LintLevel.WARN},
            untreated_risk_above=AcmeLevel.HIGH,
        ),
        template="other",
    )
    second = first.derive("second")
    assert second.rules == first.rules
    assert second.rating_scheme is ACME
    assert second.lints == first.lints
    assert second.template == Path("other")


# -- the scheme ----------------------------------------------------------------


def test_the_scheme_is_kept_by_default_and_replaced_or_reset_on_request() -> None:
    base = parent().derive("cvss", rating_scheme=cvss40.scheme)
    assert base.rating_scheme is cvss40.scheme
    assert base.derive("a").rating_scheme is cvss40.scheme
    assert base.derive("b", rating_scheme=KEEP).rating_scheme is cvss40.scheme
    assert base.derive("c", rating_scheme=ACME).rating_scheme is ACME
    assert base.derive("d", rating_scheme=None).rating_scheme is simple_scheme


# -- the threshold of a changed scale ------------------------------------------


def test_a_scheme_on_another_scale_drops_the_threshold_and_its_level() -> None:
    derived = parent().derive("x", rating_scheme=ACME)
    assert derived.lints == LintConfig()
    analysis = analyze(_model(derived), raise_on_deny=False)
    found = {finding.lint for finding in analysis.lints}
    assert Lint.UNTREATED_RISK_ABOVE not in found
    assert Lint.LINT_CONFIG_NOT_APPLICABLE not in found


def test_a_scheme_on_another_scale_keeps_the_other_levels_of_the_parent() -> None:
    base = Profile(
        "base",
        lints=LintConfig(
            {
                Lint.UNTREATED_RISK_ABOVE: LintLevel.WARN,
                Lint.UNASSESSED_THREAT: LintLevel.DENY,
            },
            untreated_risk_above=RiskLevel.HIGH,
        ),
    )
    derived = base.derive("x", rating_scheme=ACME)
    assert derived.lints == LintConfig({"unassessed-threat": LintLevel.DENY})


def test_a_threshold_on_the_new_scale_turns_the_lint_on_again() -> None:
    derived = parent().derive(
        "x",
        rating_scheme=ACME,
        lints=LintConfig(
            {Lint.UNTREATED_RISK_ABOVE: LintLevel.WARN},
            untreated_risk_above=AcmeLevel.HIGH,
        ),
    )
    assert derived.lints.untreated_risk_above is AcmeLevel.HIGH
    analysis = analyze(_model(derived), raise_on_deny=False)
    assert Lint.LINT_CONFIG_NOT_APPLICABLE not in [f.lint for f in analysis.lints]


def test_a_level_without_a_threshold_on_the_new_scale_is_the_problem_of_8_8() -> None:
    derived = parent().derive(
        "x",
        rating_scheme=ACME,
        lints=LintConfig({Lint.UNTREATED_RISK_ABOVE: LintLevel.WARN}),
    )
    assert analysis_problems(_model(derived)) == [
        "lint 'untreated-risk-above' is enabled, but no risk level is configured"
    ]


def test_a_scheme_on_the_same_scale_keeps_threshold_and_level() -> None:
    derived = parent().derive("x", rating_scheme=cvss40.scheme)
    assert derived.lints == WARN_FROM_HIGH


# -- lints merge ---------------------------------------------------------------


def test_lints_are_merged_over_those_of_the_parent() -> None:
    base = Profile(
        "base",
        lints=LintConfig(
            {
                Lint.UNASSESSED_THREAT: LintLevel.DENY,
                Lint.ORPHANED_ASSESSMENT: LintLevel.WARN,
            },
            untreated_risk_above=RiskLevel.HIGH,
        ),
    )
    derived = base.derive(
        "x",
        lints=LintConfig(
            {
                Lint.ORPHANED_ASSESSMENT: LintLevel.ALLOW,
                Lint.UNVALIDATED_ASSUMPTION: LintLevel.DENY,
            }
        ),
    )
    assert derived.lints == LintConfig(
        {
            "unassessed-threat": LintLevel.DENY,
            "orphaned-assessment": LintLevel.ALLOW,
            "unvalidated-assumption": LintLevel.DENY,
        },
        untreated_risk_above=RiskLevel.HIGH,
    )
    assert base.lints.levels[Lint.ORPHANED_ASSESSMENT] is LintLevel.WARN


def test_a_given_threshold_replaces_that_of_the_parent() -> None:
    derived = parent().derive(
        "x", lints=LintConfig(untreated_risk_above=RiskLevel.CRITICAL)
    )
    assert derived.lints.untreated_risk_above is RiskLevel.CRITICAL
    assert derived.lints.levels == {"untreated-risk-above": LintLevel.WARN}


# -- the template --------------------------------------------------------------


def test_a_profile_has_no_template_by_default() -> None:
    assert Profile("p").template is None


def test_the_template_is_kept_cleared_or_set() -> None:
    base = parent()
    assert base.derive("a").template == Path("templates/parent")
    assert base.derive("b", template=KEEP).template == Path("templates/parent")
    assert base.derive("c", template=None).template is None
    assert base.derive("d", template=Path("new")).template == Path("new")
    assert base.derive("e", template="new").template == Path("new")


def test_a_template_that_is_no_path_is_a_problem() -> None:
    assert problems_of(lambda: Profile("p", template=cast("Any", 3))) == [
        "profile 'p': the template 3 is not a path"
    ]
    assert problems_of(lambda: parent().derive("x", template=cast("Any", b"x"))) == [
        "profile 'x': the template b'x' is not a path"
    ]


class BytesPath:
    def __fspath__(self) -> bytes:
        return b"templates"

    def __repr__(self) -> str:
        return "BytesPath()"


def test_a_path_like_object_that_gives_bytes_is_no_path() -> None:
    assert problems_of(lambda: Profile("p", template=cast("Any", BytesPath()))) == [
        "profile 'p': the template BytesPath() is not a path"
    ]


# -- wrong and repeated arguments ----------------------------------------------


def test_a_wrong_scheme_is_reported_by_lowering_not_a_crash() -> None:
    derived = parent().derive("x", rating_scheme=cast("Any", "cvss"))
    assert lowering_problems(_model(derived)) == [
        "profile 'x': 'cvss' is not a rating scheme"
    ]


def test_a_repeated_unknown_id_is_reported_once() -> None:
    assert problems_of(lambda: parent().derive("x", remove=["NOPE", "NOPE"])) == [
        "profile 'x': remove: the profile 'parent' has no rule 'NOPE'",
        "profile 'x': the rule ID 'NOPE' is given twice",
    ]


def test_a_repeated_item_that_is_no_rule_is_reported_once() -> None:
    problems = problems_of(
        lambda: parent().derive(
            "x",
            add=[cast("Any", 1), cast("Any", 1)],
            replace=[cast("Any", "r"), cast("Any", "r")],
            remove=[cast("Any", 2.5), cast("Any", 2.5)],
        )
    )
    assert problems == [
        "profile 'x': remove: 2.5 is not a rule or a rule ID",
        "profile 'x': replace: 'r' is not a rule",
        "profile 'x': add: 1 is not a rule",
    ]


def test_an_empty_template_is_no_path() -> None:
    assert problems_of(lambda: Profile("p", template="")) == [
        "profile 'p': the template '' is not a path"
    ]
    assert problems_of(lambda: parent().derive("x", template="")) == [
        "profile 'x': the template '' is not a path"
    ]


def test_of_two_rules_with_one_id_in_the_parent_the_first_counts() -> None:
    # The parent is wrong (lowering reports the duplicate ID). `derive` looks a
    # rule up by ID in the first one and doesn't hide the second.
    broken = Profile("broken", rules=[spoofing, OTHER_SPOOFING])
    assert problems_of(lambda: broken.derive("x", remove=[OTHER_SPOOFING])) == [
        "profile 'x': remove: the rule 'STRIDE.S.external-entity' is not the rule "
        "of that ID in the profile 'broken'"
    ]
    assert broken.derive("y", remove=[spoofing]).rules == ()
    assert lowering_problems(_model(broken)) == [
        duplicate_id("rule", "STRIDE.S.external-entity")
    ]
