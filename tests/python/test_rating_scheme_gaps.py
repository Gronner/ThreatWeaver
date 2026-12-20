"""Review gap tests of the rating schemes that pass today: CVSS v3.1 residuals
that change Scope, and vector strings with empty parts, another version or
another metric group first.
"""

from __future__ import annotations

from decimal import Decimal

import pytest

from m0_web_shop import f_order
from test_cvss import V31, V40, model_of
from threatweaver import Assessment, Mitigate, ModelError, RiskLevel, analyze
from threatweaver.profiles import generic
from threatweaver.rating import cvss31, cvss40

SCOPE_UNCHANGED = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
SCOPE_CHANGED = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"


def residual_of(vector: str, residual: cvss31.Cvss31Residual) -> tuple[str, str]:
    model = model_of(V31)
    assessment = Assessment(model)
    assessment.threat(generic.flow_tampering, f_order).rate(
        cvss31.Cvss31Rating.from_vector(vector)
    ).treat(Mitigate("m", residual=residual))
    threat = next(
        threat
        for threat in analyze(model, assessment).threats
        if threat.rule_id == "STRIDE.T.flow-tampering"
    )
    assert threat.rating is not None
    assert threat.residual is not None
    return (
        f"{threat.rating.value} {threat.rating.level.name}",
        f"{threat.residual.value} {threat.residual.level.name}"
        f" {threat.residual.vector}",
    )


def test_a_residual_that_changes_scope_rescores_privileges_required() -> None:
    # Scope changes the weight of PR:L (0.62 to 0.68) and the impact formula.
    changed = cvss31.Cvss31Rating.residual(scope=cvss31.Scope.CHANGED)
    assert residual_of(SCOPE_UNCHANGED, changed) == (
        "8.8 HIGH",
        f"9.9 CRITICAL {SCOPE_CHANGED}",
    )
    unchanged = cvss31.Cvss31Rating.residual(scope=cvss31.Scope.UNCHANGED)
    assert residual_of(SCOPE_CHANGED, unchanged) == (
        "9.9 CRITICAL",
        f"8.8 HIGH {SCOPE_UNCHANGED}",
    )


def test_a_residual_value_is_a_decimal_with_one_place() -> None:
    model = model_of(V31)
    assessment = Assessment(model)
    assessment.threat(generic.flow_tampering, f_order).rate(
        cvss31.Cvss31Rating.from_vector(SCOPE_UNCHANGED)
    ).treat(
        Mitigate("m", residual=cvss31.Cvss31Rating.residual(scope=cvss31.Scope.CHANGED))
    )
    threat = next(
        threat
        for threat in analyze(model, assessment).threats
        if threat.rule_id == "STRIDE.T.flow-tampering"
    )
    assert threat.residual is not None
    assert threat.residual.value == Decimal("9.9")
    assert threat.residual.level is RiskLevel.CRITICAL


def problems(vector: str) -> list[str]:
    with pytest.raises(ModelError) as info:
        cvss40.Cvss40Rating.from_vector(vector)
    return info.value.problems


def test_empty_parts_of_a_vector_are_problems() -> None:
    assert problems(V40.vector + "/") == [
        "CVSS:4.0 vector: '' is not a metric:value pair"
    ]
    assert problems(V40.vector.replace("/AC", "//AC")) == [
        "CVSS:4.0 vector: '' is not a metric:value pair"
    ]


def test_a_vector_of_another_version_names_the_prefix() -> None:
    found = problems(V31.vector)
    assert found[0] == "CVSS:4.0 vector: expected the prefix 'CVSS:4.0', got 'CVSS:3.1'"
    assert "CVSS:4.0 vector: metric 'VI' is missing" in found


def test_another_metric_group_comes_after_the_base_metrics() -> None:
    assert problems(V40.vector.replace("CVSS:4.0/", "CVSS:4.0/E:X/")) == [
        "CVSS:4.0 vector: the metrics must come in the order AV, AC, AT, PR, UI, VC,"
        " VI, VA, SC, SI, SA"
    ]
    # After them, in the order of Table 23, it is accepted.
    accepted = cvss40.Cvss40Rating.from_vector(V40.vector + "/E:X/CR:X")
    assert accepted == cvss40.Cvss40Rating.from_vector(V40.vector)
