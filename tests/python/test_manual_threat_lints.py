"""Lints on manual threats: they are threats like any other."""

from __future__ import annotations

import pytest

from test_manual_threats import shop, supply_chain
from threatweaver import (
    Assessment,
    Lint,
    LintConfig,
    LintError,
    LintLevel,
    ManualThreat,
    Model,
    RiskLevel,
    SimpleRating,
    analyze,
)


def started(model: Model) -> Assessment:
    """An assessment with an entry for another threat. Without any entry, the lint
    only counts the threats."""
    assessment = Assessment(model)
    assessment.threat("STRIDE.S.external-entity@customer").not_applicable("Known.")
    return assessment


def test_an_unassessed_manual_threat_is_a_lint_finding_naming_threat_and_element() -> (
    None
):
    plain = shop()
    plain.model.threats.append(supply_chain(plain))
    analysis = analyze(plain.model, started(plain.model))
    (finding,) = (
        finding
        for finding in analysis.lints
        if finding.lint is Lint.UNASSESSED_THREAT
        and finding.threats == ("supply-chain@f-order",)
    )
    assert finding.elements == ("f-order",)
    assert finding.level is LintLevel.WARN
    assert "supply-chain@f-order" in finding.message


def test_an_unassessed_manual_threat_fails_the_analysis_at_level_deny() -> None:
    plain = shop()
    plain.model.threats.append(ManualThreat("x", "X", element=plain.api))
    config = LintConfig({Lint.UNASSESSED_THREAT: LintLevel.DENY})
    with pytest.raises(LintError) as info:
        analyze(plain.model, started(plain.model), lints=config)
    assert "x@api" in {
        threat for finding in info.value.findings for threat in finding.threats
    }


def test_a_rated_untreated_manual_threat_is_above_the_risk_threshold() -> None:
    plain = shop()
    threat = supply_chain(plain)
    plain.model.threats.append(threat)
    assessment = Assessment(plain.model)
    assessment.threat(threat).rate(SimpleRating(level=RiskLevel.HIGH))
    analysis = analyze(
        plain.model,
        assessment,
        lints=LintConfig(
            {Lint.UNTREATED_RISK_ABOVE: LintLevel.WARN},
            untreated_risk_above=RiskLevel.MEDIUM,
        ),
    )
    (finding,) = (
        finding
        for finding in analysis.lints
        if finding.lint is Lint.UNTREATED_RISK_ABOVE
    )
    assert finding.threats == ("supply-chain@f-order",)
    assert finding.elements == ("f-order",)
