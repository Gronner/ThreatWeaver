"""Lints on manual threats: they are threats like any other."""

from __future__ import annotations

import pytest

from test_manual_threats import shop, supply_chain
from threatweaver import (
    Lint,
    LintConfig,
    LintError,
    LintLevel,
    ManualThreat,
    analyze,
)


def test_an_unassessed_manual_threat_is_a_lint_finding_naming_threat_and_element() -> (
    None
):
    plain = shop()
    plain.model.threats.append(supply_chain(plain))
    analysis = analyze(plain.model)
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
        analyze(plain.model, lints=config)
    assert "x@api" in {
        threat for finding in info.value.findings for threat in finding.threats
    }
