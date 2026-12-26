"""The two examples in `examples/`.

`locker_shop` is the acceptance test of v1: the generic profile,
a component used twice, a pair, assets outside the diagram, a control with a
kind, an assumption, a manual threat and an assessment with a matrix scheme.
`web_shop_cvss` rates with CVSS v4.0. The wheel check of CI runs this suite, too
(`scripts/test_wheel.py`), so the examples work with an installed wheel.

The golden IR and the report texts are rewritten on purpose:
`UPDATE_GOLDEN=1 pytest tests/python/test_v1_examples.py`.
"""

from __future__ import annotations

import datetime
import json
import shutil
from collections import Counter
from decimal import Decimal
from pathlib import Path
from types import ModuleType

import locker_shop
import pytest
import web_shop_cvss

import threatweaver
from helpers import ROOT, check_golden, pages_of, run_python, text_of
from threatweaver import (
    Analysis,
    Assessment,
    Level,
    LintFinding,
    Model,
    Status,
    analyze,
)
from threatweaver._lower import lower

DATA = ROOT / "tests" / "data"
DATE = datetime.date(2027, 1, 15)


def ids(analysis: Analysis) -> list[str]:
    return [threat.id for threat in analysis.threats]


def assessed_lines(analysis: Analysis) -> list[str]:
    """The lines of `text()` of the threats that are further than identified."""
    return [
        str(threat)
        for threat in analysis.threats
        if threat.status is not Status.IDENTIFIED
    ]


def findings(analysis: Analysis, lint: str) -> list[LintFinding]:
    return [finding for finding in analysis.lints if finding.lint == lint]


# -- the locker shop: the expected threats -------------------------------------

EXTERNAL = ["customer", "locker-berlin/lock", "locker-paris/lock"]
PROCESSES = ["orders/api", "locker-berlin/controller", "locker-paris/controller"]


def expected_threats() -> list[str]:
    expected = [
        f"STRIDE.{letter}.external-entity@{element}"
        for letter in "SR"
        for element in EXTERNAL
    ]
    expected += [
        f"STRIDE.{letter}.process@{element}"
        for letter in "STRIDE"
        for element in PROCESSES
    ]
    expected += [
        "STRIDE.T.data-store@orders/db",
        "STRIDE.T.flow@f-order",
        "STRIDE.T.flow@orders/f-store",
        "STRIDE.T.flow@locker-paris/f-unlock",
        "STRIDE.T.flow@sync-berlin-response",
        "STRIDE.I.flow@f-order",
        "STRIDE.D.flow@f-order",
        "STRIDE.D.flow@locker-berlin/f-unlock",
        "STRIDE.D.flow@locker-paris/f-unlock",
        "SHOP.no-audit-logging@orders/api",
        "SAFETY.unauthenticated-safety-flow@locker-paris/f-unlock",
        "SHOP.flow-weaker-than-counterpart@f-order",
        "SHOP.flow-weaker-than-counterpart@sync-berlin-response",
        "locker-berlin/door-forced@locker-berlin/lock",
    ]
    return sorted(expected)


UNDECIDED = [
    "SAFETY.unauthenticated-safety-flow@locker-paris/f-unlock",
    "STRIDE.D.flow@f-order",
    "STRIDE.T.flow@locker-paris/f-unlock",
]

LINT_NOT_APPLICABLE = (
    "untreated-risk-above doesn't run: its threshold "
    "'threatweaver.rating.RiskLevel.HIGH' from the profile 'pickup' isn't on "
    "the level scale 'locker_shop.AcmeLevel' of the scheme 'acme.risk-4x4'"
)


def test_the_locker_shop_without_an_assessment() -> None:
    analysis = analyze(locker_shop.model)
    assert len(analysis.threats) == 38
    assert sorted(ids(analysis)) == expected_threats()
    assert {threat.status for threat in analysis.threats} == {Status.IDENTIFIED}
    assert sorted(t.id for t in analysis.threats if t.undecided) == UNDECIDED
    assert Counter(finding.lint for finding in analysis.lints) == {
        "unassessed-threat": 1,
        "unvalidated-assumption": 1,
        "lint-config-not-applicable": 1,
    }
    (unassessed,) = findings(analysis, "unassessed-threat")
    assert unassessed.message == (
        "38 threats are identified: there is no assessment yet"
    )
    (not_applicable,) = findings(analysis, "lint-config-not-applicable")
    assert not_applicable.message == LINT_NOT_APPLICABLE
    (assumption,) = findings(analysis, "unvalidated-assumption")
    assert assumption.assumptions == ("brand-trust",)


STATUSES = {
    "STRIDE.T.flow@f-order": Status.VERIFIED,
    "STRIDE.I.flow@f-order": Status.RATED,
    "STRIDE.S.external-entity@customer": Status.TRIAGED,
    "STRIDE.R.process@orders/api": Status.TREATED,
    "locker-berlin/door-forced@locker-berlin/lock": Status.TREATED,
}

ASSESSED_LINES = [
    "STRIDE.S.external-entity@customer: triaged, not applicable",
    "STRIDE.I.flow@f-order: rated, risk HIGH",
    "STRIDE.T.flow@f-order: verified, mitigate, risk CRITICAL -> MEDIUM",
    "locker-berlin/door-forced@locker-berlin/lock: treated, transfer, risk CRITICAL",
    "STRIDE.R.process@orders/api: treated, accept, risk MEDIUM",
]


def test_the_locker_shop_with_the_assessment() -> None:
    analysis = analyze(locker_shop.model, locker_shop.assessment)
    assert sorted(ids(analysis)) == expected_threats()
    for threat in analysis.threats:
        assert threat.status is STATUSES.get(threat.id, Status.IDENTIFIED), threat.id
    assert assessed_lines(analysis) == ASSESSED_LINES
    assert all(line in analysis.text().splitlines() for line in ASSESSED_LINES)
    assert Counter(finding.lint for finding in analysis.lints) == {
        "unassessed-threat": 33,
        "unvalidated-assumption": 1,
        "lint-config-not-applicable": 1,
    }
    assert not analysis.orphans
    (not_applicable,) = findings(analysis, "lint-config-not-applicable")
    assert not_applicable.message == LINT_NOT_APPLICABLE


ENCRYPTED_AND_AUTHENTICATED = [
    "f-confirm",
    "sync-berlin-request",
    "sync-paris-request",
    "sync-paris-response",
]
LOW_AVAILABILITY_FLOWS = [
    *ENCRYPTED_AND_AUTHENTICATED,
    "sync-berlin-response",
    "orders/f-store",
]

# (element, rule) pairs that must not give a threat.
NON_MATCHES = [
    *(("orders/db", rule) for rule in ("STRIDE.I.data-store", "STRIDE.D.data-store")),
    ("orders/db", "STRIDE.R.data-store"),  # the rule is removed
    *(
        (flow, rule)
        for flow in ENCRYPTED_AND_AUTHENTICATED
        for rule in (
            "STRIDE.T.flow",
            "STRIDE.I.flow",
            "SHOP.flow-weaker-than-counterpart",
        )
    ),
    ("orders/f-store", "STRIDE.I.flow"),
    ("orders/f-store", "SHOP.flow-weaker-than-counterpart"),
    *((flow, "STRIDE.D.flow") for flow in LOW_AVAILABILITY_FLOWS),
    ("locker-berlin/f-unlock", "STRIDE.T.flow"),
    ("locker-berlin/f-unlock", "SAFETY.unauthenticated-safety-flow"),
]


def test_the_locker_shop_has_none_of_the_non_matches() -> None:
    present = set(ids(analyze(locker_shop.model)))
    for element, rule_id in NON_MATCHES:
        assert f"{rule_id}@{element}" not in present, f"{rule_id}@{element}"


def test_the_safety_title_describes_possible_command_forgery() -> None:
    safety = analyze(locker_shop.model).threat(
        "SAFETY.unauthenticated-safety-flow@locker-paris/f-unlock"
    )
    assert safety.undecided
    assert safety.title == (
        "Forged commands on Unlock door may cause an unauthorized action"
    )


def test_the_locker_shop_affected_assets_and_relevant_controls() -> None:
    analysis = analyze(locker_shop.model)
    tampering = analysis.threat("STRIDE.T.flow@f-order")
    assert tampering.affected_assets == ("card-data", "order-data")
    assert [c.id for c in tampering.relevant_controls] == ["order-signing"]
    safety = analysis.threat("SAFETY.unauthenticated-safety-flow@locker-paris/f-unlock")
    assert safety.affected_assets == ("locker-paris/command", "locker-paris/injury")
    assert [c.id for c in safety.relevant_controls] == [
        "locker-paris/lock-auth",
        "locker-paris/lock-signing",
    ]
    assert sorted(c.id for c in safety.controls) == [
        "locker-paris/lock-auth",
        "locker-paris/lock-signing",
    ]
    availability = analysis.threat("STRIDE.D.flow@locker-berlin/f-unlock")
    assert availability.affected_assets == (
        "locker-berlin/command",
        "locker-berlin/injury",
    )
    assert availability.relevant_controls == ()


def test_the_locker_shop_matches_the_golden_ir() -> None:
    ir = lower(locker_shop.model, locker_shop.assessment)
    check_golden(DATA / "locker_shop.ir.json", json.dumps(ir, indent=2) + "\n")


@pytest.mark.parametrize("assessed", [False, True])
def test_the_locker_shop_reports(assessed: bool) -> None:
    analysis = (
        analyze(locker_shop.model, locker_shop.assessment)
        if assessed
        else analyze(locker_shop.model)
    )
    pdf = analysis.report(creation_date=DATE)
    name = "locker-shop-assessed" if assessed else "locker-shop"
    check_golden(DATA / "report" / f"{name}.txt", pages_of(pdf))
    text = text_of(pdf)
    for threat in analysis.threats:
        assert threat.title in text, threat.id
    assert "acme.risk-4x4" in text
    # The report data (`statistics`) isn't reachable from Python: these are its
    # numbers as the template prints them.
    assert "Size: 7 elements, 9 flows, 3 trust boundaries, 7 assets, 5 controls" in text
    assert (
        "38 threats: 37 identified by 17 rules, 1 added manually, "
        "3 of them only because information is missing"
    ) in text
    assert "1 assumption: 1 unvalidated, 0 validated, 0 invalid" in text
    assert ("35 findings" if assessed else "3 findings") in text
    assert "Trust in the shop's brand" in text
    if assessed:  # SR-RPT-04
        assert "Treated, not verified 2 Verified 1 4.2 Threats by treatment" in text


STATUS_REPORT = Path(locker_shop.__file__).parent / "templates" / "status-report"


# The template in `examples/templates/status-report/`.
def test_the_status_report_template_with_the_assessment() -> None:
    analysis = analyze(locker_shop.model, locker_shop.assessment)
    pages = pages_of(analysis.report(template=STATUS_REPORT, creation_date=DATE))
    text = " ".join(pages.split())
    assert "1 Status of Pickup shop Model: pickup" in text
    assert "3 of 38 threats (8 %) are settled. 2 are complete:" in text
    assert "1 is closed by triage: not applicable or duplicate. 35 are open." in text
    assert (
        "1.1 Risk before and after treatment Risk level Rated After treatment "
        "LOW 0 0 MEDIUM 1 2 HIGH 1 1 CRITICAL 2 1 A threat without"
    ) in text
    assert "Before treatment MINOR MODERATE MAJOR SEVERE RARE" in text
    # A paragraph of its own, not the rest of the one before.
    assert "all threats (38).\nThe number of threats per cell." in pages
    # The two open threats with a high risk after treatment.
    details = text.split("2 Open threats with a high risk", 1)[1]
    assert [details.count(f"2.{number} ") for number in (1, 2, 3)] == [1, 1, 0]
    first, second = (
        "STRIDE.I.flow@f-order",
        "locker-berlin/door-forced@locker-berlin/lock",
    )
    compact = details.replace(" ", "")
    assert 0 < compact.index(f"ID:{first}") < compact.index(f"ID:{second}")
    assert details.count("ID:") == 2
    # None of the other sections of the default report.
    for heading in ("Threats per element", "Rules used", "Lint summary"):
        assert heading not in text


def test_the_status_report_template_without_an_assessment() -> None:
    analysis = analyze(locker_shop.model)
    pages = pages_of(analysis.report(template=STATUS_REPORT, creation_date=DATE))
    text = " ".join(pages.split())
    assert "0 of 38 threats (0 %) are settled." in text
    assert "No threat is rated yet." in text
    assert (
        "2 Open threats with a high risk No threat matches the filter. Pickup shop"
        in text
    )


def test_the_status_report_template_works_for_the_other_example() -> None:
    # A scheme without a matrix.
    analysis = analyze(web_shop_cvss.model, web_shop_cvss.assessment)
    pages = pages_of(analysis.report(template=STATUS_REPORT, creation_date=DATE))
    assert "all threats (13).\nThe rating scheme has no risk matrix." in pages


def test_the_web_shop_with_cvss() -> None:
    analysis = analyze(web_shop_cvss.model, web_shop_cvss.assessment)
    assert len(analysis.threats) == 13
    assert sorted(ids(analysis)) == sorted(
        [
            "STRIDE.S.external-entity@customer",
            "STRIDE.R.external-entity@customer",
            *(f"STRIDE.{letter}.process@api" for letter in "STRIDE"),
            "STRIDE.T.data-store@db",
            "STRIDE.R.data-store@db",
            "STRIDE.T.flow@f-order",
            "STRIDE.I.flow@f-order",
            "STRIDE.D.flow@f-order",
        ]
    )
    assert [t.id for t in analysis.threats if t.undecided] == ["STRIDE.D.flow@f-order"]
    assert analysis.text().count("verified") == 1
    lines = assessed_lines(analysis)
    assert lines == [
        "STRIDE.S.external-entity@customer: triaged, not applicable",
        "STRIDE.I.flow@f-order: rated, risk HIGH (8.7)",
        "STRIDE.T.flow@f-order: verified, mitigate, risk HIGH (8.7) -> MEDIUM (5.9)",
    ]
    tampering = analysis.threat("STRIDE.T.flow@f-order")
    disclosure = analysis.threat("STRIDE.I.flow@f-order")
    assert tampering.rating is not None and tampering.residual is not None
    assert disclosure.rating is not None
    assert tampering.rating.value == Decimal("8.7")
    assert tampering.residual.value == Decimal("5.9")
    assert disclosure.rating.value == Decimal("8.7")
    assert Counter(finding.lint for finding in analysis.lints) == {
        "unassessed-threat": 10,
        "untreated-risk-above": 1,
    }
    (untreated,) = findings(analysis, "untreated-risk-above")
    assert untreated.message == (
        "threat 'STRIDE.I.flow@f-order' is rated HIGH and has no treatment "
        "(reported from HIGH)"
    )


def test_the_web_shop_with_cvss_matches_the_golden_ir_and_report() -> None:
    ir = lower(web_shop_cvss.model, web_shop_cvss.assessment)
    check_golden(DATA / "web_shop_cvss.ir.json", json.dumps(ir, indent=2) + "\n")
    analysis = analyze(web_shop_cvss.model, web_shop_cvss.assessment)
    check_golden(
        DATA / "report/web-shop-cvss-assessed.txt",
        pages_of(analysis.report(creation_date=DATE)),
    )


def test_the_locker_checks_message_authentication_even_within_one_boundary() -> None:
    for authenticated in (False, None, True):
        shop = locker_shop.build(paris_authenticated=authenticated)
        analysis = analyze(shop.model, shop.assessment)
        for rule in ("STRIDE.T.flow", "SAFETY.unauthenticated-safety-flow"):
            threat_id = f"{rule}@locker-paris/f-unlock"
            if authenticated:
                assert threat_id not in ids(analysis)
            else:
                assert threat_id in ids(analysis)
                threat = analysis.threat(threat_id)
                assert threat.undecided is (authenticated is None)
                assert threat.status is Status.IDENTIFIED


def test_authenticated_commands_remove_the_safety_and_tampering_threats() -> None:
    shop = locker_shop.build(paris_authenticated=True)
    analysis = analyze(shop.model, shop.assessment)
    assert len(analysis.threats) == 36
    assert "STRIDE.T.flow@locker-paris/f-unlock" not in ids(analysis)
    assert "SAFETY.unauthenticated-safety-flow@locker-paris/f-unlock" not in ids(
        analysis
    )
    assert sorted(t.id for t in analysis.threats if t.undecided) == [
        "STRIDE.D.flow@f-order"
    ]


def test_a_known_availability_removes_the_undecided_availability_threat() -> None:
    shop = locker_shop.build(card_availability=Level.LOW)
    analysis = analyze(shop.model, shop.assessment)
    assert "STRIDE.D.flow@f-order" not in ids(analysis)
    assert len(analysis.threats) == 37


def test_the_default_flow_tampering_rule_needs_a_boundary() -> None:
    shop = locker_shop.build(default_tampering=True)
    analysis = analyze(shop.model, shop.assessment)
    tampering = sorted(t.id for t in analysis.threats if t.rule_id == "STRIDE.T.flow")
    assert tampering == ["STRIDE.T.flow@f-order", "STRIDE.T.flow@sync-berlin-response"]
    assert len(analysis.threats) == 36


# SR-USE-01
@pytest.mark.parametrize("module", [locker_shop, web_shop_cvss])
def test_an_example_runs_as_a_script(module: ModuleType, tmp_path: Path) -> None:
    # A copy, since the script writes its report next to itself and the
    # checkout may be read-only (the wheel tests).
    assert module.__file__ is not None
    script = Path(shutil.copy(module.__file__, tmp_path))
    imported = run_python(tmp_path, "-c", "import threatweaver as t; print(t.__file__)")
    assert Path(imported.strip()).samefile(threatweaver.__file__)

    lines = run_python(tmp_path, script.name).splitlines()

    analysis = analyze(module.model, module.assessment)
    threats = analysis.text().splitlines()
    assert lines[: len(threats)] == threats
    unassessed = findings(analysis, "unassessed-threat")
    assert f"{len(unassessed)} threats have no assessment entry yet." in lines
    others = [f for f in analysis.lints if f.lint != "unassessed-threat"]
    assert others
    for finding in others:
        assert f"{finding.level.value}: {finding.lint}: {finding.message}" in lines
    text = " ".join(pages_of(script.with_suffix(".pdf").read_bytes()).split())
    assert module.model.name in text and "Threat model report" in text


def test_the_examples_verify_in_the_past() -> None:
    today = datetime.date.today()
    for module in (locker_shop, web_shop_cvss):
        analysis = analyze(module.model, module.assessment)
        dates = [
            threat.verification.date
            for threat in analysis.threats
            if threat.verification is not None
        ]
        assert dates, module.__name__
        assert all(date is not None and date <= today for date in dates)


def test_the_examples_are_models_and_assessments() -> None:
    for module in (locker_shop, web_shop_cvss):
        assert isinstance(module.model, Model)
        assert isinstance(module.assessment, Assessment)
