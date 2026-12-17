"""The assessment API, lowering of entries and the end-to-end results."""

from __future__ import annotations

from datetime import date
from typing import Any

import pytest

from m0_web_shop import customer, f_order
from m0_web_shop import model as web_shop
from threatweaver import (
    Accept,
    Assessment,
    Eliminate,
    Mitigate,
    RiskLevel,
    SimpleRating,
    Transfer,
    Verification,
)
from threatweaver.profiles import generic

# -- recording ---------------------------------------------------------------


def test_threat_takes_a_rule_and_an_element_or_an_id() -> None:
    assessment = Assessment(web_shop)
    by_objects = assessment.threat(generic.flow_tampering, f_order)
    by_string = assessment.threat("STRIDE.T.flow-tampering@orders/f-store")
    assert by_objects.threat.rule is generic.flow_tampering
    assert by_objects.threat.element is f_order
    assert by_objects.threat.id is None
    assert by_string.threat.id == "STRIDE.T.flow-tampering@orders/f-store"
    assert assessment.entries == [by_objects, by_string]
    assert assessment.model is web_shop


def test_threat_rejects_other_arguments() -> None:
    assessment = Assessment(web_shop)
    wrong: list[tuple[Any, ...]] = [
        (),
        (generic.spoofing,),
        ("id", customer),
        (customer, "x"),
        (1,),
    ]
    for arguments in wrong:
        with pytest.raises(TypeError):
            assessment.threat(*arguments)


def test_methods_record_and_return_the_entry() -> None:
    rating = SimpleRating(level=RiskLevel.HIGH)
    residual = SimpleRating.residual(level=RiskLevel.LOW)
    treatment = Mitigate("done", residual=residual)
    verification = Verification(evidence=["T-1"], date=date(2027, 1, 15), by="QA")
    entry = Assessment(web_shop).threat(generic.flow_tampering, f_order)
    assert entry.rate(rating).treat(treatment).verify(verification) is entry
    assert entry.ratings == [rating]
    assert entry.treatments == [treatment]
    assert entry.verifications == [verification]
    assert entry.triages == []


def test_triage_records_its_kind_and_target() -> None:
    assessment = Assessment(web_shop)
    first = assessment.threat(generic.spoofing, customer).not_applicable("No accounts.")
    assert [(t.kind, t.justification, t.of) for t in first.triages] == [
        ("not_applicable", "No accounts.", None)
    ]
    by_string = assessment.threat("a@b").duplicate_of("c@d", "Same.")
    (triage,) = by_string.triages
    assert triage.of is not None and triage.of.id == "c@d"
    by_objects = assessment.threat("a@b").duplicate_of(
        generic.flow_tampering, f_order, "Same."
    )
    (triage,) = by_objects.triages
    assert triage.of is not None
    assert triage.of.rule is generic.flow_tampering
    assert triage.of.element is f_order
    with pytest.raises(TypeError):
        by_string.duplicate_of(generic.spoofing, "Same.")  # pyright: ignore[reportArgumentType]


def test_a_method_called_twice_keeps_both_calls() -> None:
    entry = Assessment(web_shop).threat("a@b")
    entry.rate(SimpleRating(level=RiskLevel.LOW)).rate(
        SimpleRating(level=RiskLevel.HIGH)
    )
    entry.not_applicable("one").duplicate_of("c@d", "two")
    assert len(entry.ratings) == 2
    assert len(entry.triages) == 2


def test_treatments_have_a_kind_and_keyword_fields() -> None:
    residual = SimpleRating.residual()
    assert Accept("r").kind == "accept"
    assert Mitigate("r", residual=residual).controls == ()
    assert Transfer("r").residual is None
    assert Eliminate("r", change_reference="ADR-1").references == ()
    with pytest.raises(TypeError):
        Accept("r", residual=residual)  # pyright: ignore[reportCallIssue]
