"""The assessment API, lowering of entries and the end-to-end results."""

from __future__ import annotations

import importlib.util
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, cast

import pytest

import three_rules
import webshop
from helpers import analysis_problems, lowering_problems
from threatweaver import (
    Accept,
    Analysis,
    Assessment,
    Component,
    Control,
    Eliminate,
    Flow,
    FlowProps,
    Level,
    Mitigate,
    Model,
    ModelError,
    OrphanReason,
    Process,
    Profile,
    Rule,
    SimpleRating,
    Status,
    Transfer,
    Verification,
    analyze,
)
from threatweaver._lower import lower
from threatweaver.assessment import Entry
from threatweaver.model import Element
from threatweaver.rating import (
    Rated,
    Rating,
    RatingScheme,
    RiskLevel,
    Scale,
    SimpleResidual,
    simple,
)
from webshop import customer, f_order
from webshop import model as web_shop

# -- recording ---------------------------------------------------------------


def test_threat_takes_a_rule_and_an_element_or_an_id() -> None:
    assessment = Assessment(web_shop)
    by_objects = assessment.threat(three_rules.flow_tampering, f_order)
    by_string = assessment.threat("STRIDE.T.flow-tampering@orders/f-store")
    assert by_objects.threat.rule is three_rules.flow_tampering
    assert by_objects.threat.element is f_order
    assert by_objects.threat.id is None
    assert by_string.threat.id == "STRIDE.T.flow-tampering@orders/f-store"
    assert assessment.entries == [by_objects, by_string]
    assert assessment.model is web_shop


def test_threat_rejects_other_arguments() -> None:
    assessment = Assessment(web_shop)
    wrong: list[tuple[Any, ...]] = [
        (),
        (three_rules.spoofing,),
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
    entry = Assessment(web_shop).threat(three_rules.flow_tampering, f_order)
    assert entry.rate(rating).treat(treatment).verify(verification) is entry
    assert entry.ratings == [rating]
    assert entry.treatments == [treatment]
    assert entry.verifications == [verification]
    assert entry.triages == []


def test_triage_records_its_kind_and_target() -> None:
    assessment = Assessment(web_shop)
    first = assessment.threat(three_rules.spoofing, customer).not_applicable(
        "No accounts."
    )
    assert [(t.kind, t.justification, t.of) for t in first.triages] == [
        ("not_applicable", "No accounts.", None)
    ]
    by_string = assessment.threat("a@b").duplicate_of("c@d", "Same.")
    (triage,) = by_string.triages
    assert triage.of is not None and triage.of.id == "c@d"
    by_objects = assessment.threat("a@b").duplicate_of(
        three_rules.flow_tampering, f_order, "Same."
    )
    (triage,) = by_objects.triages
    assert triage.of is not None
    assert triage.of.rule is three_rules.flow_tampering
    assert triage.of.element is f_order
    with pytest.raises(TypeError):
        by_string.duplicate_of(three_rules.spoofing, "Same.")  # pyright: ignore[reportArgumentType, reportCallIssue]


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


# -- the example --------------------------------------------------------------

TAMPERING = "STRIDE.T.flow-tampering"
DISCLOSURE = "STRIDE.I.unencrypted-confidential-flow"
SPOOFING = "STRIDE.S.external-entity"
REPUDIATION = "STRIDE.R.no-audit-logging"

EXAMPLE_TEXT = """\
STRIDE.S.external-entity@customer: triaged, not applicable
STRIDE.I.unencrypted-confidential-flow@f-order: rated, risk HIGH
STRIDE.T.flow-tampering@f-order: verified, mitigate, risk HIGH -> LOW
STRIDE.R.no-audit-logging@orders/api: identified
orphaned STRIDE.T.flow-tampering@orders/f-store: the condition of rule \
'STRIDE.T.flow-tampering' is false for 'orders/f-store'"""


@dataclass
class Shop:
    """A fresh copy of the example, so a test may change it."""

    model: Model
    assessment: Assessment
    customer: Element[Any]
    api: Element[Any]
    f_order: Flow[FlowProps]
    f_confirm: Flow[FlowProps]
    order_signing: Control


def fresh_shop() -> Shop:
    # Schema annotations are resolved through `sys.modules["webshop"]`, so
    # the module imported at the top of this file must stay imported.
    path = Path(webshop.__file__)
    spec = importlib.util.spec_from_file_location("webshop", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return Shop(
        model=module.model,
        assessment=module.assessment,
        customer=module.customer,
        api=module.shop.port("api"),
        f_order=module.f_order,
        f_confirm=module.f_confirm,
        order_signing=module.order_signing,
    )


def ids(analysis: Analysis) -> list[str]:
    return [threat.id for threat in analysis.threats]


def statuses(analysis: Analysis) -> dict[str, Status]:
    return {threat.id: threat.status for threat in analysis.threats}


def test_the_example_has_the_expected_text() -> None:
    analysis = analyze(web_shop, webshop.assessment)
    assert analysis.text() == EXAMPLE_TEXT


def test_the_example_has_the_expected_statuses_and_no_elimination() -> None:
    analysis = analyze(web_shop, webshop.assessment)
    assert statuses(analysis) == {
        f"{SPOOFING}@customer": Status.TRIAGED,
        f"{DISCLOSURE}@f-order": Status.RATED,
        f"{TAMPERING}@f-order": Status.VERIFIED,
        f"{REPUDIATION}@orders/api": Status.IDENTIFIED,
    }
    assert ids(analysis) == list(statuses(analysis))  # the order is kept
    assert analysis.eliminated == ()
    assert not any(threat.undecided for threat in analysis.threats)


def test_the_example_has_the_expected_orphan() -> None:
    (orphan,) = analyze(web_shop, webshop.assessment).orphans
    assert orphan.threat_id == f"{TAMPERING}@orders/f-store"
    assert orphan.reason is OrphanReason.NO_MATCH
    assert orphan.message == (
        "the condition of rule 'STRIDE.T.flow-tampering' is false for 'orders/f-store'"
    )
    assert orphan.suggestions == ()


def test_the_views_of_the_mitigated_threat() -> None:
    analysis = analyze(web_shop, webshop.assessment)
    threat = analysis.threat(f"{TAMPERING}@f-order")
    assert threat.status is Status.VERIFIED
    assert threat.triage is None
    assert threat.rating is not None
    assert threat.rating.level is RiskLevel.HIGH
    (factor,) = threat.rating.factors
    assert (factor.name, factor.value, factor.changed) == (
        "level",
        RiskLevel.HIGH,
        False,
    )
    assert factor.rationale == "Orders cross the internet unencrypted."
    assert threat.residual is not None
    assert threat.residual.level is RiskLevel.LOW
    (changed,) = threat.residual.factors
    assert (changed.value, changed.changed) == (RiskLevel.LOW, True)
    assert changed.rationale == "Changing an order needs the signing key."
    assert threat.treatment is not None
    assert threat.treatment.kind == "mitigate"
    assert threat.treatment.references == ()
    assert threat.treatment.change_reference is None
    assert [(c.id, c.state.value) for c in threat.treatment.controls] == [
        ("order-signing", "implemented")
    ]
    assert threat.verification is not None
    assert threat.verification.evidence == ("TEST-117",)
    assert threat.verification.date == date(2027, 1, 15)
    assert isinstance(threat.verification.date, date)
    assert threat.verification.by == "QA"


def test_both_threats_on_the_flow_list_the_control_as_implemented() -> None:
    analysis = analyze(web_shop, webshop.assessment)
    for rule in (TAMPERING, DISCLOSURE):
        (control,) = analysis.threat(f"{rule}@f-order").controls
        assert (control.id, control.name, control.state.value) == (
            "order-signing",
            "Signed orders",
            "implemented",
        )
    assert analysis.threat(f"{REPUDIATION}@orders/api").controls == ()


def test_control_views_are_sorted_and_unique() -> None:
    shop = fresh_shop()
    audit_log = Control(
        "a-audit-log", "Audit log", description="Record security events."
    )
    shop.f_order.controls.extend([audit_log, shop.order_signing])
    mitigation = shop.assessment.entries[0].treatments[0]
    assert isinstance(mitigation, Mitigate)
    shop.assessment.entries[0].treatments[0] = Mitigate(
        mitigation.rationale,
        controls=[shop.order_signing, audit_log, shop.order_signing],
        residual=mitigation.residual,
    )

    threat = analyze(shop.model, shop.assessment).threat(f"{TAMPERING}@f-order")
    assert threat.treatment is not None

    expected_controls = [
        ("a-audit-log", "Audit log", "Record security events.", "implemented"),
        (
            "order-signing",
            "Signed orders",
            "The client signs each order, and the API checks the signature.",
            "implemented",
        ),
    ]
    for controls in (threat.controls, threat.treatment.controls):
        assert [
            (control.id, control.name, control.description, control.state.value)
            for control in controls
        ] == expected_controls


def test_treatment_views_keep_their_rationale_and_references() -> None:
    shop = fresh_shop()
    shop.assessment.entries[0].treatments[0] = Mitigate(
        "Mitigation rationale.",
        controls=[shop.order_signing],
        residual=SimpleRating.residual(level=RiskLevel.LOW),
        references=["SEC-4"],
    )
    shop.assessment.entries[1].treat(
        Transfer("Transfer rationale.", references=["INS-2"])
    )
    shop.assessment.threat(f"{REPUDIATION}@orders/api").rate(
        SimpleRating(level=RiskLevel.MEDIUM)
    ).treat(Accept("Acceptance rationale.", references=["RISK-3"]))
    shop.assessment.threat(f"{DISCLOSURE}@f-debug-port").treat(
        Eliminate(
            "Elimination rationale.",
            change_reference="CHG-1",
            references=["REQ-2"],
        )
    )

    analysis = analyze(shop.model, shop.assessment)

    mitigated = analysis.threat(f"{TAMPERING}@f-order")
    assert mitigated.treatment is not None
    assert (mitigated.treatment.rationale, mitigated.treatment.references) == (
        "Mitigation rationale.",
        ("SEC-4",),
    )
    transferred = analysis.threat(f"{DISCLOSURE}@f-order")
    assert transferred.treatment is not None
    assert (transferred.treatment.rationale, transferred.treatment.references) == (
        "Transfer rationale.",
        ("INS-2",),
    )
    accepted = analysis.threat(f"{REPUDIATION}@orders/api")
    assert accepted.treatment is not None
    assert (accepted.treatment.rationale, accepted.treatment.references) == (
        "Acceptance rationale.",
        ("RISK-3",),
    )
    (eliminated,) = analysis.eliminated
    assert (
        eliminated.treatment.rationale,
        eliminated.treatment.references,
        eliminated.treatment.change_reference,
    ) == ("Elimination rationale.", ("REQ-2",), "CHG-1")


def test_the_triage_and_the_unassessed_threat() -> None:
    analysis = analyze(web_shop, webshop.assessment)
    spoofing = analysis.threat(f"{SPOOFING}@customer")
    assert spoofing.triage is not None
    assert spoofing.triage.kind == "not_applicable"
    assert spoofing.triage.of is None
    assert spoofing.rating is None
    open_threat = analysis.threat(f"{REPUDIATION}@orders/api")
    assert (open_threat.rating, open_threat.treatment) == (None, None)
    assert (open_threat.residual, open_threat.verification) == (None, None)


# -- variations of the web shop ------------------------------------------------


def test_without_an_assessment_all_threats_are_identified() -> None:
    shop = fresh_shop()
    analysis = analyze(shop.model)
    assert set(statuses(analysis).values()) == {Status.IDENTIFIED}
    assert len(analysis.threats) == 4
    assert analysis.orphans == ()
    assert lower(shop.model)["assessment"] == []
    assert [c.state.value for t in analysis.threats for c in t.controls] == [
        "implemented",
        "implemented",
    ]


def test_the_order_and_the_form_of_the_entries_do_not_change_the_ir() -> None:
    shop = fresh_shop()
    expected = lower(shop.model, shop.assessment)
    reordered = Assessment(shop.model)
    reordered.threat(f"{TAMPERING}@orders/f-store").rate(
        SimpleRating(
            level=RiskLevel.MEDIUM.because("The database link is unencrypted.")
        )
    )
    reordered.threat(f"{SPOOFING}@customer").not_applicable(
        "The shop has no customer accounts. Posing as a customer gains nothing."
    )
    reordered.threat(f"{DISCLOSURE}@f-order").rate(
        SimpleRating(level=RiskLevel.HIGH.because("Card data is readable on the way."))
    )
    reordered.threat(three_rules.flow_tampering, shop.f_order).verify(
        Verification(evidence=["TEST-117"], date=date(2027, 1, 15), by="QA")
    ).treat(
        Mitigate(
            "The client signs every order. The API rejects orders with a bad"
            " signature.",
            controls=[shop.order_signing],
            residual=SimpleRating.residual(
                level=RiskLevel.LOW.because("Changing an order needs the signing key."),
            ),
        )
    ).rate(
        SimpleRating(
            level=RiskLevel.HIGH.because("Orders cross the internet unencrypted.")
        )
    )
    assert lower(shop.model, reordered) == expected
    assert analyze(shop.model, reordered).text() == EXAMPLE_TEXT


def test_a_renamed_element_orphans_the_entry_and_suggests_the_new_id() -> None:
    shop = fresh_shop()
    shop.assessment.threat(f"{REPUDIATION}@orders/api").rate(
        SimpleRating(level=RiskLevel.MEDIUM)
    )
    shop.api.id = "web"
    analysis = analyze(shop.model, shop.assessment)
    orphan = analysis.orphans[0]
    assert orphan.threat_id == f"{REPUDIATION}@orders/api"
    assert orphan.reason is OrphanReason.UNKNOWN_ELEMENT
    assert orphan.message == "there is no element 'orders/api'"
    assert orphan.suggestions == (f"{REPUDIATION}@orders/web",)
    assert analysis.threat(f"{REPUDIATION}@orders/web").status is Status.IDENTIFIED
    assert str(orphan) == (
        f"orphaned {REPUDIATION}@orders/api: there is no element 'orders/api'"
        f" (did you mean '{REPUDIATION}@orders/web'?)"
    )


def test_only_the_object_reference_follows_an_element_rename() -> None:
    process = Process("api", "API")
    audit = Rule(id="audit", target=Process, title="Missing audit log")
    access = Rule(id="access", target=Process, title="Unauthorized access")
    leak = Rule(id="leak", target=Process, title="Data leak")
    profile = Profile("p", rules=[audit, access, leak])
    model = Model("m", "M", elements=[process], profile=profile)
    assessment = Assessment(model)
    assessment.threat("audit@api").rate(SimpleRating(level=RiskLevel.LOW))
    assessment.threat(access, process).rate(SimpleRating(level=RiskLevel.HIGH))
    assessment.threat("leak@api").treat(
        Eliminate("Removed the export.", change_reference="ADR-12")
    )
    assert statuses(analyze(model, assessment)) == {
        "audit@api": Status.RATED,
        "access@api": Status.RATED,
        "leak@api": Status.TREATED,
    }

    process.id = "web"
    analysis = analyze(model, assessment)
    assert statuses(analysis) == {
        "audit@web": Status.IDENTIFIED,
        "access@web": Status.RATED,
        "leak@web": Status.IDENTIFIED,
    }
    (orphan,) = analysis.orphans
    assert orphan.threat_id == "audit@api"
    assert orphan.reason is OrphanReason.UNKNOWN_ELEMENT
    assert orphan.suggestions == ("audit@web",)
    (gone,) = analysis.eliminated
    assert gone.id == "leak@api"
    assert gone.treatment.change_reference == "ADR-12"


def test_renaming_a_rule_creates_a_new_threat_and_orphans_the_old_entry() -> None:
    rule = Rule(id="audit", target=Process, title="Missing audit log")
    profile = Profile("p", rules=[rule])
    model = Model("m", "M", elements=[Process("api", "API")], profile=profile)
    assessment = Assessment(model)
    assessment.threat("audit@api").rate(SimpleRating(level=RiskLevel.LOW))
    assert statuses(analyze(model, assessment)) == {"audit@api": Status.RATED}

    rule.id = "audit-log"
    analysis = analyze(model, assessment)
    assert statuses(analysis) == {"audit-log@api": Status.IDENTIFIED}
    (orphan,) = analysis.orphans
    assert orphan.threat_id == "audit@api"
    assert orphan.reason is OrphanReason.UNKNOWN_RULE


def test_a_typo_in_the_element_id() -> None:
    shop = fresh_shop()
    shop.assessment.threat(f"{TAMPERING}@f-ordr").rate(
        SimpleRating(level=RiskLevel.LOW)
    )
    orphan = analyze(shop.model, shop.assessment).orphans[0]
    assert orphan.threat_id == f"{TAMPERING}@f-ordr"
    assert orphan.reason is OrphanReason.UNKNOWN_ELEMENT
    assert orphan.suggestions == (f"{TAMPERING}@f-order",)


def test_a_typo_in_the_rule_id() -> None:
    shop = fresh_shop()
    shop.assessment.threat("STRIDE.T.flow-tamper@f-order").rate(
        SimpleRating(level=RiskLevel.LOW)
    )
    orphan = next(
        orphan
        for orphan in analyze(shop.model, shop.assessment).orphans
        if orphan.threat_id.startswith("STRIDE.T.flow-tamper@")
    )
    assert orphan.reason is OrphanReason.UNKNOWN_RULE
    assert orphan.message == (
        "there is no rule or manual threat 'STRIDE.T.flow-tamper'"
    )
    assert orphan.suggestions == (f"{TAMPERING}@f-order", f"{DISCLOSURE}@f-order")


def test_a_rule_on_the_wrong_type_is_no_match() -> None:
    shop = fresh_shop()
    shop.assessment.threat(f"{TAMPERING}@orders/db").rate(
        SimpleRating(level=RiskLevel.LOW)
    )
    orphan = analyze(shop.model, shop.assessment).orphans[0]
    assert orphan.threat_id == f"{TAMPERING}@orders/db"
    assert orphan.reason is OrphanReason.NO_MATCH
    assert orphan.message == (
        "rule 'STRIDE.T.flow-tampering' targets Flow, but 'orders/db' is a DataStore"
    )
    assert orphan.suggestions == ()


def test_an_unverified_mitigation_is_treated_and_its_control_planned() -> None:
    shop = fresh_shop()
    shop.assessment.entries[0].verifications.clear()
    analysis = analyze(shop.model, shop.assessment)
    assert analysis.threat(f"{TAMPERING}@f-order").status is Status.TREATED
    for rule in (TAMPERING, DISCLOSURE):
        (control,) = analysis.threat(f"{rule}@f-order").controls
        assert control.state.value == "planned"
    assert "treated, mitigate, risk HIGH -> LOW" in analysis.text()


def test_a_duplicate_of_a_misspelled_target_is_orphaned() -> None:
    shop = fresh_shop()
    disclosure = shop.assessment.entries[1]
    disclosure.ratings.clear()
    disclosure.duplicate_of(f"{TAMPERING}@f-ordr", "Same cause.")
    analysis = analyze(shop.model, shop.assessment)
    assert analysis.threat(f"{DISCLOSURE}@f-order").status is Status.IDENTIFIED
    orphan = next(o for o in analysis.orphans if o.threat_id.startswith(DISCLOSURE))
    assert orphan.reason is OrphanReason.UNKNOWN_DUPLICATE_TARGET
    assert orphan.message == (
        "duplicate of 'STRIDE.T.flow-tampering@f-ordr', which is not a threat of the"
        " model: there is no element 'f-ordr'"
    )
    assert orphan.suggestions == (f"{TAMPERING}@f-order",)


def test_a_duplicate_of_the_right_target_is_triaged() -> None:
    shop = fresh_shop()
    disclosure = shop.assessment.entries[1]
    disclosure.ratings.clear()
    disclosure.duplicate_of(three_rules.flow_tampering, shop.f_order, "Same cause.")
    analysis = analyze(shop.model, shop.assessment)
    threat = analysis.threat(f"{DISCLOSURE}@f-order")
    assert threat.status is Status.TRIAGED
    assert threat.triage is not None
    assert (threat.triage.kind, threat.triage.of) == (
        "duplicate",
        f"{TAMPERING}@f-order",
    )
    assert [o.reason for o in analysis.orphans] == [OrphanReason.NO_MATCH]
    assert f"{DISCLOSURE}@f-order: triaged, duplicate of {TAMPERING}@f-order" in (
        analysis.text()
    )


def test_an_accepted_risk_is_treated_with_the_rating_as_residual() -> None:
    shop = fresh_shop()
    entry = shop.assessment.threat(f"{REPUDIATION}@orders/api").rate(
        SimpleRating(level=RiskLevel.MEDIUM.because("Some."))
    )
    entry.treat(Accept("The risk is small."))
    analysis = analyze(shop.model, shop.assessment)
    threat = analysis.threat(f"{REPUDIATION}@orders/api")
    assert threat.status is Status.TREATED
    assert threat.residual is not None and threat.residual.level is RiskLevel.MEDIUM
    assert threat.residual == threat.rating
    assert f"{REPUDIATION}@orders/api: treated, accept, risk MEDIUM" in analysis.text()
    entry.verify(Verification(evidence=["TEST-1"]))
    assert analysis_problems(shop.model, shop.assessment) == [
        f"assessment entry '{REPUDIATION}@orders/api': 'accept' can't be verified,"
        " there is nothing to implement"
    ]


def test_an_elimination_of_a_present_threat_is_treated_with_the_lowest_level() -> None:
    shop = fresh_shop()
    shop.assessment.entries[1].treat(
        Eliminate("Orders go over TLS.", change_reference="ADR-12")
    )
    analysis = analyze(shop.model, shop.assessment)
    threat = analysis.threat(f"{DISCLOSURE}@f-order")
    assert threat.status is Status.TREATED
    assert threat.residual is not None and threat.residual.level is RiskLevel.NONE
    assert threat.treatment is not None
    assert threat.treatment.change_reference == "ADR-12"
    assert analysis.eliminated == ()
    assert (
        f"{DISCLOSURE}@f-order: treated, eliminate, risk HIGH -> NONE"
        in analysis.text()
    )


def test_an_elimination_survives_its_threat_but_other_entries_do_not() -> None:
    shop = fresh_shop()
    shop.assessment.entries[1].treat(
        Eliminate("Orders go over TLS.", change_reference="ADR-12")
    )
    shop.f_order.props.encrypted = True
    analysis = analyze(shop.model, shop.assessment)
    assert [t.id for t in analysis.threats] == [
        f"{SPOOFING}@customer",
        f"{REPUDIATION}@orders/api",
    ]
    (gone,) = analysis.eliminated
    assert gone.id == f"{DISCLOSURE}@f-order"
    assert (gone.rule_id, gone.element_id) == (DISCLOSURE, "f-order")
    assert gone.status is Status.ELIMINATED
    assert gone.treatment.change_reference == "ADR-12"
    assert gone.rating is not None and gone.rating.level is RiskLevel.HIGH
    assert gone.residual is not None and gone.residual.level is RiskLevel.NONE
    assert gone.verification is None
    orphan = analysis.orphans[0]
    assert orphan.threat_id == f"{TAMPERING}@f-order"
    assert orphan.reason is OrphanReason.NO_MATCH
    lines = analysis.text().splitlines()
    assert lines[2] == f"eliminated {DISCLOSURE}@f-order: ADR-12"
    assert lines[3].startswith(f"orphaned {TAMPERING}@f-order: ")


def test_an_elimination_without_a_rating_shows_the_residual_risk() -> None:
    shop = fresh_shop()
    shop.assessment.threat(f"{DISCLOSURE}@f-debug-port").treat(
        Eliminate("Removed the port.", change_reference="ADR-13")
    )
    shop.assessment.threat(f"{REPUDIATION}@orders/api").treat(
        Eliminate("Audit log added.", change_reference="ADR-14")
    )
    analysis = analyze(shop.model, shop.assessment)
    (gone,) = analysis.eliminated
    assert gone.rating is None
    assert gone.residual is not None and gone.residual.level is RiskLevel.NONE
    threat = analysis.threat(f"{REPUDIATION}@orders/api")
    assert (
        str(threat)
        == f"{REPUDIATION}@orders/api: treated, eliminate, residual risk NONE"
    )


def test_an_unset_value_keeps_the_assessed_threat_undecided() -> None:
    shop = fresh_shop()
    shop.f_confirm.props.__dict__.pop("encrypted")
    shop.assessment.threat(three_rules.flow_tampering, shop.f_confirm).rate(
        SimpleRating(level=RiskLevel.LOW)
    )
    analysis = analyze(shop.model, shop.assessment)
    threat = analysis.threat(f"{TAMPERING}@f-confirm")
    assert (threat.status, threat.undecided) == (Status.RATED, True)
    assert str(threat) == (
        f"{TAMPERING}@f-confirm: rated, risk LOW (undecided: information is missing)"
    )
    shop.f_confirm.props.encrypted = True
    analysis = analyze(shop.model, shop.assessment)
    orphan = next(o for o in analysis.orphans if o.threat_id.endswith("@f-confirm"))
    assert orphan.reason is OrphanReason.NO_MATCH


def test_a_scale_from_another_enum_is_a_problem() -> None:
    shop = fresh_shop()
    shop.assessment.threat(three_rules.flow_tampering, shop.f_order).rate(
        SimpleRating(level=Level.HIGH)  # pyright: ignore[reportArgumentType]
    )
    assert analysis_problems(shop.model, shop.assessment) == [
        f"assessment entry '{TAMPERING}@f-order', rating, factor 'level': expected"
        " RiskLevel, got <Level.HIGH: 3>"
    ]


def test_a_string_that_is_no_threat_id_is_a_problem() -> None:
    shop = fresh_shop()
    shop.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.HIGH))
    assert analysis_problems(shop.model, shop.assessment) == [
        "assessment entry 'STRIDE.T.flow-tampering': not a threat ID, expected"
        " '<rule-id>@<element-id>'"
    ]


def test_core_problems_are_collected_with_the_lowering_problems_of_the_model() -> None:
    shop = fresh_shop()
    shop.assessment.threat("STRIDE.T.flow-tampering@orders/db")  # records nothing
    shop.assessment.threat("a@b").not_applicable("")
    assert analysis_problems(shop.model, shop.assessment) == [
        "assessment entry 'STRIDE.T.flow-tampering@orders/db': records nothing",
        "assessment entry 'a@b': the justification is empty",
    ]


def test_a_model_without_a_profile_rates_with_the_simple_scheme() -> None:
    entity = Process("p", "P")
    model = Model("m", "M", elements=[entity])
    assessment = Assessment(model)
    assessment.threat("r@p").rate(SimpleRating(level=RiskLevel.LOW))
    ir = lower(model, assessment)
    assert ir["rating_scheme"] == {
        "id": "threatweaver.rating.simple",
        "kind": "composed",
        "levels": "threatweaver.rating.RiskLevel",
        "factors": [{"name": "level", "scale": "threatweaver.rating.RiskLevel"}],
        "level": {"op": "factor", "name": "level"},
        "value": None,
    }
    assert [orphan.threat_id for orphan in analyze(model, assessment).orphans] == [
        "r@p"
    ]


# -- problems found while lowering ----------------------------------------------


def test_an_assessment_of_another_model() -> None:
    shop = fresh_shop()
    other = Model("other", "Other")
    assert lowering_problems(shop.model, Assessment(other)) == [
        "the assessment was created for model 'other', not for 'shop'"
    ]


def test_an_element_object_that_is_not_part_of_the_model() -> None:
    shop = fresh_shop()
    stray = Flow("f-old", "Old", shop.customer, shop.api)
    shop.assessment.threat(three_rules.flow_tampering, stray).rate(
        SimpleRating(level=RiskLevel.LOW)
    )
    assert lowering_problems(shop.model, shop.assessment) == [
        "assessment entry 'STRIDE.T.flow-tampering@f-old': element 'f-old' is not part"
        " of the model"
    ]


def test_an_element_inside_a_component_gets_its_full_id() -> None:
    shop = fresh_shop()
    inner = Process("inner", "Inner")
    Component("loose", "Loose", elements=[inner])
    shop.assessment.threat(three_rules.spoofing, inner).not_applicable("No.")  # pyright: ignore[reportArgumentType]
    assert lowering_problems(shop.model, shop.assessment) == [
        "assessment entry 'STRIDE.S.external-entity@loose/inner': element"
        " 'loose/inner' is not part of the model"
    ]


def test_a_rule_object_that_is_not_in_the_profile() -> None:
    shop = fresh_shop()
    old = Rule(id="STRIDE.T.old-rule", target=Flow, title="Old")
    shop.assessment.threat(old, shop.f_order).rate(SimpleRating(level=RiskLevel.LOW))
    assert lowering_problems(shop.model, shop.assessment) == [
        "assessment entry 'STRIDE.T.old-rule@f-order': rule 'STRIDE.T.old-rule' is"
        " not in the profile 'shop'"
    ]


def test_a_rule_object_in_a_model_without_a_profile() -> None:
    process = Process("p", "P")
    model = Model("m", "M", elements=[process])
    assessment = Assessment(model)
    rule = Rule(id="r", target=Process, title="t")
    assessment.threat(rule, process).not_applicable("No.")
    assert lowering_problems(model, assessment) == [
        "assessment entry 'r@p': rule 'r' is not in a profile, the model has none"
    ]


def test_a_method_called_twice() -> None:
    shop = fresh_shop()
    entry = shop.assessment.threat("a@b")
    entry.rate(SimpleRating(level=RiskLevel.LOW)).rate(
        SimpleRating(level=RiskLevel.LOW)
    )
    entry.treat(Accept("one")).treat(Accept("two"))
    entry.verify(Verification(["a"])).verify(Verification(["b"]))
    entry.not_applicable("one").duplicate_of("c@d", "two")
    assert lowering_problems(shop.model, shop.assessment) == [
        "assessment entry 'a@b': rated twice",
        "assessment entry 'a@b': treated twice",
        "assessment entry 'a@b': verified twice",
        "assessment entry 'a@b': triaged twice",
    ]


class MatrixRating(Rating):
    likelihood: RiskLevel


def test_a_rating_class_of_another_scheme() -> None:
    shop = fresh_shop()
    shop.assessment.threat("a@b").rate(
        cast("Any", MatrixRating(likelihood=RiskLevel.LOW))
    )
    shop.assessment.threat("c@d").rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Mitigate("m", residual=cast("Any", MatrixRating(likelihood=RiskLevel.LOW)))
    )
    assert lowering_problems(shop.model, shop.assessment) == [
        "assessment entry 'a@b': MatrixRating is not a rating of the scheme"
        " 'threatweaver.rating.simple'",
        "assessment entry 'c@d': MatrixRating is not a residual of the scheme"
        " 'threatweaver.rating.simple'",
    ]


def test_a_wrong_rating_type_in_a_model_without_a_profile() -> None:
    process = Process("p", "P")
    model = Model("m", "M", elements=[process])
    assessment = Assessment(model)
    assessment.threat("r@p").rate(cast("Any", RiskLevel.LOW))
    assert lowering_problems(model, assessment) == [
        "assessment entry 'r@p': RiskLevel is not a rating of the scheme"
        " 'threatweaver.rating.simple'"
    ]


def test_a_rating_value_that_is_no_scale_member() -> None:
    shop = fresh_shop()
    shop.assessment.threat("a@b").rate(SimpleRating(level=cast("Any", 3))).treat(
        Mitigate("m", residual=SimpleResidual(level=Rated(cast("Any", Level.LOW))))
    )
    assert lowering_problems(shop.model, shop.assessment) == [
        "assessment entry 'a@b', rating, factor 'level': expected RiskLevel, got 3",
        "assessment entry 'a@b', residual, factor 'level': expected RiskLevel, got"
        " <Level.LOW: 1>",
    ]


def test_a_control_that_no_element_has() -> None:
    shop = fresh_shop()
    unattached = Control("tls", "TLS")
    shop.assessment.threat("a@b").rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Mitigate(
            "m",
            controls=[shop.order_signing, unattached],
            residual=SimpleRating.residual(),
        )
    )
    assert lowering_problems(shop.model, shop.assessment) == [
        "assessment entry 'a@b': control 'tls' is not attached to any element of the"
        " model"
    ]


def test_a_string_where_a_list_of_strings_is_expected() -> None:
    shop = fresh_shop()
    shop.assessment.threat("a@b").rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("a", references="SEC-1")
    ).verify(Verification(evidence="TEST-42"))
    assert lowering_problems(shop.model, shop.assessment) == [
        "assessment entry 'a@b', treatment: references must be a list of strings, got"
        " 'SEC-1'",
        "assessment entry 'a@b', verification: evidence must be a list of strings, got"
        " 'TEST-42'",
    ]


class Fractions(Scale):
    HALF = 0.5
    ONE = 1


class FractionRating(Rating):
    level: Fractions


def test_a_scale_with_values_that_are_not_integers() -> None:
    scheme = RatingScheme(
        id="test.fractions",
        kind="composed",
        level="level",
        levels=Fractions,
        factors={"level": Fractions},
        rating=FractionRating,
        residual=SimpleResidual,
    )
    process = Process("p", "P")
    model = Model(
        "m", "M", elements=[process], profile=Profile("p", rating_scheme=scheme)
    )
    assert lowering_problems(model) == [
        "scale 'test_assessment.Fractions': the member values must be integers, they"
        " are the weights"
    ]


def test_a_verification_date_that_is_a_string_is_left_to_the_core() -> None:
    shop = fresh_shop()
    shop.assessment.entries[0].verifications[0] = Verification(
        ["TEST-117"], date=cast("Any", "2027-13-01")
    )
    assert analysis_problems(shop.model, shop.assessment) == [
        f"assessment entry '{TAMPERING}@f-order': '2027-13-01' is not a date"
        " (YYYY-MM-DD)"
    ]


def test_a_date_in_year_zero_is_a_problem_not_a_crash_when_reading() -> None:
    shop = fresh_shop()
    shop.assessment.entries[0].verifications[0] = Verification(
        ["TEST-117"], date=cast("Any", "0000-01-15")
    )
    with pytest.raises(ModelError) as info:
        analyze(shop.model, shop.assessment)
    assert "'0000-01-15' is not a date (YYYY-MM-DD)" in info.value.problems[0]


def test_problems_are_collected_not_stopped_at_the_first() -> None:
    shop = fresh_shop()
    entry: Entry = shop.assessment.threat("a@b")
    entry.rate(SimpleRating(level=RiskLevel.LOW)).rate(
        SimpleRating(level=RiskLevel.LOW)
    )
    shop.assessment.threat(
        three_rules.flow_tampering, Flow("f-old", "Old", shop.customer, shop.api)
    )
    shop.assessment.threat("c@d").verify(Verification(evidence="x"))
    assert len(lowering_problems(shop.model, shop.assessment)) == 3


def test_the_simple_scheme_is_the_scheme_of_the_example_profile() -> None:
    assert web_shop.profile is not None
    assert web_shop.profile.rating_scheme is simple


def test_an_orphaned_duplicate_still_gets_three_suggestions() -> None:
    rule = Rule(id="r", target=Process, title="t")
    elements = [Process(id, "P") for id in ("a", "b", "c", "d")]
    model = Model("m", "M", elements=elements, profile=Profile("p", rules=[rule]))
    assessment = Assessment(model)
    # All four are one edit away from `x`, and the entry is about the first.
    assessment.threat("r@a").duplicate_of("r@x", "Same.")
    (orphan,) = analyze(model, assessment).orphans
    assert orphan.reason is OrphanReason.UNKNOWN_DUPLICATE_TARGET
    assert orphan.suggestions == ("r@b", "r@c", "r@d")
