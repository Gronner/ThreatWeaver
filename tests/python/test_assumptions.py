"""Assumptions: the model, their lowering, the treatments that rely on them."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, cast

import pytest

import three_rules
from helpers import TWIN, analysis_problems, duplicate_id, lowering_problems
from threatweaver import (
    Accept,
    Analysis,
    Assessment,
    Asset,
    Assumption,
    AssumptionStatus,
    AssumptionView,
    Boundary,
    Component,
    Control,
    Eliminate,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    Lint,
    LintConfig,
    LintError,
    LintLevel,
    Mitigate,
    Model,
    ModelError,
    Process,
    SimpleRating,
    Transfer,
    Treatment,
    analyze,
)
from threatweaver._lower import IR, lower
from threatweaver.rating import RiskLevel

SPOOFING = "STRIDE.S.external-entity@customer"
TAMPERING = "STRIDE.T.flow-tampering@f-order"


@dataclass
class Shop:
    """A small model with one element of every kind an assumption relates to."""

    model: Model
    assessment: Assessment
    customer: ExternalEntity
    api: Process
    f_order: Flow[FlowProps]
    orders: Asset
    internet: Boundary
    signing: Control
    component: Component
    worker: Process


def shop(*assumptions: Assumption) -> Shop:
    signing = Control("signing", "Signed orders")
    orders = Asset("orders", "Orders", confidentiality=Level.LOW)
    customer = ExternalEntity("customer", "Customer")
    api = Process("api", "API", controls=[signing])
    f_order = Flow(
        "f-order",
        "Order",
        customer,
        api,
        data=[orders],
        props=FlowProps(encrypted=False),
    )
    worker = Process("worker", "Worker")
    component = Component("jobs", "Jobs", elements=[worker])
    internet = Boundary("internet", "Internet", [customer])
    model = Model(
        "shop",
        "Shop",
        profile=three_rules.profile,
        flows=[f_order],
        components=[component],
        boundaries=[internet],
        assumptions=list(assumptions),
    )
    return Shop(
        model=model,
        assessment=Assessment(model),
        customer=customer,
        api=api,
        f_order=f_order,
        orders=orders,
        internet=internet,
        signing=signing,
        component=component,
        worker=worker,
    )


def assumption_ir(ir: IR, id: str) -> dict[str, Any]:
    return next(item for item in ir["assumptions"] if item["id"] == id)


# -- the model -----------------------------------------------------------------


def test_an_assumption_is_unvalidated_and_relates_to_nothing_by_default() -> None:
    assumption = Assumption("vpn-only", "VPN only")
    assert assumption.status is AssumptionStatus.UNVALIDATED
    assert (assumption.description, assumption.relates_to) == ("", [])
    assert tuple(assumption.evidence) == ()
    assert repr(assumption) == "Assumption('vpn-only')"
    assert [status.value for status in AssumptionStatus] == [
        "unvalidated",
        "validated",
        "invalid",
    ]


def test_a_model_without_assumptions_has_an_empty_list() -> None:
    ir = lower(shop().model)
    assert ir["assumptions"] == []


def test_an_assumption_is_lowered_with_its_related_ids_split_by_kind() -> None:
    plain = shop()
    vpn = Assumption(
        "vpn-only",
        "VPN only",
        status=AssumptionStatus.VALIDATED,
        description="The API is only reachable through the VPN.",
        relates_to=[
            plain.worker,
            plain.f_order,
            plain.internet,
            plain.customer,
            plain.api,
            plain.signing,
            plain.orders,
            plain.component,
            plain.api,  # the same object twice is fine
        ],
        evidence=["NET-12", "ADR-3"],
    )
    plain.model.assumptions.append(vpn)
    assert assumption_ir(lower(plain.model), "vpn-only") == {
        "id": "vpn-only",
        "name": "VPN only",
        "description": "The API is only reachable through the VPN.",
        "status": "validated",
        "elements": ["api", "customer", "f-order", "jobs", "jobs/worker"],
        "boundaries": ["internet"],
        "assets": ["orders"],
        "controls": ["signing"],
        "evidence": ["NET-12", "ADR-3"],
    }


def test_every_status_is_lowered_and_the_list_is_sorted_by_id() -> None:
    model = shop(
        Assumption("c", "C", status=AssumptionStatus.INVALID),
        Assumption("a", "A"),
        Assumption("b", "B", status=AssumptionStatus.VALIDATED),
    ).model
    assert [(item["id"], item["status"]) for item in lower(model)["assumptions"]] == [
        ("a", "unvalidated"),
        ("b", "validated"),
        ("c", "invalid"),
    ]


def test_only_assumptions_passed_to_the_model_are_part_of_it() -> None:
    plain = shop()
    stray = Assumption("stray", "Stray", relates_to=[plain.api])
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.", assumptions=[stray])
    )
    assert lowering_problems(plain.model, plain.assessment) == [
        f"assessment entry '{TAMPERING}': assumption 'stray' is not part of the model"
    ]


# -- lowering problems ------------------------------------------------------------


def test_two_assumptions_with_the_same_id() -> None:
    model = shop(Assumption("vpn", "One"), Assumption("vpn", "Two")).model
    assert lowering_problems(model) == [duplicate_id("assumption", "vpn")]


def test_the_same_assumption_object_twice_is_fine() -> None:
    vpn = Assumption("vpn", "VPN")
    assert [item["id"] for item in lower(shop(vpn, vpn).model)["assumptions"]] == [
        "vpn"
    ]


def test_an_assumption_id_may_equal_an_element_id() -> None:
    model = shop(Assumption("api", "API")).model
    assert [item["id"] for item in lower(model)["assumptions"]] == ["api"]


def test_something_that_is_not_an_assumption_in_the_model() -> None:
    model = shop().model
    model.assumptions.append(cast("Any", "vpn"))
    assert lowering_problems(model) == ["'vpn' is not an assumption"]


def test_a_status_that_is_not_an_assumption_status() -> None:
    vpn = Assumption("vpn", "VPN", status=cast("Any", "validated"))
    assert lowering_problems(shop(vpn).model) == [
        "assumption 'vpn': the status must be an AssumptionStatus, got 'validated'"
    ]


def test_related_objects_must_be_part_of_the_model() -> None:
    other = Process("other", "Other")
    loose = Component("loose", "Loose")
    hidden = Boundary("hidden", "Hidden")
    secret = Asset("secret", "Secret")
    unattached = Control("tls", "TLS")
    vpn = Assumption(
        "vpn",
        "VPN",
        relates_to=[
            other,
            loose,
            hidden,
            secret,
            unattached,
            cast("Any", "api"),
        ],
    )
    assert lowering_problems(shop(vpn).model) == [
        "assumption 'vpn': element 'other' is not part of the model",
        "assumption 'vpn': component 'loose' is not part of the model",
        "assumption 'vpn': boundary 'hidden' is not part of the model",
        "assumption 'vpn': asset 'secret' is not part of the model",
        "assumption 'vpn': control 'tls' is not part of the model",
        "assumption 'vpn': 'api' is not a model element",
    ]


def test_relating_to_an_element_does_not_add_it_to_the_model() -> None:
    other = Process("other", "Other")
    plain = shop(Assumption("vpn", "VPN", relates_to=[other]))
    with pytest.raises(ModelError):
        lower(plain.model)
    assert "other" not in {element.id for element in plain.model.elements}


def test_evidence_must_be_a_list_of_strings() -> None:
    vpn = Assumption("vpn", "VPN", evidence="NET-12")
    assert lowering_problems(shop(vpn).model) == [
        "assumption 'vpn': evidence must be a list of strings, got 'NET-12'"
    ]


# -- treatments --------------------------------------------------------------------


def test_every_treatment_takes_assumptions() -> None:
    vpn = Assumption("vpn", "VPN")
    residual = SimpleRating.residual()
    treatments = [
        Accept("a", assumptions=[vpn]),
        Mitigate("m", residual=residual, assumptions=[vpn]),
        Transfer("t", assumptions=[vpn]),
        Eliminate("e", change_reference="ADR-1", assumptions=[vpn]),
    ]
    assert all(list(treatment.assumptions) == [vpn] for treatment in treatments)
    assert Accept("a").assumptions == ()


def treatments(vpn: Assumption, pki: Assumption) -> list[Treatment]:
    """One treatment of each kind, relying on both assumptions."""
    both = [vpn, pki]
    return [
        Accept("a", assumptions=both),
        Mitigate("m", residual=SimpleRating.residual(), assumptions=both),
        Transfer("t", assumptions=both),
        Eliminate("e", change_reference="ADR-1", assumptions=both),
    ]


@pytest.mark.parametrize("kind", ["accept", "mitigate", "transfer", "eliminate"])
def test_treatment_assumptions_are_lowered_as_sorted_ids(kind: str) -> None:
    vpn = Assumption("vpn", "VPN")
    pki = Assumption("pki", "PKI")
    plain = shop(vpn, pki)
    treatment = next(item for item in treatments(vpn, pki) if item.kind == kind)
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        treatment
    )
    entry = lower(plain.model, plain.assessment)["assessment"][0]
    assert entry["treatment"]["kind"] == kind
    assert entry["treatment"]["assumptions"] == ["pki", "vpn"]


def test_a_treatment_without_assumptions_has_an_empty_list() -> None:
    plain = shop()
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.")
    )
    entry = lower(plain.model, plain.assessment)["assessment"][0]
    assert entry["treatment"]["assumptions"] == []


def test_something_that_is_not_an_assumption_in_a_treatment() -> None:
    plain = shop()
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.", assumptions=[cast("Any", "vpn")])
    )
    assert lowering_problems(plain.model, plain.assessment) == [
        f"assessment entry '{TAMPERING}': 'vpn' is not an assumption"
    ]


def test_an_assumption_listed_twice_is_found_by_the_core() -> None:
    vpn = Assumption("vpn", "VPN")
    plain = shop(vpn)
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.", assumptions=[vpn, vpn, vpn])
    )
    entry = lower(plain.model, plain.assessment)["assessment"][0]
    assert entry["treatment"]["assumptions"] == ["vpn", "vpn", "vpn"]
    assert analysis_problems(plain.model, plain.assessment) == [
        f"assessment entry '{TAMPERING}': assumption 'vpn' is listed twice"
    ]


def test_several_treatments_may_rely_on_one_assumption() -> None:
    vpn = Assumption("vpn", "VPN", status=AssumptionStatus.VALIDATED)
    plain = shop(vpn)
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.", assumptions=[vpn])
    )
    plain.assessment.threat(SPOOFING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.", assumptions=[vpn])
    )
    analyze(plain.model, plain.assessment)


def test_problems_with_assumptions_are_collected_with_the_others() -> None:
    vpn = Assumption("vpn", "VPN", evidence="NET-1")
    plain = shop(vpn, Assumption("vpn", "Other"))
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.", assumptions=[Assumption("gone", "Gone")])
    )
    assert lowering_problems(plain.model, plain.assessment) == [
        duplicate_id("assumption", "vpn"),
        "assumption 'vpn': evidence must be a list of strings, got 'NET-1'",
        f"assessment entry '{TAMPERING}': assumption 'gone' is not part of the model",
    ]


# -- results -----------------------------------------------------------------------


def relying(status: AssumptionStatus) -> tuple[Shop, Assumption]:
    """The shop with an assumption of `status` that a mitigation relies on."""
    pki = Assumption("pki", "PKI", status=status, evidence=["PKI-1"])
    plain = shop(pki)
    pki.relates_to.append(plain.f_order)
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.HIGH)).treat(
        Mitigate(
            "Orders are signed.",
            controls=[plain.signing],
            residual=SimpleRating.residual(level=RiskLevel.LOW),
            assumptions=[pki],
        )
    )
    return plain, pki


def run(plain: Shop) -> Analysis:
    return analyze(plain.model, plain.assessment, raise_on_deny=False)


def test_without_assumptions_the_views_are_empty() -> None:
    plain = shop()
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.")
    )
    analysis = run(plain)
    assert analysis.assumptions == ()
    threat = analysis.threat(TAMPERING)
    assert threat.treatment is not None
    assert threat.treatment.assumptions == ()
    assert not any(threat.relies_on_invalid_assumption for threat in analysis.threats)


@pytest.mark.parametrize("status", list(AssumptionStatus))
def test_the_assumption_view_of_each_status(status: AssumptionStatus) -> None:
    plain, _ = relying(status)
    analysis = run(plain)
    view = AssumptionView(
        id="pki",
        name="PKI",
        description="",
        status=status,
        elements=("f-order",),
        boundaries=(),
        assets=(),
        controls=(),
        evidence=("PKI-1",),
        threats=(TAMPERING,),
    )
    assert analysis.assumptions == (view,)
    threat = analysis.threat(TAMPERING)
    assert threat.treatment is not None
    assert threat.treatment.assumptions == (view,)
    assert threat.relies_on_invalid_assumption is (status is AssumptionStatus.INVALID)


@pytest.mark.parametrize("first", ["threats", "eliminated", "assumptions"])
def test_all_treatments_share_the_view_of_an_assumption(first: str) -> None:
    plain, pki = relying(AssumptionStatus.VALIDATED)
    plain.assessment.threat(SPOOFING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.", assumptions=[pki])
    )
    plain.assessment.threat("STRIDE.I.unencrypted-flow@f-debug").treat(
        Eliminate("Removed.", change_reference="ADR-12", assumptions=[pki])
    )
    analysis = run(plain)
    getattr(analysis, first)
    (view,) = analysis.assumptions
    (eliminated,) = analysis.eliminated
    treatments = [threat.treatment for threat in analysis.threats if threat.treatment]
    assert len(treatments) == 2
    for treatment in (*treatments, eliminated.treatment):
        (shared,) = treatment.assumptions
        assert shared is view


def test_the_flag_does_not_change_the_status() -> None:
    plain, _ = relying(AssumptionStatus.INVALID)
    analysis = run(plain)
    threat = analysis.threat(TAMPERING)
    assert threat.status.value == "treated"
    assert threat.relies_on_invalid_assumption


def test_the_text_marks_a_threat_that_relies_on_an_invalid_assumption() -> None:
    plain, pki = relying(AssumptionStatus.INVALID)
    line = f"{TAMPERING}: treated, mitigate, risk HIGH -> LOW"
    assert str(run(plain).threat(TAMPERING)) == (
        f"{line} (relies on an invalid assumption)"
    )
    pki.status = AssumptionStatus.VALIDATED
    assert str(run(plain).threat(TAMPERING)) == line


def test_an_eliminated_threat_carries_the_flag() -> None:
    pki = Assumption("pki", "PKI", status=AssumptionStatus.INVALID)
    plain = shop(pki)
    gone = "STRIDE.I.unencrypted-flow@f-debug"
    plain.assessment.threat(gone).treat(
        Eliminate("Removed.", change_reference="ADR-12", assumptions=[pki])
    )
    analysis = run(plain)
    (eliminated,) = analysis.eliminated
    assert eliminated.relies_on_invalid_assumption
    assert [view.id for view in eliminated.treatment.assumptions] == ["pki"]
    assert analysis.assumptions[0].threats == (gone,)
    assert str(eliminated) == (
        f"eliminated {gone}: ADR-12 (relies on an invalid assumption)"
    )


def test_assumption_views_are_sorted_and_list_the_relying_threats_in_order() -> None:
    vpn = Assumption("vpn", "VPN", status=AssumptionStatus.VALIDATED)
    alone = Assumption("alone", "Alone")
    plain = shop(vpn, alone)
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.", assumptions=[vpn])
    )
    plain.assessment.threat(SPOOFING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.", assumptions=[vpn])
    )
    analysis = run(plain)
    assert [(view.id, view.threats) for view in analysis.assumptions] == [
        ("alone", ()),
        ("vpn", (SPOOFING, TAMPERING)),
    ]
    assert all(
        isinstance(view.status, AssumptionStatus) for view in analysis.assumptions
    )


# -- every treatment kind, existing threats and lint levels --------------------


@pytest.mark.parametrize("kind", ["accept", "mitigate", "transfer", "eliminate"])
def test_every_treatment_kind_flags_a_threat_that_relies_on_an_invalid_one(
    kind: str,
) -> None:
    pki = Assumption("pki", "PKI", status=AssumptionStatus.INVALID)
    plain = shop(pki)
    treatment = next(
        item
        for item in [
            Accept("a", assumptions=[pki]),
            Mitigate("m", residual=SimpleRating.residual(), assumptions=[pki]),
            Transfer("t", assumptions=[pki]),
            Eliminate("e", change_reference="ADR-1", assumptions=[pki]),
        ]
        if item.kind == kind
    )
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        treatment
    )
    analysis = run(plain)
    threat = analysis.threat(TAMPERING)
    assert threat.treatment is not None
    assert threat.treatment.kind == kind
    assert threat.relies_on_invalid_assumption
    assert analysis.assumptions[0].threats == (TAMPERING,)
    (finding,) = [
        finding
        for finding in analysis.lints
        if finding.lint is Lint.TREATMENT_RELIES_ON_INVALID_ASSUMPTION
    ]
    assert (finding.threats, finding.assumptions) == ((TAMPERING,), ("pki",))
    assert f"the '{kind}' treatment" in finding.message


def test_eliminating_a_threat_that_still_exists_is_a_threat_not_an_elimination() -> (
    None
):
    pki = Assumption("pki", "PKI", status=AssumptionStatus.INVALID)
    plain = shop(pki)
    plain.assessment.threat(TAMPERING).treat(
        Eliminate("Removed.", change_reference="ADR-12", assumptions=[pki])
    )
    analysis = run(plain)
    assert analysis.eliminated == ()
    assert analysis.threat(TAMPERING).relies_on_invalid_assumption
    assert analysis.assumptions[0].threats == (TAMPERING,)
    with pytest.raises(LintError) as info:
        analyze(plain.model, plain.assessment)
    assert [finding.threats for finding in info.value.findings] == [(TAMPERING,)]


def test_a_lookalike_with_the_same_id_is_not_the_assumption_of_the_model() -> None:
    # References are objects, not IDs: the model's own object has to be used.
    plain = shop(Assumption("vpn", "VPN"))
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.", assumptions=[Assumption("vpn", "VPN")])
    )
    assert lowering_problems(plain.model, plain.assessment) == [
        f"assessment entry '{TAMPERING}': assumption 'vpn' is not part of the model"
        f"{TWIN}"
    ]


def test_the_flag_does_not_depend_on_the_level_of_the_lint() -> None:
    pki = Assumption("pki", "PKI", status=AssumptionStatus.INVALID)
    plain = shop(pki)
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.", assumptions=[pki])
    )
    config = LintConfig(
        levels={Lint.TREATMENT_RELIES_ON_INVALID_ASSUMPTION: LintLevel.ALLOW}
    )
    analysis = analyze(plain.model, plain.assessment, lints=config)
    assert analysis.threat(TAMPERING).relies_on_invalid_assumption
    assert not any(
        finding.lint is Lint.TREATMENT_RELIES_ON_INVALID_ASSUMPTION
        for finding in analysis.lints
    )


def test_a_model_without_an_assessment_lists_assumptions_nothing_relies_on() -> None:
    plain = shop(
        Assumption("vpn", "VPN", status=AssumptionStatus.INVALID),
        Assumption("pki", "PKI"),
    )
    analysis = analyze(plain.model)
    assert [(view.id, view.threats) for view in analysis.assumptions] == [
        ("pki", ()),
        ("vpn", ()),
    ]
    assert not any(threat.relies_on_invalid_assumption for threat in analysis.threats)
    # No treatment relies on the invalid one, so nothing is denied.
    assert analysis.eliminated == ()


# -- wrong and repeated items --------------------------------------------------


def test_a_stray_assumption_listed_twice_is_reported_once() -> None:
    plain = shop()
    stray = Assumption("stray", "Stray")
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.", assumptions=[stray, stray, cast("Any", "x"), cast("Any", "x")])
    )
    assert lowering_problems(plain.model, plain.assessment) == [
        f"assessment entry '{TAMPERING}': assumption 'stray' is not part of the model",
        f"assessment entry '{TAMPERING}': 'x' is not an assumption",
    ]


def test_a_string_instead_of_a_list_of_assumptions() -> None:
    plain = shop(Assumption("vpn", "VPN"))
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.", assumptions=cast("Any", "vpn"))
    )
    assert lowering_problems(plain.model, plain.assessment) == [
        f"assessment entry '{TAMPERING}': 'vpn' is not an assumption"
    ]


def test_evidence_is_copied() -> None:
    evidence = ["a"]
    assumption = Assumption("vpn", "VPN", evidence=evidence)
    evidence.append("b")
    assert list(assumption.evidence) == ["a"]


class Awkward:
    """An object whose comparison fails."""

    def __eq__(self, other: object) -> bool:
        raise RuntimeError("no comparison")

    __hash__ = object.__hash__

    def __repr__(self) -> str:
        return "Awkward()"


def test_wrong_items_are_not_compared_with_their_eq() -> None:
    plain = shop()
    first, second = cast("Any", Awkward()), cast("Any", Awkward())
    plain.assessment.threat(TAMPERING).rate(SimpleRating(level=RiskLevel.LOW)).treat(
        Accept("Fine.", assumptions=[first, second])
    )
    assert lowering_problems(plain.model, plain.assessment) == [
        f"assessment entry '{TAMPERING}': Awkward() is not an assumption"
    ]
