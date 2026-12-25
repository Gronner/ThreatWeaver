"""Manual threats: the model, their lowering and the threats they produce."""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from typing import Any, cast

import three_rules
from helpers import analysis_problems, duplicate_id, lowering_problems
from threatweaver import (
    Analysis,
    Assessment,
    Asset,
    Boundary,
    Component,
    Control,
    ControlState,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    ManualThreat,
    Mitigate,
    Model,
    OrphanReason,
    Process,
    SimpleRating,
    Status,
    Stride,
    Verification,
    analyze,
)
from threatweaver._lower import IR, lower
from threatweaver.assessment import Eliminate
from threatweaver.rating import RiskLevel

TAMPERING = "STRIDE.T.flow-tampering@f-order"


@dataclass
class Shop:
    model: Model
    customer: ExternalEntity
    api: Process
    f_order: Flow[FlowProps]
    worker: Process


def shop(*threats: ManualThreat, profile: bool = True) -> Shop:
    orders = Asset("orders", "Orders", confidentiality=Level.LOW)
    customer = ExternalEntity("customer", "Customer")
    api = Process("api", "API")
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
    model = Model(
        "shop",
        "Shop",
        profile=three_rules.profile if profile else None,
        flows=[f_order],
        components=[component],
        boundaries=[Boundary("internet", "Internet", [customer])],
        threats=list(threats),
    )
    return Shop(model, customer, api, f_order, worker)


def manual_ir(ir: IR) -> list[dict[str, Any]]:
    return ir["manual_threats"]


# -- the model -----------------------------------------------------------------


def test_a_manual_threat_has_defaults_and_a_repr() -> None:
    api = Process("api", "API")
    threat = ManualThreat("supply-chain", "Compromised dependency", element=api)
    assert threat.element is api
    assert (threat.description, threat.category) == ("", None)
    assert list(threat.references) == []
    assert repr(threat) == "ManualThreat('supply-chain')"


def test_references_are_copied() -> None:
    references = ["CAPEC-538"]
    threat = ManualThreat(
        "x", "X", element=Process("api", "API"), references=references
    )
    references.append("CWE-1357")
    assert list(threat.references) == ["CAPEC-538"]


def test_the_threats_of_a_model_are_copied() -> None:
    threats = [ManualThreat("x", "X", element=Process("api", "API"))]
    plain = Model("m", "M", threats=threats)
    threats.clear()
    assert len(plain.threats) == 1


def test_a_model_without_manual_threats_has_an_empty_list() -> None:
    assert manual_ir(lower(shop().model)) == []


# -- lowering ------------------------------------------------------------------


def test_a_manual_threat_is_lowered() -> None:
    plain = shop()
    plain.model.threats.append(
        ManualThreat(
            "supply-chain",
            "Compromised dependency",
            element=plain.f_order,
            description="A {{ plain }} text.",
            category=Stride.TAMPERING,
            references=["CAPEC-538", "CWE-1357"],
        )
    )
    assert manual_ir(lower(plain.model)) == [
        {
            "id": "supply-chain",
            "element": "f-order",
            "title": "Compromised dependency",
            "description": "A {{ plain }} text.",
            "category": {
                "type": "enum",
                "id": "threatweaver.rules.Stride",
                "variant": "TAMPERING",
            },
            "addressed_by": [
                {
                    "type": "enum",
                    "id": "threatweaver.model.ControlKind",
                    "variant": "INTEGRITY",
                }
            ],
            "references": ["CAPEC-538", "CWE-1357"],
        }
    ]


def test_the_category_enum_is_lowered_with_the_threat() -> None:
    plain = shop(profile=False)
    plain.model.threats.append(
        ManualThreat("x", "X", element=plain.api, category=Stride.SPOOFING)
    )
    ir = lower(plain.model)
    assert "threatweaver.rules.Stride" in [enum["id"] for enum in ir["enums"]]


def test_a_manual_threat_in_a_component_names_the_full_element_id() -> None:
    plain = shop()
    plain.model.threats.append(ManualThreat("x", "X", element=plain.worker))
    assert manual_ir(lower(plain.model))[0]["element"] == "jobs/worker"


def test_manual_threats_are_sorted_by_id() -> None:
    plain = shop()
    for id in ["b", "C", "a"]:
        plain.model.threats.append(ManualThreat(id, id, element=plain.api))
    assert [item["id"] for item in manual_ir(lower(plain.model))] == ["C", "a", "b"]


def test_the_order_of_the_manual_threats_doesnt_change_the_ir() -> None:
    plain = shop()
    plain.model.threats.extend(
        ManualThreat(id, id, element=element)
        for id, element in [("b", plain.api), ("a", plain.f_order), ("c", plain.api)]
    )
    expected = json.dumps(lower(plain.model))
    plain.model.threats.reverse()
    assert json.dumps(lower(plain.model)) == expected


def test_the_same_manual_threat_object_twice_is_fine() -> None:
    plain = shop()
    threat = ManualThreat("x", "X", element=plain.api)
    plain.model.threats.extend([threat, threat])
    assert [item["id"] for item in manual_ir(lower(plain.model))] == ["x"]


def test_several_manual_threats_on_one_element() -> None:
    plain = shop()
    plain.model.threats.extend(
        [
            ManualThreat("a", "A", element=plain.api),
            ManualThreat("b", "B", element=plain.api),
        ]
    )
    ir = lower(plain.model)
    assert [(item["id"], item["element"]) for item in manual_ir(ir)] == [
        ("a", "api"),
        ("b", "api"),
    ]


def test_two_different_manual_threats_with_one_id_are_a_problem() -> None:
    plain = shop()
    other = Process("other", "Other")
    plain.model.elements.append(other)
    for element in [plain.api, other]:
        plain.model.threats[:] = [
            ManualThreat("x", "One", element=plain.api),
            ManualThreat("x", "Two", element=element),
        ]
        assert lowering_problems(plain.model) == [duplicate_id("manual threat", "x")]


def test_something_that_is_not_a_manual_threat_is_reported_once() -> None:
    plain = shop()
    plain.model.threats.extend([cast("Any", "x"), cast("Any", "x"), cast("Any", 3)])
    assert lowering_problems(plain.model) == [
        "'x' is not a manual threat",
        "3 is not a manual threat",
    ]


def test_a_string_instead_of_a_list_of_manual_threats() -> None:
    plain = Model("m", "M", threats=cast("Any", "supply"))
    assert lowering_problems(plain) == ["'supply' is not a manual threat"]


def test_the_element_must_be_an_element_of_the_model() -> None:
    plain = shop()
    other = Process("other", "Other")
    plain.model.threats.extend(
        [
            ManualThreat("a", "A", element=other),
            ManualThreat("b", "B", element=cast("Any", 3)),
            ManualThreat("c", "C", element=cast("Any", "api")),
            ManualThreat("d", "D", element=cast("Any", Component("loose", "Loose"))),
        ]
    )
    assert lowering_problems(plain.model) == [
        "manual threat 'a': element 'other' is not part of the model",
        "manual threat 'b': 3 is not an element",
        "manual threat 'c': 'api' is not an element",
        "manual threat 'd': Component('loose') is not an element",
    ]


def test_an_element_in_a_component_that_isnt_in_the_model() -> None:
    plain = shop()
    stray = Process("stray", "Stray")
    Component("loose", "Loose", elements=[stray])
    plain.model.threats.append(ManualThreat("x", "X", element=stray))
    assert lowering_problems(plain.model) == [
        "manual threat 'loose/x': element 'loose/stray' is not part of the model"
    ]


def test_references_must_be_a_list_of_strings() -> None:
    plain = shop()
    plain.model.threats.extend(
        [
            ManualThreat("a", "A", element=plain.api, references=cast("Any", "CWE-1")),
            ManualThreat("b", "B", element=plain.api, references=cast("Any", [1])),
        ]
    )
    assert lowering_problems(plain.model) == [
        "manual threat 'a': references must be a list of strings, got 'CWE-1'",
        "manual threat 'b': references must be a list of strings, got [1]",
    ]


def test_a_category_that_isnt_an_enum_value_is_reported_by_the_core() -> None:
    plain = shop()
    plain.model.threats.append(
        ManualThreat("x", "X", element=plain.api, category=cast("Any", "tampering"))
    )
    assert analysis_problems(plain.model) == [
        "manual threat 'x': the category must be an enum value, got str"
    ]


def test_the_core_reports_the_id_of_a_rule() -> None:
    plain = shop()
    plain.model.threats.append(
        ManualThreat("STRIDE.T.flow-tampering", "X", element=plain.api)
    )
    assert analysis_problems(plain.model) == [
        "manual threat 'STRIDE.T.flow-tampering': a rule has this ID"
    ]


def test_a_threat_inside_a_component_may_have_the_id_of_a_rule() -> None:
    # The component path tells the two threats apart.
    rule_id = three_rules.spoofing.id
    customer = ExternalEntity("customer", "Customer")
    model = Model(
        "m",
        "M",
        profile=three_rules.profile,
        components=[Component("shop", "Shop", elements=[customer])],
        threats=[ManualThreat(rule_id, "X", element=customer)],
    )
    assert [(threat.id, threat.manual) for threat in analyze(model).threats] == [
        (f"{rule_id}@shop/customer", False),
        (f"shop/{rule_id}@shop/customer", True),
    ]


def test_the_core_reports_bad_ids_and_empty_titles() -> None:
    plain = shop()
    plain.model.threats.extend(
        [
            ManualThreat("a b", "A", element=plain.api),
            ManualThreat("ok", "", element=plain.api),
        ]
    )
    assert analysis_problems(plain.model) == [
        "manual threat 'a b': IDs consist of letters, digits, '.', '_' and '-',"
        " and start with a letter or a digit",
        "manual threat 'ok': the title is empty",
    ]


# -- the analysis --------------------------------------------------------------


def supply_chain(plain: Shop) -> ManualThreat:
    return ManualThreat(
        "supply-chain",
        "Compromised {{ dependency }}",
        element=plain.f_order,
        description="Update {% of the order service.",
        category=Stride.TAMPERING,
        references=["CAPEC-538"],
    )


def test_a_manual_threat_is_a_threat_of_the_analysis() -> None:
    plain = shop()
    plain.model.threats.append(supply_chain(plain))
    analysis = analyze(plain.model)
    found = analysis.threat("supply-chain@f-order")
    assert found.manual is True
    assert found.rule_id == "supply-chain"
    assert found.element_id == "f-order"
    assert found.title == "Compromised {{ dependency }}"
    assert found.description == "Update {% of the order service."
    assert found.category is Stride.TAMPERING
    assert found.references == ("CAPEC-538",)
    assert found.affected_assets == ("orders",)
    assert found.undecided is False
    assert found.status.value == "identified"


def test_threats_of_rules_are_not_manual() -> None:
    plain = shop()
    plain.model.threats.append(supply_chain(plain))
    analysis = analyze(plain.model)
    assert not analysis.threat(TAMPERING).manual
    assert [threat.id for threat in analysis.threats if threat.manual] == [
        "supply-chain@f-order"
    ]


def test_a_manual_threat_in_a_component_has_the_full_element_id() -> None:
    plain = shop()
    plain.model.threats.append(ManualThreat("x", "X", element=plain.worker))
    analysis = analyze(plain.model)
    assert analysis.threat("jobs/x@jobs/worker").element_id == "jobs/worker"


def test_manual_threats_work_without_a_profile() -> None:
    plain = shop(profile=False)
    plain.model.threats.append(ManualThreat("x", "X", element=plain.api))
    assert [threat.id for threat in analyze(plain.model).threats] == ["x@api"]


def threat_ids(analysis: Analysis) -> list[str]:
    return [threat.id for threat in analysis.threats]


def test_threats_are_sorted_by_element_and_id_with_manual_ones_among_them() -> None:
    plain = shop()
    plain.model.threats.extend(
        [
            ManualThreat("zz", "Z", element=plain.f_order),
            ManualThreat("AA", "A", element=plain.f_order),
            ManualThreat("mm", "M", element=plain.customer),
        ]
    )
    ids = threat_ids(analyze(plain.model))
    expected = sorted(ids, key=lambda id: id.split("@")[::-1])
    assert ids == expected
    assert ids.index("AA@f-order") < ids.index(TAMPERING) < ids.index("zz@f-order")


def test_the_order_of_the_manual_threats_doesnt_change_the_analysis() -> None:
    plain = shop()
    plain.model.threats.extend(
        [
            ManualThreat("zz", "Z", element=plain.f_order),
            ManualThreat("AA", "A", element=plain.f_order),
            ManualThreat("mm", "M", element=plain.customer),
        ]
    )
    expected = analyze(plain.model).text()
    plain.model.threats.reverse()
    assert analyze(plain.model).text() == expected


def test_text_lists_manual_threats_like_any_other() -> None:
    plain = shop()
    plain.model.threats.append(ManualThreat("x", "X", element=plain.api))
    assert "x@api: identified" in analyze(plain.model).text().splitlines()


# -- the assessment ------------------------------------------------------------


def assessed(
    plain: Shop, *threats: ManualThreat
) -> tuple[Assessment, list[ManualThreat]]:
    plain.model.threats.extend(threats)
    return Assessment(plain.model), list(threats)


def test_an_entry_names_a_manual_threat_by_object() -> None:
    plain = shop()
    threat = supply_chain(plain)
    assessment, _ = assessed(plain, threat)
    assessment.threat(threat).rate(SimpleRating(level=RiskLevel.HIGH))
    analysis = analyze(plain.model, assessment)
    assert analysis.threat("supply-chain@f-order").status is Status.RATED
    assert analysis.orphans == ()


def test_by_object_and_by_string_give_the_same_ir() -> None:
    plain = shop()
    threat = supply_chain(plain)
    by_object, _ = assessed(plain, threat)
    by_object.threat(threat).rate(SimpleRating(level=RiskLevel.HIGH))
    by_string = Assessment(plain.model)
    by_string.threat("supply-chain@f-order").rate(SimpleRating(level=RiskLevel.HIGH))
    assert json.dumps(lower(plain.model, by_object)) == json.dumps(
        lower(plain.model, by_string)
    )


def test_a_manual_threat_in_a_component_is_named_with_its_full_id() -> None:
    plain = shop()
    threat = ManualThreat("x", "X", element=plain.worker)
    assessment, _ = assessed(plain, threat)
    assessment.threat(threat).not_applicable("No jobs.")
    assert (
        lower(plain.model, assessment)["assessment"][0]["threat"]
        == "jobs/x@jobs/worker"
    )
    assert analyze(plain.model, assessment).threat("jobs/x@jobs/worker").status is (
        Status.TRIAGED
    )


def test_two_entries_for_one_manual_threat_are_a_problem() -> None:
    plain = shop()
    threat = supply_chain(plain)
    assessment, _ = assessed(plain, threat)
    assessment.threat(threat).not_applicable("a")
    assessment.threat("supply-chain@f-order").not_applicable("b")
    assert analysis_problems(plain.model, assessment) == [
        "duplicate assessment entry 'supply-chain@f-order'"
    ]


def test_a_manual_threat_that_is_not_part_of_the_model() -> None:
    plain = shop()
    loose = ManualThreat("loose", "Loose", element=plain.api)
    assessment = Assessment(plain.model)
    assessment.threat(loose).not_applicable("a")
    assert lowering_problems(plain.model, assessment) == [
        "assessment entry 'loose@api': manual threat 'loose' is not part of the model"
    ]


def test_a_manual_threat_that_is_not_part_of_the_model_is_reported_per_entry() -> None:
    plain = shop()
    loose = ManualThreat("loose", "Loose", element=plain.api)
    assessment = Assessment(plain.model)
    assessment.threat(supply_chain(plain)).not_applicable("a")
    assessment.threat("STRIDE.T.flow-tampering@f-order").duplicate_of(loose, "same")
    assert lowering_problems(plain.model, assessment) == [
        "assessment entry 'supply-chain@f-order': manual threat 'supply-chain'"
        " is not part of the model",
        "assessment entry 'STRIDE.T.flow-tampering@f-order', duplicate target:"
        " manual threat 'loose' is not part of the model",
    ]


def test_a_manual_threat_may_be_a_duplicate_and_the_target_of_one() -> None:
    plain = shop()
    threat = supply_chain(plain)
    other = ManualThreat("other", "Other", element=plain.api)
    assessment, _ = assessed(plain, threat, other)
    assessment.threat(threat).duplicate_of(
        three_rules.flow_tampering, plain.f_order, "a"
    )
    assessment.threat("STRIDE.S.external-entity@customer").duplicate_of(other, "b")
    analysis = analyze(plain.model, assessment)
    assert analysis.threat("supply-chain@f-order").status is Status.TRIAGED
    spoofing = analysis.threat("STRIDE.S.external-entity@customer")
    assert spoofing.triage is not None
    assert spoofing.triage.of == "other@api"
    assert analysis.orphans == ()


def test_a_removed_manual_threat_is_an_orphan_of_its_entry() -> None:
    plain = shop()
    assessment = Assessment(plain.model)
    assessment.threat("supply-chain@f-order").not_applicable("a")
    analysis = analyze(plain.model, assessment)
    (orphan,) = analysis.orphans
    assert orphan.reason is OrphanReason.UNKNOWN_RULE
    assert orphan.message == "there is no rule or manual threat 'supply-chain'"


def test_a_manual_threat_on_another_element_is_no_match() -> None:
    plain = shop()
    plain.model.threats.append(ManualThreat("x", "X", element=plain.api))
    assessment = Assessment(plain.model)
    assessment.threat("x@f-order").not_applicable("a")
    (orphan,) = analyze(plain.model, assessment).orphans
    assert orphan.reason is OrphanReason.NO_MATCH
    assert orphan.message == "manual threat 'x' targets 'api', not 'f-order'"


def test_a_renamed_element_orphans_the_entry_and_suggests_the_new_threat() -> None:
    plain = shop()
    plain.model.threats.append(ManualThreat("x", "X", element=plain.api))
    assessment = Assessment(plain.model)
    assessment.threat("x@gateway").not_applicable("a")
    (orphan,) = analyze(plain.model, assessment).orphans
    assert orphan.reason is OrphanReason.UNKNOWN_ELEMENT
    assert orphan.suggestions == ("x@api",)


def test_the_entry_of_a_removed_manual_threat_may_eliminate_it() -> None:
    plain = shop()
    assessment = Assessment(plain.model)
    assessment.threat("supply-chain@f-order").treat(
        Eliminate("Dependencies are vendored.", change_reference="ADR-12")
    )
    analysis = analyze(plain.model, assessment)
    (eliminated,) = analysis.eliminated
    assert (eliminated.id, eliminated.rule_id) == (
        "supply-chain@f-order",
        "supply-chain",
    )
    assert analysis.orphans == ()


# -- more cases ----------------------------------------------------------------


def test_a_manual_threat_in_a_nested_component_names_the_full_path() -> None:
    deep = Process("deep", "Deep")
    outer = Component(
        "outer", "Outer", components=[Component("inner", "Inner", elements=[deep])]
    )
    threat = ManualThreat("x", "X", element=deep)
    plain = Model("m", "M", components=[outer], threats=[threat])
    assessment = Assessment(plain)
    assessment.threat(threat).not_applicable("Nothing runs there.")
    ir = lower(plain, assessment)
    assert manual_ir(ir)[0]["element"] == "outer/inner/deep"
    assert ir["assessment"][0]["threat"] == "outer/inner/x@outer/inner/deep"
    analysis = analyze(plain, assessment)
    assert analysis.threat("outer/inner/x@outer/inner/deep").status is Status.TRIAGED


class Owasp(Enum):
    BROKEN_ACCESS_CONTROL = "A01"


def test_a_manual_threat_may_have_a_category_of_its_own_enum() -> None:
    plain = shop(profile=False)
    plain.model.threats.append(
        ManualThreat("x", "X", element=plain.api, category=Owasp.BROKEN_ACCESS_CONTROL)
    )
    found = analyze(plain.model).threat("x@api")
    assert found.category is Owasp.BROKEN_ACCESS_CONTROL


def test_a_manual_threat_has_the_controls_of_its_element_and_can_set_their_state() -> (
    None
):
    signing = Control("signing", "Signing")
    customer = ExternalEntity("customer", "Customer")
    api = Process("api", "API", controls=[signing])
    flow = Flow("f", "F", customer, api)
    threat = ManualThreat("x", "X", element=api)
    plain = Model("m", "M", profile=three_rules.profile, flows=[flow], threats=[threat])

    def state(assessment: Assessment | None) -> ControlState:
        (control,) = analyze(plain, assessment).threat("x@api").controls
        assert control.id == "signing"
        return control.state

    # No mitigation references the control, so it counts as implemented.
    assert state(None) is ControlState.IMPLEMENTED
    planned = Assessment(plain)
    entry = planned.threat(threat).rate(SimpleRating(level=RiskLevel.HIGH))
    entry.treat(
        Mitigate(
            "Signed.",
            controls=[signing],
            residual=SimpleRating.residual(level=RiskLevel.LOW),
        )
    )
    assert state(planned) is ControlState.PLANNED
    entry.verify(Verification(evidence=["TEST-1"]))
    assert state(planned) is ControlState.IMPLEMENTED


def test_a_manual_threat_with_a_non_string_id_named_in_an_entry_is_reported_once() -> (
    None
):
    plain = shop()
    threat = ManualThreat(cast("Any", 3), "X", element=plain.api)
    plain.model.threats.append(threat)
    assessment = Assessment(plain.model)
    assessment.threat(threat).not_applicable("a")
    assert lowering_problems(plain.model, assessment) == [
        "ManualThreat(3) has an ID that is not a string: 3"
    ]


def test_the_id_of_a_manual_threat_is_prefixed_by_the_component_of_its_element() -> (
    None
):
    plain = shop()
    top = ManualThreat("top", "Top", element=plain.api)
    inner = ManualThreat("inner", "Inner", element=plain.worker)
    plain.model.threats.extend([top, inner])
    ids = [threat["id"] for threat in manual_ir(lower(plain.model))]
    assert ids == ["jobs/inner", "top"]


def test_the_same_manual_threat_function_can_be_used_for_two_components() -> None:
    def backend(name: str) -> tuple[Component, ManualThreat]:
        api = Process("api", "API")
        return (
            Component(name, name.upper(), elements=[api]),
            ManualThreat("supply-chain", "Supply chain", element=api),
        )

    eu, eu_threat = backend("ota-eu")
    us, us_threat = backend("ota-us")
    plain = Model("m", "M", components=[eu, us], threats=[eu_threat, us_threat])
    assert [threat.id for threat in analyze(plain).threats] == [
        "ota-eu/supply-chain@ota-eu/api",
        "ota-us/supply-chain@ota-us/api",
    ]


def test_two_manual_threats_with_one_id_in_one_component_are_a_problem() -> None:
    first, second = Process("a", "A"), Process("b", "B")
    plain = Model(
        "m",
        "M",
        components=[Component("c", "C", elements=[first, second])],
        threats=[
            ManualThreat("x", "X", element=first),
            ManualThreat("x", "X", element=second),
        ],
    )
    assert lowering_problems(plain) == [duplicate_id("manual threat", "c/x")]


def test_one_stray_manual_threat_named_in_two_entries_is_reported_per_entry() -> None:
    plain = shop()
    loose = ManualThreat("loose", "Loose", element=plain.api)
    assessment = Assessment(plain.model)
    assessment.threat("STRIDE.T.flow-tampering@f-order").duplicate_of(loose, "a")
    assessment.threat("STRIDE.S.external-entity@customer").duplicate_of(loose, "b")
    assert lowering_problems(plain.model, assessment) == [
        "assessment entry 'STRIDE.T.flow-tampering@f-order', duplicate target:"
        " manual threat 'loose' is not part of the model",
        "assessment entry 'STRIDE.S.external-entity@customer', duplicate target:"
        " manual threat 'loose' is not part of the model",
    ]


def test_a_stray_manual_threat_in_a_component_is_named_with_its_full_id() -> None:
    plain = shop()
    stray = ManualThreat("loose", "Loose", element=plain.worker)
    assessment = Assessment(plain.model)
    assessment.threat(stray).not_applicable("a")
    assert lowering_problems(plain.model, assessment) == [
        "assessment entry 'jobs/loose@jobs/worker': manual threat 'loose'"
        " is not part of the model"
    ]


def test_a_stray_manual_threat_with_a_non_string_id_is_reported_once() -> None:
    plain = shop()
    stray = ManualThreat(cast("Any", 3), "Loose", element=plain.api)
    assessment = Assessment(plain.model)
    assessment.threat(stray).not_applicable("a")
    assert lowering_problems(plain.model, assessment) == [
        "assessment entry '3@api': manual threat '3' is not part of the model"
    ]


def test_a_slash_in_the_local_id_of_a_manual_threat_is_reported_as_such() -> None:
    plain = shop()
    plain.model.threats.append(ManualThreat("jobs/x", "X", element=plain.worker))
    assert analysis_problems(plain.model) == [
        "manual threat 'jobs/x': IDs consist of letters, digits, '.', '_' and '-',"
        " and start with a letter or a digit"
    ]


def test_a_slash_in_the_id_of_a_manual_threat_on_a_top_level_element() -> None:
    plain = shop()
    plain.model.threats.append(ManualThreat("a/x", "X", element=plain.api))
    assert lowering_problems(plain.model) == [
        "manual threat 'a/x': IDs consist of letters, digits, '.', '_' and '-',"
        " and start with a letter or a digit"
    ]
