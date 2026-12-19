"""Manual threats: the model, their lowering and the threats they produce."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, cast

import pytest

from threatweaver import (
    Analysis,
    Boundary,
    Component,
    DataAsset,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    ManualThreat,
    Model,
    ModelError,
    Process,
    Stride,
    analyze,
)
from threatweaver._lower import IR, lower
from threatweaver.profiles import generic

TAMPERING = "STRIDE.T.flow-tampering@f-order"


@dataclass
class Shop:
    model: Model
    customer: ExternalEntity
    api: Process
    f_order: Flow[FlowProps]
    worker: Process


def shop(*threats: ManualThreat, profile: bool = True) -> Shop:
    orders = DataAsset("orders", "Orders", confidentiality=Level.LOW)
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
        profile=generic.profile if profile else None,
        flows=[f_order],
        components=[component],
        boundaries=[Boundary("internet", "Internet", [customer])],
        threats=list(threats),
    )
    return Shop(model, customer, api, f_order, worker)


def lowering_problems(model: Model) -> list[str]:
    with pytest.raises(ModelError) as info:
        lower(model)
    return info.value.problems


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
        assert lowering_problems(plain.model) == ["duplicate manual threat ID 'x'"]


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
        "manual threat 'x': element 'loose/stray' is not part of the model"
    ]


def test_a_manual_threat_doesnt_add_its_element_to_the_model() -> None:
    plain = shop()
    other = Process("other", "Other")
    plain.model.threats.append(ManualThreat("x", "X", element=other))
    with pytest.raises(ModelError):
        lower(plain.model)
    assert other not in plain.model.elements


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
    with pytest.raises(ModelError) as info:
        analyze(plain.model)
    assert info.value.problems == [
        "manual threat 'x': the category must be an enum value, got str"
    ]


def test_the_core_reports_the_id_of_a_rule() -> None:
    plain = shop()
    plain.model.threats.append(
        ManualThreat("STRIDE.T.flow-tampering", "X", element=plain.api)
    )
    with pytest.raises(ModelError) as info:
        analyze(plain.model)
    assert info.value.problems == [
        "manual threat 'STRIDE.T.flow-tampering': a rule has this ID"
    ]


def test_the_core_reports_bad_ids_and_empty_titles() -> None:
    plain = shop()
    plain.model.threats.extend(
        [
            ManualThreat("a b", "A", element=plain.api),
            ManualThreat("ok", "", element=plain.api),
        ]
    )
    with pytest.raises(ModelError) as info:
        analyze(plain.model)
    assert info.value.problems == [
        "manual threat 'a b': IDs consist of letters, digits, '.', '_' and '-'",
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
    assert str(found.category) == "Stride.TAMPERING"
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
    assert analysis.threat("x@jobs/worker").element_id == "jobs/worker"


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
