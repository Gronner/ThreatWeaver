"""Small correctness cases from docs/milestones/v1/benchmarks.md."""

import json
from datetime import date
from io import BytesIO

import workload
from pypdf import PdfReader

from threatweaver import Analysis, RiskLevel, analyze
from threatweaver._lower import lower


def test_repeatable_build() -> None:
    def snapshot(size: int) -> tuple[str, list[str]]:
        model, assessment = workload.build(size)
        canonical = json.dumps(lower(model, assessment), sort_keys=True)
        return canonical, [threat.id for threat in analyze(model, assessment).threats]

    first = snapshot(1)
    other = snapshot(2)
    assert snapshot(1) == first
    assert other[0] != first[0]
    assert other[1] != first[1]


def test_service_graph() -> None:
    model, assessment = workload.build(1)
    ir = lower(model, assessment)
    elements = {element["id"]: element for element in ir["elements"]}
    assert ir["components"][0]["ports"] == {"gateway": "service-0/gateway"}
    assert ir["assets"][0]["component"] == ir["controls"][0]["component"] == "service-0"
    assert elements["service-0/worker"]["controls"] == ["service-0/audit"]
    assert elements["client-0"]["boundary"] == "public"
    assert {zone["id"]: zone["parent"] for zone in ir["boundaries"]} == {
        "public": None,
        "internal": None,
        "zone-0": "internal",
    }
    for node in ("gateway", "worker", "store"):
        assert elements[f"service-0/{node}"]["boundary"] == "zone-0"
    flows = {
        key: element["flow"] for key, element in elements.items() if "flow" in element
    }
    assert len(flows) == 6
    assert all(flow["data"] == ["service-0/order"] for flow in flows.values())
    assert (
        flows["service-0/read"]["source"]
        == flows["service-0/write"]["destination"]
        == "service-0/store"
    )
    assert (
        flows["service-0/read"]["destination"]
        == flows["service-0/write"]["source"]
        == "service-0/worker"
    )


def test_flow_matches() -> None:
    model, assessment = workload.build(1)
    analysis = analyze(model, assessment)
    external = {"submit-0-request", "submit-0-response"}
    internal = {"service-0/process-request", "service-0/process-response"}
    assert {
        threat.element_id
        for threat in analysis.threats
        if threat.rule_id == "crossing.0"
    } == external
    assert {
        threat.element_id for threat in analysis.threats if threat.rule_id == "pair.0"
    } == external | internal

    # Only the response should lose its match when the request changes.
    request = next(flow for flow in model.flows if flow.id == "submit-0-request")
    request.props.authenticated = False
    changed = analyze(model, assessment)
    assert {
        threat.element_id for threat in changed.threats if threat.rule_id == "pair.0"
    } == internal | {"submit-0-request"}


def check_results(analysis: Analysis, expected: set[str], rated: list[str]) -> None:
    """Use rated IDs in entry construction order to check alternate acceptance."""
    assert not analysis.orphans
    assert not any(threat.undecided for threat in analysis.threats)
    assert sorted(threat.id for threat in analysis.threats) == sorted(expected)
    assert {threat.id for threat in analysis.threats if threat.rating} == set(rated)
    for index, threat_id in enumerate(rated):
        threat = analysis.threat(threat_id)
        assert threat.rating and threat.rating.level is RiskLevel.MEDIUM
        assert threat.rating.factors[0].rationale
        if index % 2 == 0:
            assert threat.treatment and threat.treatment.kind == "accept"
        else:
            assert threat.treatment is None
    assert all(finding.lint == "unassessed-threat" for finding in analysis.lints)
    assert sorted(finding.threats for finding in analysis.lints) == sorted(
        (id,) for id in expected.difference(rated)
    )


def test_analysis() -> None:
    model, assessment = workload.build(2)
    ir = lower(model, assessment)
    assert len(ir["elements"]) == 20
    assert len(ir["rules"]) == 500
    assert all("{{ target.name }}" in rule["title"] for rule in ir["rules"])
    assert len(assessment.entries) == 5
    expected: set[str] = set()
    for index in range(2):
        expected.update(
            {
                f"client.{index}@client-{index}",
                f"logging.{index}@service-{index}/gateway",
                f"store.{index}@service-{index}/store",
            }
        )
        for direction in ("request", "response"):
            expected.update(
                {
                    f"crossing.{index}@submit-{index}-{direction}",
                    f"pair.{index}@submit-{index}-{direction}",
                    f"pair.{index}@service-{index}/process-{direction}",
                }
            )
    analysis = analyze(model, assessment)
    assert len(analysis.threats) == 18
    assert len(analysis.lints) == 13
    check_results(
        analysis,
        expected,
        [
            "client.0@client-0",
            "logging.0@service-0/gateway",
            "store.0@service-0/store",
            "client.1@client-1",
            "logging.1@service-1/gateway",
        ],
    )


def test_domain_wraparound() -> None:
    # Check both sides of the wrap without evaluating 500 rules on 101 services.
    ir = lower(*workload.build(101))
    elements = {element["id"]: element for element in ir["elements"]}
    assert elements["client-99"]["props"]["domain"]["value"] == 99
    assert elements["client-100"]["props"]["domain"]["value"] == 0
    assert elements["submit-100-request"]["props"]["protocol"]["value"] == "orders-0"
    entries = {entry["threat"] for entry in ir["assessment"]}
    assert len(entries) == 228
    assert {
        "client.99@client-99",
        "logging.99@service-99/gateway",
        "client.0@client-100",
        "logging.0@service-100/gateway",
        "store.0@service-100/store",
    } <= entries


def test_report() -> None:
    model, assessment = workload.build(1, report=True)
    assert len(lower(model, assessment)["rules"]) == 3
    assert len(assessment.entries) == 1
    analysis = analyze(model, assessment)
    check_results(
        analysis,
        {
            "client@client-0",
            "logging@service-0/gateway",
            "crossing@submit-0-request",
            "crossing@submit-0-response",
        },
        ["client@client-0"],
    )
    pdf = analysis.report(creation_date=date(2026, 12, 21))
    text = " ".join(page.extract_text() for page in PdfReader(BytesIO(pdf)).pages)
    overview = text.split("System overview", 1)[1]
    diagram, legend, _ = overview.partition("Boxes are external entities")
    assert legend
    assert "The diagram is left out" not in text
    assert "Client 0" in diagram and "Worker" in diagram and "Read order" in diagram


def test_analysis_order_domain() -> None:
    model, _ = workload.build(1)
    order = model.flows[0].data[0]
    assert isinstance(order, workload.Order)
    order.domain = 1
    assert {threat.rule_id for threat in analyze(model).threats} == {
        "logging.0",
        "crossing.0",
        "pair.0",
    }


def test_analysis_rates_every_fourth_store_by_reference() -> None:
    model, assessment = workload.build(5)
    assert all(
        entry.threat.rule is not None and entry.threat.element is not None
        for entry in assessment.entries
    )
    assert {
        entry["threat"]
        for entry in lower(model, assessment)["assessment"]
        if entry["threat"].startswith("store.")
    } == {"store.0@service-0/store", "store.4@service-4/store"}
