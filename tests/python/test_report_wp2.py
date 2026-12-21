"""The default report template shows the features of work package 2 (model-
features.md, variations 28 and 29): the flows of a pair one after the other,
relevant controls before the others, affected assets, and controls with their
kinds and evidence."""

from __future__ import annotations

import datetime
import io
from typing import Any

from pypdf import PdfReader

from threatweaver import (
    Analysis,
    Asset,
    Control,
    ControlKind,
    ExternalEntity,
    Flow,
    Model,
    Process,
    Profile,
    Rule,
    Stride,
    analyze,
)

DATE = datetime.date(2027, 1, 15)


def text_of(pdf: bytes) -> str:
    reader = PdfReader(io.BytesIO(pdf))
    return " ".join(" ".join(page.extract_text().split()) for page in reader.pages)


def between(text: str, start: str, end: str) -> str:
    begin = text.index(start)
    return text[begin : text.index(end, begin)]


def shop(*, with_pair: bool = True) -> Model[Any]:
    """Flows `f-confirm` and `f-order` (a pair) with `f-debug` between them in
    the order of the IDs, a customer that names a safety asset, and controls
    with kinds and evidence."""
    signing = Control(
        "signing",
        "Signing",
        kinds=[ControlKind.INTEGRITY],
        evidence=["DOC-31", "AUDIT-2"],
    )
    tls = Control("tls", "TLS", kinds=[ControlKind.CONFIDENTIALITY])
    note = Control("note", "Design note")
    card = Asset("card", "Card data")
    injury = Asset("injury", "Injury to a person")
    customer = ExternalEntity("customer", "Customer", assets=[injury])
    api = Process("api", "API")
    order = Flow(
        "f-order",
        "Place order",
        customer,
        api,
        data=[card],
        controls=[signing, tls, note],
    )
    confirm = Flow(
        "f-confirm",
        "Confirm order",
        api,
        customer,
        pair=order if with_pair else None,
        controls=[tls],
    )
    debug = Flow("f-debug", "Debug port", customer, api)
    tamper = Rule(
        id="T.flow",
        target=Flow,
        category=Stride.TAMPERING,
        title="Tampering with {{ target.name }}",
    )
    spoof = Rule(
        id="S.entity",
        target=ExternalEntity,
        category=Stride.SPOOFING,
        title="Spoofing of {{ target.name }}",
    )
    return Model(
        "shop",
        "Shop",
        profile=Profile("p", rules=[tamper, spoof]),
        flows=[order, confirm, debug],
    )


def report(model: Model[Any]) -> tuple[Analysis, str]:
    analysis = analyze(model)
    return analysis, text_of(analysis.report(creation_date=DATE))


# Variation 28: the report of the example. Variation 29 (the format version 6,
# the `component` of controls and assets) is in the report data tests of
# `src/report/data.rs`, since the data isn't part of the Python API.

# ---------------------------------------------------------------------- pairs


def test_the_flows_of_a_pair_follow_each_other_and_name_the_counterpart() -> None:
    _, text = report(shop())
    flows = between(text, "Data flows", "Data assets")
    # By ID the pair is split by `f-debug`.
    ids = ("f-confirm", "f-order", "f-debug")
    positions = [flows.index(flow_id) for flow_id in ids]
    assert positions == sorted(positions)
    assert "Paired with" in flows
    assert "Place order" in flows[flows.index("f-confirm") : flows.index("f-order")]
    assert "Confirm order" in flows[flows.index("f-order") : flows.index("f-debug")]


def test_without_a_pair_the_flows_have_no_column_and_keep_their_order() -> None:
    _, text = report(shop(with_pair=False))
    flows = between(text, "Data flows", "Data assets")
    assert "Paired with" not in flows
    ids = ("f-confirm", "f-debug", "f-order")
    positions = [flows.index(flow_id) for flow_id in ids]
    assert positions == sorted(positions)


def test_an_unpaired_flow_has_a_dash_in_the_column() -> None:
    _, text = report(shop())
    flows = between(text, "Data flows", "Data assets")
    after_debug = flows[flows.index("f-debug") :]
    assert "Paired with" in flows
    assert "\N{EN DASH}" in after_debug


# --------------------------------------------------------------------- assets


def test_a_named_asset_is_an_affected_asset_of_the_threat() -> None:
    _, text = report(shop())
    details = between(text, "5 Threat details", "6 Controls")
    spoofing = details[details.index("Spoofing of Customer") :]
    spoofing = spoofing[: spoofing.index("Tampering with Confirm order")]
    assert "Affected assets: Injury to a person" in spoofing


def test_the_asset_table_says_when_an_element_names_an_asset() -> None:
    _, text = report(shop())
    assets = between(text, "Data assets", "Threats")
    assert "Carried, held or named by" in assets
    assert "Injury to a person" in assets


def test_without_named_assets_the_asset_table_reads_as_before() -> None:
    plain = Model(
        "p",
        "P",
        flows=[
            Flow(
                "f",
                "F",
                ExternalEntity("x", "X"),
                Process("y", "Y"),
                data=[Asset("card", "Card data")],
            )
        ],
    )
    _, text = report(plain)
    assert "Carried or held by" in text
    assert "Carried, held or named by" not in text


# ------------------------------------------------------------------- controls


def test_relevant_controls_come_before_the_others() -> None:
    _, text = report(shop())
    details = between(text, "5 Threat details", "6 Controls")
    order = details[details.index("Tampering with Place order") :]
    assert "Relevant controls: Signing (implemented)" in order
    others = (
        "Other controls on the element: Design note (implemented), TLS (implemented)"
    )
    assert others in order
    assert order.index("Relevant controls") < order.index("Other controls")


def test_without_a_relevant_control_all_are_the_controls_on_the_element() -> None:
    _, text = report(shop())
    details = between(text, "5 Threat details", "6 Controls")
    confirm = details[details.index("Tampering with Confirm order") :]
    confirm = confirm[: confirm.index("Tampering with Place order")]
    assert "Controls on the element: TLS (implemented)" in confirm
    assert "Relevant controls" not in confirm
    assert "Other controls" not in confirm


def test_the_controls_table_has_kinds_and_evidence() -> None:
    _, text = report(shop())
    controls = between(text, "Controls ID", "Mitigation status")
    assert "Kinds" in controls
    assert "Evidence" in controls
    assert "Integrity" in controls
    assert "Confidentiality" in controls
    assert "DOC-31, AUDIT-2" in controls


def test_without_kinds_and_evidence_the_controls_table_reads_as_before() -> None:
    plain = Model(
        "p",
        "P",
        flows=[
            Flow(
                "f",
                "F",
                ExternalEntity("x", "X"),
                Process("y", "Y"),
                controls=[Control("c", "Control")],
            )
        ],
    )
    _, text = report(plain)
    controls = between(text, "Controls ID", "Mitigation status")
    assert "Kinds" not in controls
    assert "Evidence" not in controls


# ----------------------------------------------------------------- the output


def test_the_report_is_the_same_twice_and_passes_the_accessibility_check() -> None:
    analysis = analyze(shop())
    first = analysis.report(creation_date=DATE)
    assert first == analysis.report(creation_date=DATE)
    # `pdf_ua` is on by default: a report that doesn't conform raises.
    assert first.startswith(b"%PDF-")
