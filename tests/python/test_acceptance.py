"""Quality scenarios of chapter 10 through the public API: T1, U3 and E1.

The other scenarios are shown by the tests of their feature. The requirement
trace names them.
"""

from __future__ import annotations

import datetime
from collections.abc import Sequence
from typing import Any

import pytest

from helpers import duplicate_id
from threatweaver import (
    Analysis,
    Assessment,
    Asset,
    Assumption,
    Boundary,
    Control,
    DataStore,
    DataStoreProps,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    Mitigate,
    Model,
    ModelError,
    Process,
    Prop,
    RiskLevel,
    Rule,
    SimpleRating,
    Status,
    Stride,
    Verification,
    analyze,
    prop,
)
from threatweaver.profiles import Profile, generic
from threatweaver.rating import simple

# -- T1 (SR-ID-03.3): stable threat IDs ----------------------------------------


def tampering_rule(
    *,
    title: str = "{{ target.name }} can be tampered with",
    description: str = "Nothing protects the data.",
    needs_boundary: bool = False,
) -> Rule[Flow[Any]]:
    """The rule in its first version, or revised. The ID never changes."""
    condition = ~FlowProps.encrypted
    if needs_boundary:
        condition = condition & Flow.crosses_boundary
    return Rule(
        id="SHOP.tampering",
        category=Stride.TAMPERING,
        target=Flow,
        when=condition,
        title=title,
        description=description,
    )


def analyze_shop(
    rule: Rule[Flow[Any]] | None = None,
    *,
    with_mail: bool = True,
    with_audit: bool = False,
    reverse: bool = False,
) -> Analysis:
    """A shop whose assessment names its threats by ID, as an older file would.

    `f-order` and `f-store` are unencrypted, and only `f-order` crosses a
    boundary. `mail` and `audit` have nothing to do with the assessed threats.
    """
    customer = ExternalEntity("customer", "Customer")
    api = Process("api", "API")
    database = DataStore("db", "Database")
    signing = Control("signing", "Signed orders")
    flows: list[Flow[Any]] = [
        Flow(
            "f-order",
            "Place order",
            customer,
            api,
            props=FlowProps(encrypted=False),
            controls=[signing],
        ),
        Flow("f-store", "Store order", api, database, props=FlowProps(encrypted=False)),
    ]
    if with_mail:
        mail = Process("mail", "Mail")
        flows.append(
            Flow("f-mail", "Send mail", api, mail, props=FlowProps(encrypted=False))
        )
    if with_audit:
        audit = DataStore("audit", "Audit log")
        flows.insert(
            0, Flow("f-audit", "Log", api, audit, props=FlowProps(encrypted=False))
        )
    boundaries = [
        Boundary("internet", "Internet", [customer]),
        Boundary("cloud", "Cloud", [api, database]),
    ]
    rules: Sequence[Rule[Any]] = [
        tampering_rule() if rule is None else rule,
        generic.spoofing_external_entity,
    ]

    def order[T](items: Sequence[T]) -> list[T]:
        return list(reversed(items)) if reverse else list(items)

    model = Model(
        "shop",
        "Shop",
        profile=Profile("shop", rules=order(rules), rating_scheme=simple),
        flows=order(flows),
        boundaries=order(boundaries),
    )
    assessment = Assessment(model)
    assessment.threat("SHOP.tampering@f-order").rate(
        SimpleRating(level=RiskLevel.HIGH.because("It crosses the internet."))
    ).treat(
        Mitigate(
            "The client signs every order.",
            controls=[signing],
            residual=SimpleRating.residual(
                level=RiskLevel.LOW.because("A change needs the key.")
            ),
        )
    ).verify(Verification(evidence=["TEST-1"], date=datetime.date(2026, 12, 1)))
    assessment.threat("STRIDE.S.external-entity@customer").not_applicable("No login.")
    return analyze(model, assessment)


def threat_ids(analysis: Analysis) -> set[str]:
    return {threat.id for threat in analysis.threats}


ASSESSED = {
    "SHOP.tampering@f-order": Status.VERIFIED,
    "STRIDE.S.external-entity@customer": Status.TRIAGED,
}
FIRST_VERSION = {*ASSESSED, "SHOP.tampering@f-store", "SHOP.tampering@f-mail"}


def check_entries_are_attached(analysis: Analysis) -> None:
    """The assessed threats have the same assessment as in the first version."""
    before = analyze_shop()
    assert analysis.orphans == ()
    for threat_id, status in ASSESSED.items():
        threat, original = analysis.threat(threat_id), before.threat(threat_id)
        assert threat.status is status
        assert threat.triage == original.triage
        assert threat.rating == original.rating
        assert threat.treatment == original.treatment
        assert threat.residual == original.residual
        assert threat.verification == original.verification


def test_t1_the_first_version_of_the_shop() -> None:
    # What the tests below compare with.
    analysis = analyze_shop()
    assert threat_ids(analysis) == FIRST_VERSION
    tampering = analysis.threat("SHOP.tampering@f-order")
    assert tampering.rating is not None and tampering.residual is not None
    assert tampering.rating.level is RiskLevel.HIGH
    assert tampering.residual.level is RiskLevel.LOW
    check_entries_are_attached(analysis)


def test_t1_revising_the_wording_of_a_rule_keeps_ids_and_entries() -> None:
    analysis = analyze_shop(
        tampering_rule(title="{{ target.name }} is open", description="Sign it.")
    )
    threat = analysis.threat("SHOP.tampering@f-order")
    assert (threat.title, threat.description) == ("Place order is open", "Sign it.")
    assert threat_ids(analysis) == FIRST_VERSION
    check_entries_are_attached(analysis)


def test_t1_revising_the_condition_keeps_ids_and_entries_of_what_still_matches() -> (
    None
):
    analysis = analyze_shop(tampering_rule(needs_boundary=True))
    # `mail` is in no boundary, so `f-mail` crosses one. `f-store` doesn't.
    assert threat_ids(analysis) == FIRST_VERSION - {"SHOP.tampering@f-store"}
    check_entries_are_attached(analysis)


def test_t1_adding_removing_and_reordering_elements_keeps_ids_and_entries() -> None:
    added = analyze_shop(with_audit=True)
    assert threat_ids(added) == FIRST_VERSION | {"SHOP.tampering@f-audit"}
    removed = analyze_shop(with_mail=False)
    assert threat_ids(removed) == FIRST_VERSION - {"SHOP.tampering@f-mail"}
    reordered = analyze_shop(reverse=True)
    assert threat_ids(reordered) == FIRST_VERSION
    for analysis in (added, removed, reordered):
        check_entries_are_attached(analysis)


# -- U3: every problem in one run ----------------------------------------------


def test_u3_three_duplicate_ids_and_a_dangling_reference_in_one_run() -> None:
    # Lowering reports all four: it has the Python objects. `webshop.rs` has the
    # same scenario for the checks of the core.
    customer = ExternalEntity("customer", "Customer")
    api = Process("api", "API", controls=[Control("tls", "TLS")])
    order = Flow(
        "f-order",
        "Place order",
        customer,
        api,
        data=[Asset("order-data", "Orders")],
        controls=[Control("tls", "Another TLS")],
    )
    model = Model(
        "shop",
        "Shop",
        flows=[order],
        elements=[Process("api", "Another API")],
        assets=[Asset("order-data", "Other orders")],
        assumptions=[
            Assumption(
                "vpn-only", "Only via VPN", relates_to=[Process("backend", "Backend")]
            )
        ],
    )
    with pytest.raises(ModelError) as raised:
        analyze(model)
    assert sorted(raised.value.problems) == [
        "assumption 'vpn-only': element 'backend' is not part of the model",
        duplicate_id("asset", "order-data"),
        duplicate_id("control", "tls"),
        duplicate_id("element", "api"),
    ]
    for problem in raised.value.problems:
        assert problem in str(raised.value)


# -- E1: a specialized element type --------------------------------------------


class KeyStoreProps(DataStoreProps):
    hsm_backed: Prop[bool] = prop()
    keys_exportable: Prop[bool] = prop(default=False)


class KeyStore(DataStore[KeyStoreProps]):
    """A data store for keys, defined outside the library."""


exportable_keys = Rule(
    id="KEYS.exportable",
    category=Stride.INFORMATION_DISCLOSURE,
    target=KeyStore,
    when=~KeyStoreProps.hsm_backed | KeyStoreProps.keys_exportable,
    title="Keys can be copied out of {{ target.name }}",
)


def test_e1_a_key_store_is_a_data_store_with_properties_of_its_own() -> None:
    signing_key = Asset(
        "signing-key",
        "Signing key",
        confidentiality=Level.HIGH,
        integrity=Level.HIGH,
        availability=Level.LOW,
    )
    model = Model(
        "keys",
        "Keys",
        profile=generic.profile.derive("keys", add=[exportable_keys]),
        elements=[
            KeyStore(
                "file-keys",
                "Key file",
                KeyStoreProps(hsm_backed=False),
                data=[signing_key],
            ),
            KeyStore("hsm", "HSM", KeyStoreProps(hsm_backed=True), data=[signing_key]),
            DataStore("db", "Database", data=[signing_key]),
        ],
    )
    analysis = analyze(model)
    elements_of: dict[str, set[str]] = {}
    for threat in analysis.threats:
        assert not threat.undecided, threat.id
        elements_of.setdefault(threat.rule_id, set()).add(threat.element_id)
    # The existing rules match the new type, also those with a condition over
    # `DataStore.data`. The new rule matches only the new type.
    assert elements_of == {
        "STRIDE.T.data-store": {"file-keys", "hsm", "db"},
        "STRIDE.R.data-store": {"file-keys", "hsm", "db"},
        "STRIDE.I.data-store": {"file-keys", "hsm", "db"},
        "KEYS.exportable": {"file-keys"},
    }
