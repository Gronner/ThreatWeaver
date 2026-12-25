"""The rule set of the `generic` and `simple` profiles (chapter 8.7).

One table of the 15 rules, and a small model for every condition. The web shop
fixture and most other tests use the copies in `three_rules.py`, so this file is
where the built-in rules are exercised.
"""

from __future__ import annotations

from typing import Any

import pytest

from threatweaver import (
    Analysis,
    Assessment,
    Asset,
    Boundary,
    Control,
    ControlKind,
    DataStore,
    Element,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    Lint,
    LintConfig,
    LintLevel,
    Model,
    OrphanReason,
    Process,
    RiskLevel,
    Rule,
    SimpleRating,
    Status,
    Stride,
    analyze,
)
from threatweaver._lower import lower
from threatweaver.profiles import generic, simple
from threatweaver.rating import cvss40
from threatweaver.rating import simple as simple_scheme

S, T, R, I, D, E = (  # noqa: E741
    Stride.SPOOFING,
    Stride.TAMPERING,
    Stride.REPUDIATION,
    Stride.INFORMATION_DISCLOSURE,
    Stride.DENIAL_OF_SERVICE,
    Stride.ELEVATION_OF_PRIVILEGE,
)

# (Python name, ID, target, category), in the order of the profile.
RULES: list[tuple[str, str, type[Element[Any]], Stride]] = [
    ("spoofing_external_entity", "STRIDE.S.external-entity", ExternalEntity, S),
    ("repudiation_external_entity", "STRIDE.R.external-entity", ExternalEntity, R),
    ("spoofing_process", "STRIDE.S.process", Process, S),
    ("tampering_process", "STRIDE.T.process", Process, T),
    ("repudiation_process", "STRIDE.R.process", Process, R),
    ("disclosure_process", "STRIDE.I.process", Process, I),
    ("denial_of_service_process", "STRIDE.D.process", Process, D),
    ("elevation_of_privilege_process", "STRIDE.E.process", Process, E),
    ("tampering_data_store", "STRIDE.T.data-store", DataStore, T),
    ("repudiation_data_store", "STRIDE.R.data-store", DataStore, R),
    ("disclosure_data_store", "STRIDE.I.data-store", DataStore, I),
    ("denial_of_service_data_store", "STRIDE.D.data-store", DataStore, D),
    ("tampering_flow", "STRIDE.T.flow", Flow, T),
    ("disclosure_flow", "STRIDE.I.flow", Flow, I),
    ("denial_of_service_flow", "STRIDE.D.flow", Flow, D),
]

REMINDERS = {
    "STRIDE.S.external-entity",
    "STRIDE.R.external-entity",
    "STRIDE.S.process",
    "STRIDE.T.process",
    "STRIDE.R.process",
    "STRIDE.I.process",
    "STRIDE.D.process",
    "STRIDE.E.process",
    "STRIDE.R.data-store",
}


def asset_with(name: str, level_name: str, level: Level | None) -> Asset:
    """An asset with one level set, or none of them if `level` is `None`."""
    levels: dict[str, Any] = {} if level is None else {level_name: level}
    return Asset(name, name.upper(), **levels)


def rule_named(name: str) -> Rule[Any]:
    rule: Rule[Any] = getattr(generic, name)
    return rule


def found(analysis: Analysis, rule_id: str) -> list[str]:
    """The element IDs of the threats of one rule."""
    return [t.element_id for t in analysis.threats if t.rule_id == rule_id]


def undecided(analysis: Analysis, rule_id: str) -> list[str]:
    return [
        t.element_id for t in analysis.threats if t.rule_id == rule_id and t.undecided
    ]


def run(*elements: Element[Any], flows: list[Flow[Any]] | None = None) -> Analysis:
    model = Model(
        "m", "M", elements=list(elements), flows=flows or [], profile=generic.profile
    )
    return analyze(model, raise_on_deny=False)


# -- the table -----------------------------------------------------------------


def test_the_generic_profile_has_the_15_rules_in_order() -> None:
    assert [rule.id for rule in generic.profile.rules] == [row[1] for row in RULES]
    assert len(generic.profile.rules) == 15


@pytest.mark.parametrize(("name", "rule_id", "target", "category"), RULES)
def test_every_rule_has_its_id_target_category_and_name(
    name: str, rule_id: str, target: type[Element[Any]], category: Stride
) -> None:
    rule = rule_named(name)
    assert rule.id == rule_id
    assert rule.target is target
    assert rule.category is category
    assert rule_id.split(".")[:2] == ["STRIDE", category.value]
    assert rule.title != ""
    assert rule.description != ""
    assert rule.addressed_by is None  # the STRIDE default of the category
    assert (rule.when is None) == (rule_id in REMINDERS)
    assert any(rule is other for other in generic.profile.rules)


def test_the_old_names_are_gone() -> None:
    for old in ("spoofing", "flow_tampering", "unencrypted_confidential_flow"):
        assert not hasattr(generic, old)


def test_the_simple_profile_has_the_same_rule_objects_and_lint_defaults() -> None:
    assert len(simple.profile.rules) == 15
    assert all(
        left is right
        for left, right in zip(simple.profile.rules, generic.profile.rules, strict=True)
    )
    assert simple.profile.rating_scheme is simple_scheme
    assert simple.profile.lints == generic.profile.lints


# -- the web shop --------------------------------------------------------------


def shop_model(
    extra_flows: tuple[Flow[Any], ...] = (),
    extra_elements: tuple[Element[Any], ...] = (),
) -> Model[Any]:
    card_data = Asset(
        "card-data", "Card data", confidentiality=Level.HIGH, integrity=Level.HIGH
    )
    order_data = Asset(
        "order-data",
        "Order data",
        confidentiality=Level.MEDIUM,
        integrity=Level.HIGH,
        availability=Level.LOW,
    )
    customer = ExternalEntity("customer", "Customer")
    api = Process("api", "Orders API")
    db = DataStore("db", "Orders database", data=[order_data])
    f_order = Flow(
        "f-order",
        "Place order",
        customer,
        api,
        data=[card_data, order_data],
        props=FlowProps(encrypted=False, authenticated=False),
    )
    f_confirm = Flow(
        "f-confirm",
        "Confirm order",
        api,
        customer,
        data=[order_data],
        props=FlowProps(encrypted=True, authenticated=True),
        pair=f_order,
    )
    f_store = Flow(
        "f-store",
        "Store order",
        api,
        db,
        data=[order_data],
        props=FlowProps(encrypted=False),
    )
    return Model(
        "cvss-shop",
        "Web shop",
        profile=generic.profile,
        elements=list(extra_elements),
        flows=[f_order, f_confirm, f_store, *extra_flows],
        boundaries=[
            Boundary("internet", "Internet", [customer]),
            Boundary("cloud", "Cloud", [api, db]),
        ],
    )


def test_the_web_shop_has_the_13_expected_threats() -> None:
    analysis = analyze(shop_model(), raise_on_deny=False)
    assert sorted(t.id for t in analysis.threats) == [
        "STRIDE.D.flow@f-order",
        "STRIDE.D.process@api",
        "STRIDE.E.process@api",
        "STRIDE.I.flow@f-order",
        "STRIDE.I.process@api",
        "STRIDE.R.data-store@db",
        "STRIDE.R.external-entity@customer",
        "STRIDE.R.process@api",
        "STRIDE.S.external-entity@customer",
        "STRIDE.S.process@api",
        "STRIDE.T.data-store@db",
        "STRIDE.T.flow@f-order",
        "STRIDE.T.process@api",
    ]
    assert [t.id for t in analysis.threats if t.undecided] == ["STRIDE.D.flow@f-order"]


def test_the_web_shop_lowers_without_problems() -> None:
    # Every rule targets the type that declares what it reads.
    assert len(lower(shop_model())["rules"]) == 15


# -- data stores ---------------------------------------------------------------


def store(*assets: Asset) -> DataStore[Any]:
    return DataStore("db", "DB", data=list(assets))


@pytest.mark.parametrize(
    ("rule_id", "level_name", "threshold"),
    [
        ("STRIDE.T.data-store", "integrity", Level.MEDIUM),
        ("STRIDE.I.data-store", "confidentiality", Level.HIGH),
        ("STRIDE.D.data-store", "availability", Level.MEDIUM),
    ],
)
def test_a_data_store_rule_looks_at_the_level_of_its_assets(
    rule_id: str, level_name: str, threshold: Level
) -> None:
    def asset(level: Level | None, name: str = "a") -> Asset:
        return asset_with(name, level_name, level)

    below = [level for level in Level if level.value < threshold.value]
    at_or_above = [level for level in Level if level.value >= threshold.value]
    for level in below:
        assert found(run(store(asset(level))), rule_id) == [], level
    for level in at_or_above:
        assert found(run(store(asset(level))), rule_id) == ["db"], level
    assert found(run(store()), rule_id) == []  # no assets
    unset = run(store(asset(None)))
    assert found(unset, rule_id) == ["db"]
    assert undecided(unset, rule_id) == ["db"]
    low, high = below[0], at_or_above[-1]
    both = run(store(asset(low, "a"), asset(high, "b")))
    assert found(both, rule_id) == ["db"]
    assert undecided(both, rule_id) == []


# -- flows ---------------------------------------------------------------------


def flow_between(
    *,
    encrypted: bool | None,
    authenticated: bool | None = None,
    data: list[Asset] | None = None,
    crossing: bool = True,
    nested: bool = False,
) -> Analysis:
    source = ExternalEntity("source", "Source")
    destination = Process("destination", "Destination")
    props = FlowProps() if encrypted is None else FlowProps(encrypted=encrypted)
    if authenticated is not None:
        props.authenticated = authenticated
    flow = Flow("f", "F", source, destination, data=data or [], props=props)
    boundaries = [Boundary("a", "A", [source]), Boundary("b", "B", [destination])]
    if nested:
        boundaries = [
            Boundary("outer", "Outer", [destination, Boundary("inner", "I", [source])])
        ]
    elif not crossing:
        boundaries = [Boundary("one", "One", [source, destination])]
    model = Model(
        "m", "M", flows=[flow], boundaries=boundaries, profile=generic.profile
    )
    return analyze(model, raise_on_deny=False)


@pytest.mark.parametrize("encrypted", [True, False, None])
def test_flow_tampering_depends_on_message_authentication_and_a_crossing(
    encrypted: bool | None,
) -> None:
    rule_id = "STRIDE.T.flow"
    for authenticated, matches, unknown in (
        (True, [], []),
        (False, ["f"], []),
        (None, ["f"], ["f"]),
    ):
        internal = flow_between(
            encrypted=encrypted, authenticated=authenticated, crossing=False
        )
        assert found(internal, rule_id) == []
        for nested in (False, True):
            crossing = flow_between(
                encrypted=encrypted, authenticated=authenticated, nested=nested
            )
            assert found(crossing, rule_id) == matches
            assert undecided(crossing, rule_id) == unknown


def test_undecided_tampering_does_not_assert_missing_encryption() -> None:
    threat = flow_between(encrypted=None).threat("STRIDE.T.flow@f")
    assert threat.undecided
    assert threat.description == (
        "F crosses a trust boundary. An attacker may change or forge messages"
        " without the receiver detecting it."
    )


def test_disclosure_of_a_flow_needs_confidential_data_and_no_encryption() -> None:
    rule_id = "STRIDE.I.flow"

    def data(level: Level | None) -> list[Asset]:
        return [asset_with("a", "confidentiality", level)]

    assert found(flow_between(encrypted=False, data=data(Level.HIGH)), rule_id) == ["f"]
    assert found(flow_between(encrypted=False, data=data(Level.MEDIUM)), rule_id) == []
    assert found(flow_between(encrypted=True, data=data(Level.HIGH)), rule_id) == []
    assert found(flow_between(encrypted=False), rule_id) == []  # no data
    unknown = flow_between(encrypted=False, data=data(None))
    assert undecided(unknown, rule_id) == ["f"]
    description = next(t for t in unknown.threats if t.rule_id == rule_id).description
    assert description == (
        "An attacker may read sensitive data in transit. Data carried by F: A."
    )


def test_disclosure_lists_carried_data_without_claiming_it_is_all_confidential() -> (
    None
):
    password = asset_with("password", "confidentiality", Level.HIGH)
    search = asset_with("search-term", "confidentiality", Level.LOW)
    for encrypted in (None, False):
        analysis = flow_between(encrypted=encrypted, data=[password, search])
        threat = analysis.threat("STRIDE.I.flow@f")
        assert threat.undecided is (encrypted is None)
        assert threat.title == "Data on F can be disclosed"
        assert threat.description == (
            "An attacker may read sensitive data in transit."
            " Data carried by F: PASSWORD, SEARCH-TERM."
        )


def test_denial_of_service_of_a_flow_looks_at_the_availability_of_its_data() -> None:
    rule_id = "STRIDE.D.flow"

    def data(level: Level | None) -> list[Asset]:
        return [asset_with("a", "availability", level)]

    assert found(flow_between(encrypted=True, data=data(Level.LOW)), rule_id) == []
    assert found(flow_between(encrypted=True), rule_id) == []
    assert found(flow_between(encrypted=True, data=data(Level.MEDIUM)), rule_id) == [
        "f"
    ]
    assert found(flow_between(encrypted=True, data=data(Level.HIGH)), rule_id) == ["f"]
    unknown = flow_between(encrypted=True, data=data(None))
    assert undecided(unknown, rule_id) == ["f"]


# -- the repudiation reminder for data stores ----------------------------------


def test_the_repudiation_of_a_data_store_is_a_reminder_that_names_logs() -> None:
    db = store()
    model = Model("m", "M", elements=[db], profile=generic.profile)
    analysis = analyze(model, raise_on_deny=False)
    (threat,) = [t for t in analysis.threats if t.rule_id == "STRIDE.R.data-store"]
    assert "holds logs" in threat.description
    assessment = Assessment(model)
    assessment.threat(generic.repudiation_data_store, db).not_applicable("No logs.")
    triaged = analyze(model, assessment, raise_on_deny=False)
    assert triaged.threat("STRIDE.R.data-store@db").status is Status.TRIAGED


# -- rule IDs that were replaced -----------------------------------------------


@pytest.mark.parametrize(
    "old_id",
    [
        "STRIDE.T.flow-tampering@f",
        "STRIDE.I.unencrypted-confidential-flow@f",
    ],
)
def test_an_entry_with_an_old_rule_id_is_an_orphan(old_id: str) -> None:
    source, destination = ExternalEntity("s", "S"), Process("d", "D")
    flow = Flow("f", "F", source, destination)
    model = Model("m", "M", flows=[flow], profile=generic.profile)
    assessment = Assessment(model)
    assessment.threat(old_id).not_applicable("Old.")
    (orphan,) = analyze(model, assessment, raise_on_deny=False).orphans
    assert orphan.threat_id == old_id
    assert orphan.reason is OrphanReason.UNKNOWN_RULE


# -- relevant controls ---------------------------------------------------------


def test_repudiation_leaves_room_for_proof_of_external_actions() -> None:
    receipts = Control(
        "receipts", "Signed receipts", kinds=[ControlKind.NON_REPUDIATION]
    )
    customer = ExternalEntity("customer", "Customer", controls=[receipts])
    threat = run(customer).threat("STRIDE.R.external-entity@customer")
    assert [control.id for control in threat.relevant_controls] == ["receipts"]
    assert threat.description == (
        "Customer may deny having sent or done something. Check whether"
        " the system can prove otherwise."
    )


def test_relevant_controls_follow_the_category_of_the_rule() -> None:
    signing = Control("signing", "Signed", kinds=[ControlKind.INTEGRITY])
    source, destination = ExternalEntity("s", "S"), Process("d", "D")
    data = [Asset("secret", "Secret", confidentiality=Level.HIGH)]
    flow = Flow(
        "f",
        "F",
        source,
        destination,
        data=data,
        props=FlowProps(encrypted=False),
        controls=[signing],
    )
    model = Model(
        "m",
        "M",
        flows=[flow],
        boundaries=[Boundary("a", "A", [source]), Boundary("b", "B", [destination])],
        profile=generic.profile,
    )
    analysis = analyze(model, raise_on_deny=False)
    tampering = analysis.threat("STRIDE.T.flow@f")
    disclosure = analysis.threat("STRIDE.I.flow@f")
    assert [c.id for c in tampering.relevant_controls] == ["signing"]
    assert [c.id for c in disclosure.relevant_controls] == []
    assert [c.id for c in disclosure.controls] == ["signing"]  # attached, not relevant


# -- every title and description renders ---------------------------------------


def test_every_title_and_description_renders_for_bare_elements() -> None:
    bare_store = DataStore("bare-store", "Bare store")
    lonely = Flow("lonely", "Lonely", ExternalEntity("x", "X"), Process("y", "Y"))
    vault = Asset(
        "vault",
        "Vault",
        confidentiality=Level.HIGH,
        integrity=Level.HIGH,
        availability=Level.HIGH,
    )
    loaded_store = DataStore("loaded-store", "Loaded store", data=[vault])
    extended = shop_model((lonely,), (bare_store, loaded_store))
    analysis = analyze(extended, raise_on_deny=False)
    assert {t.rule_id for t in analysis.threats} >= {row[1] for row in RULES}
    for threat in analysis.threats:
        assert threat.title != "" and "{{" not in threat.title, threat.id
        assert "{{" not in threat.description and "{%" not in threat.description, (
            threat.id
        )
        assert "None" not in threat.description, threat.id
        assert "  " not in threat.description, threat.id  # an empty list of names
    descriptions = {t.id: t.description for t in analysis.threats}
    assert descriptions["STRIDE.T.data-store@loaded-store"] == (
        "An attacker may change Vault in Loaded store."
    )
    assert descriptions["STRIDE.I.data-store@loaded-store"] == (
        "Someone who shouldn't may read Vault in Loaded store."
    )
    assert descriptions["STRIDE.D.data-store@loaded-store"] == (
        "Loaded store may become unavailable, and with it Vault."
    )
    assert descriptions["STRIDE.D.flow@f-order"] == (
        "An attacker may block or delay Place order."
        " Data carried by the flow: Card data, Order data."
    )


# -- lint defaults -------------------------------------------------------------

DEFAULTS = LintConfig(
    {Lint.UNTREATED_RISK_ABOVE: LintLevel.WARN},
    untreated_risk_above=RiskLevel.HIGH,
)


def test_the_built_in_profiles_report_untreated_risks_from_high() -> None:
    assert generic.profile.lints == DEFAULTS
    assert simple.profile.lints == DEFAULTS
    assert generic.profile.rating_scheme is cvss40.scheme


def rated_high_model(
    lints: LintConfig | None = None,
) -> tuple[Model[Any], Assessment[Any]]:
    customer = ExternalEntity("customer", "Customer")
    model = Model("m", "M", elements=[customer], profile=simple.profile, lints=lints)
    assessment = Assessment(model)
    assessment.threat(generic.spoofing_external_entity, customer).rate(
        SimpleRating(level=RiskLevel.HIGH.because("Anyone can pose as a customer."))
    )
    return model, assessment


def lints_of(analysis: Analysis) -> list[str]:
    return [str(finding.lint) for finding in analysis.lints]


def test_a_high_risk_without_treatment_is_reported_by_default() -> None:
    model, assessment = rated_high_model()
    analysis = analyze(model, assessment, raise_on_deny=False)
    (finding,) = [f for f in analysis.lints if f.lint == Lint.UNTREATED_RISK_ABOVE]
    assert "STRIDE.S.external-entity@customer" in finding.message


def test_the_model_and_the_call_win_over_the_lint_defaults_of_the_profile() -> None:
    allow = LintConfig({Lint.UNTREATED_RISK_ABOVE: LintLevel.ALLOW})
    model, assessment = rated_high_model(allow)
    assert "untreated-risk-above" not in lints_of(analyze(model, assessment))
    model, assessment = rated_high_model()
    called = analyze(model, assessment, lints=allow, raise_on_deny=False)
    assert "untreated-risk-above" not in lints_of(called)


def test_the_simple_scheme_on_a_generic_profile_is_on_the_same_scale() -> None:
    model = Model("m", "M", profile=generic.profile, rating_scheme=simple_scheme)
    assert "lint-config-not-applicable" not in lints_of(analyze(model))
