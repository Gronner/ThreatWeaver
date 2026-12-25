"""Lints end to end: levels, findings, deny and the configuration layers."""

from __future__ import annotations

import copy
import datetime
import pickle
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest

import three_rules
from helpers import lowering_problems
from test_rating_schemes import (
    AcmeLevel,
    Exposure,
    Harm,
    Impact,
    Likelihood,
    acme_5x5,
    acme_risk,
)
from threatweaver import (
    Accept,
    Analysis,
    Assessment,
    Asset,
    Assumption,
    AssumptionStatus,
    DataStore,
    Eliminate,
    Flow,
    Lint,
    LintConfig,
    LintError,
    LintFinding,
    LintLevel,
    ManualThreat,
    Mitigate,
    Model,
    ModelError,
    Process,
    ProcessProps,
    Profile,
    Prop,
    RiskLevel,
    Scale,
    SimpleRating,
    Transfer,
    analyze,
    prop,
)
from threatweaver._lower import lower
from threatweaver.rating import simple as simple_scheme
from webshop import assessment as web_shop_assessment
from webshop import (
    customer,
    f_confirm,
    f_order,
    order_data,
    order_signing,
)
from webshop import model as web_shop

REPUDIATION = "STRIDE.R.no-audit-logging@orders/api"
DISCLOSURE = "STRIDE.I.unencrypted-confidential-flow@f-order"
TAMPERING = "STRIDE.T.flow-tampering@f-order"
STORE = "STRIDE.T.flow-tampering@orders/f-store"


class OwnedProps(ProcessProps):
    owner: Prop[str] = prop(required=True)


class OwnedProcess(Process[OwnedProps]):
    """A process whose owner must be named."""


class OtherScale(Scale):
    LOW = 1
    HIGH = 2


spoofing_only = Profile("spoofing-only", rules=[three_rules.spoofing])
"""One rule for external entities, which matches no process and no flow."""


type Built = tuple[Model, Assessment | None]


@dataclass
class Case:
    lint: Lint
    default: LintLevel
    build: Callable[[], Built]
    threats: tuple[str, ...]
    elements: tuple[str, ...]
    config: LintConfig | None = None
    """What turns the lint on, if it is off by default."""
    assumptions: tuple[str, ...] = ()


def fresh() -> Assessment:
    return Assessment(web_shop)


def rated_high(rationale: str | None = "Because.") -> SimpleRating:
    return SimpleRating(
        level=RiskLevel.HIGH.because(rationale) if rationale else RiskLevel.HIGH
    )


def missing_required() -> Built:
    service = OwnedProcess("svc", "Service", OwnedProps())
    flow = Flow("f", "Flow", service, Process("db", "DB"), data=[order_data])
    return Model("m", "M", profile=spoofing_only, flows=[flow]), None


def no_sources() -> Built:
    source, destination = Process("a", "A"), Process("b", "B")
    flow = Flow("f", "Flow", source, destination, data=[order_data])
    return Model("m", "M", flows=[flow]), None


def empty_store() -> Built:
    store = DataStore("db", "DB")
    flow = Flow("f", "Flow", Process("a", "A"), store, data=[order_data])
    return Model("m", "M", flows=[flow]), None


def disconnected() -> Built:
    flow = Flow("f", "Flow", Process("a", "A"), Process("b", "B"), data=[order_data])
    return Model("m", "M", flows=[flow], elements=[Process("lonely", "Lonely")]), None


def no_data() -> Built:
    flow = Flow("f", "Flow", Process("a", "A"), Process("b", "B"))
    return Model("m", "M", flows=[flow]), None


def not_opposite() -> Built:
    source, destination = Process("a", "A"), Process("b", "B")
    first = Flow("f-a", "A", source, destination, data=[order_data])
    second = Flow("f-b", "B", source, destination, data=[order_data], pair=first)
    return Model("m", "M", flows=[first, second]), None


def eliminated() -> Built:
    assessment = fresh()
    assessment.threat(three_rules.unencrypted_confidential_flow, f_order).rate(
        rated_high()
    ).treat(Eliminate("Use TLS.", change_reference="ADR-12"))
    return web_shop, assessment


def no_rationale() -> Built:
    assessment = fresh()
    assessment.threat(three_rules.unencrypted_confidential_flow, f_order).rate(
        rated_high(None)
    )
    return web_shop, assessment


def unverified() -> Built:
    assessment = fresh()
    assessment.threat(three_rules.flow_tampering, f_order).rate(rated_high()).treat(
        Mitigate(
            "Sign orders.",
            controls=[order_signing],
            residual=SimpleRating.residual(level=RiskLevel.LOW.because("Needs a key.")),
        )
    )
    return web_shop, assessment


def no_control() -> Built:
    assessment = fresh()
    assessment.threat(three_rules.flow_tampering, f_order).rate(rated_high()).treat(
        Mitigate(
            "Sign orders.",
            residual=SimpleRating.residual(level=RiskLevel.LOW.because("Needs a key.")),
        )
    )
    return web_shop, assessment


def residual_above() -> Built:
    assessment = fresh()
    assessment.threat(three_rules.unencrypted_confidential_flow, f_order).rate(
        rated_high()
    ).treat(
        Transfer(
            "The supplier takes it.",
            residual=SimpleRating.residual(
                level=RiskLevel.CRITICAL.because("The supplier is exposed.")
            ),
        )
    )
    return web_shop, assessment


def shop() -> Built:
    return web_shop, web_shop_assessment


def acme_profile() -> Profile[Any]:
    """A profile with its own scheme and a threshold on that scheme's scale."""
    return Profile(
        "acme",
        rules=three_rules.profile.rules,
        rating_scheme=acme_risk,
        lints=LintConfig(
            {Lint.UNTREATED_RISK_ABOVE: LintLevel.WARN},
            untreated_risk_above=AcmeLevel.HIGH,
        ),
    )


def not_applicable() -> Built:
    """The model replaces the scheme of the profile, and with it the scale."""
    model = Model(
        "shop",
        "Web shop",
        profile=acme_profile(),
        rating_scheme=simple_scheme,
        flows=web_shop.flows,
        boundaries=web_shop.boundaries,
    )
    return model, None


def shop_with(*assumptions: Assumption) -> Model:
    """The web shop with assumptions."""
    return Model(
        "shop",
        "Web shop",
        profile=web_shop.profile,
        flows=web_shop.flows,
        boundaries=web_shop.boundaries,
        assumptions=assumptions,
    )


def unvalidated_assumption() -> Built:
    model = shop_with(
        Assumption("vpn", "VPN"),
        Assumption("pki", "PKI", status=AssumptionStatus.VALIDATED),
        Assumption("dns", "DNS", status=AssumptionStatus.INVALID),
    )
    return model, None


def invalid_assumption() -> Built:
    pki = Assumption("pki", "PKI", status=AssumptionStatus.INVALID)
    vpn = Assumption("vpn", "VPN", status=AssumptionStatus.VALIDATED)
    model = shop_with(pki, vpn)
    assessment = Assessment(model)
    assessment.threat(three_rules.flow_tampering, f_order).rate(rated_high()).treat(
        Accept("Signed orders are enough.", assumptions=[pki, vpn])
    )
    return model, assessment


CASES = [
    Case(
        Lint.MISSING_REQUIRED_PROPERTY,
        LintLevel.DENY,
        missing_required,
        (),
        ("svc",),
    ),
    Case(Lint.UNASSESSED_THREAT, LintLevel.WARN, shop, (REPUDIATION,), ("orders/api",)),
    Case(Lint.ORPHANED_ASSESSMENT, LintLevel.WARN, shop, (STORE,), ()),
    Case(
        Lint.ELIMINATED_THREAT_STILL_PRESENT,
        LintLevel.WARN,
        eliminated,
        (DISCLOSURE,),
        ("f-order",),
    ),
    Case(Lint.DISCONNECTED_ELEMENT, LintLevel.WARN, disconnected, (), ("lonely",)),
    Case(Lint.FLOW_WITHOUT_DATA, LintLevel.WARN, no_data, (), ("f",)),
    Case(Lint.NO_THREAT_SOURCES, LintLevel.WARN, no_sources, (), ()),
    Case(Lint.DATA_STORE_WITHOUT_DATA, LintLevel.WARN, empty_store, (), ("db",)),
    Case(
        Lint.PAIRED_FLOWS_NOT_OPPOSITE,
        LintLevel.WARN,
        not_opposite,
        (),
        ("f-a", "f-b"),
    ),
    Case(
        Lint.FACTOR_WITHOUT_RATIONALE,
        LintLevel.WARN,
        no_rationale,
        (DISCLOSURE,),
        ("f-order",),
    ),
    Case(Lint.LINT_CONFIG_NOT_APPLICABLE, LintLevel.WARN, not_applicable, (), ()),
    Case(
        Lint.UNVERIFIED_TREATMENT,
        LintLevel.ALLOW,
        unverified,
        (TAMPERING,),
        ("f-order",),
    ),
    Case(
        Lint.UNTREATED_RISK_ABOVE,
        LintLevel.ALLOW,
        shop,
        (DISCLOSURE,),
        ("f-order",),
        LintConfig(untreated_risk_above=RiskLevel.HIGH),
    ),
    Case(
        Lint.RESIDUAL_ABOVE_RATING,
        LintLevel.WARN,
        residual_above,
        (DISCLOSURE,),
        ("f-order",),
    ),
    Case(
        Lint.MITIGATION_WITHOUT_CONTROL,
        LintLevel.WARN,
        no_control,
        (TAMPERING,),
        ("f-order",),
    ),
    Case(
        Lint.UNVALIDATED_ASSUMPTION,
        LintLevel.WARN,
        unvalidated_assumption,
        (),
        (),
        assumptions=("vpn",),
    ),
    Case(
        Lint.TREATMENT_RELIES_ON_INVALID_ASSUMPTION,
        LintLevel.DENY,
        invalid_assumption,
        (TAMPERING,),
        ("f-order",),
        assumptions=("pki",),
    ),
]


def enable(case: Case, level: LintLevel) -> LintConfig:
    """Set the level of the lint of a case, with what the lint needs."""
    threshold = None if case.config is None else case.config.untreated_risk_above
    return LintConfig({case.lint: level}, untreated_risk_above=threshold)


def run(case: Case, config: LintConfig | None) -> Analysis:
    model, assessment = case.build()
    return analyze(model, assessment, lints=config, raise_on_deny=False)


def findings_of(analysis: Analysis, lint: Lint) -> list[LintFinding]:
    return [finding for finding in analysis.lints if finding.lint is lint]


def ids(case: Case) -> str:
    return case.lint.value


# -- the registry ----------------------------------------------------------------


def test_the_lint_ids_are_stable() -> None:
    assert {lint.value for lint in Lint} == {
        "missing-required-property",
        "unassessed-threat",
        "orphaned-assessment",
        "eliminated-threat-still-present",
        "disconnected-element",
        "flow-without-data",
        "paired-flows-not-opposite",
        "factor-without-rationale",
        "unverified-treatment",
        "untreated-risk-above",
        "residual-above-rating",
        "mitigation-without-control",
        "unvalidated-assumption",
        "treatment-relies-on-invalid-assumption",
        "lint-config-not-applicable",
        "no-threat-sources",
        "data-store-without-data",
    }
    assert {case.lint for case in CASES} == set(Lint)


# -- per lint --------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=ids)
def test_a_lint_finds_what_it_is_for_and_names_the_ids(case: Case) -> None:
    analysis = run(case, enable(case, LintLevel.WARN))
    findings = findings_of(analysis, case.lint)
    assert [(f.threats, f.elements, f.assumptions) for f in findings] == [
        (case.threats, case.elements, case.assumptions)
    ]
    for finding in findings:
        assert finding.level is LintLevel.WARN
        for identifier in (*finding.threats, *finding.elements, *finding.assumptions):
            assert identifier in finding.message


@pytest.mark.parametrize("case", CASES, ids=ids)
def test_the_default_level(case: Case) -> None:
    analysis = run(case, None)
    findings = findings_of(analysis, case.lint)
    if case.default is LintLevel.ALLOW:
        assert findings == []
    else:
        assert findings
        assert {finding.level for finding in findings} == {case.default}


@pytest.mark.parametrize("level", list(LintLevel), ids=lambda level: level.value)
@pytest.mark.parametrize("case", CASES, ids=ids)
def test_a_level_can_be_set_for_every_lint(case: Case, level: LintLevel) -> None:
    config = enable(case, level)
    findings = findings_of(run(case, config), case.lint)
    if level is LintLevel.ALLOW:
        assert findings == []
    else:
        assert findings
        assert {finding.level for finding in findings} == {level}


@pytest.mark.parametrize(
    "case",
    [case for case in CASES if case.lint is not Lint.UNTREATED_RISK_ABOVE],
    ids=ids,
)
def test_a_model_without_the_problem_has_no_finding(case: Case) -> None:
    # A model that is fine for every lint but its own: the shop with an
    # assessment that settles everything.
    model = web_shop
    assessment = Assessment(model)
    assessment.threat(three_rules.spoofing, customer).not_applicable("Not needed.")
    assessment.threat(three_rules.flow_tampering, f_order).not_applicable("Not needed.")
    assessment.threat(
        three_rules.unencrypted_confidential_flow, f_order
    ).not_applicable("Not needed.")
    assessment.threat("STRIDE.R.no-audit-logging@orders/api").not_applicable(
        "Not needed."
    )
    config = LintConfig({case.lint: LintLevel.WARN})
    analysis = analyze(model, assessment, lints=config, raise_on_deny=False)
    assert findings_of(analysis, case.lint) == []


def test_the_shop_has_the_expected_findings() -> None:
    analysis = analyze(web_shop, web_shop_assessment)
    assert [(f.lint, f.level, f.threats) for f in analysis.lints] == [
        (Lint.ORPHANED_ASSESSMENT, LintLevel.WARN, (STORE,)),
        (Lint.UNASSESSED_THREAT, LintLevel.WARN, (REPUDIATION,)),
    ]
    assert str(analysis.lints[1]).startswith("warn unassessed-threat: ")


def test_findings_are_sorted_by_lint_then_ids() -> None:
    config = LintConfig(
        {lint: LintLevel.WARN for lint in Lint},
        untreated_risk_above=RiskLevel.NONE,
    )
    analysis = analyze(web_shop, web_shop_assessment, lints=config)
    keys = [
        (str(f.lint), f.threats, f.assumptions, f.assets, f.elements, f.message)
        for f in analysis.lints
    ]
    assert keys == sorted(keys)
    assert len({f.lint for f in analysis.lints}) >= 3


def test_the_order_of_the_model_does_not_change_the_findings() -> None:
    # End to end only: lowering sorts by ID itself. That the core sorts
    # findings independent of the IR order is tested in tests/integration/lints.rs.
    a, b = Process("a", "A"), Process("b", "B")
    forward = Model(
        "m",
        "M",
        profile=spoofing_only,
        flows=[Flow("f1", "F1", a, b), Flow("f2", "F2", b, a)],
        elements=[Process("x", "X"), Process("y", "Y")],
    )
    backward = Model(
        "m",
        "M",
        profile=spoofing_only,
        flows=[Flow("f2", "F2", b, a), Flow("f1", "F1", a, b)],
        elements=[Process("y", "Y"), Process("x", "X")],
    )
    assert analyze(forward).lints == analyze(backward).lints
    assert [f.elements for f in analyze(forward).lints] == [
        ("x",),
        ("y",),
        ("f1",),
        ("f2",),
    ]


@pytest.mark.parametrize("assessment", [None, fresh()], ids=["none", "empty"])
def test_a_first_run_has_one_finding_for_all_threats(
    assessment: Assessment | None,
) -> None:
    analysis = analyze(web_shop, assessment)
    [finding] = findings_of(analysis, Lint.UNASSESSED_THREAT)
    assert str(finding) == (
        "warn unassessed-threat: 4 threats are identified: there is no assessment yet"
    )
    assert finding.threats == finding.elements == ()
    with pytest.raises(LintError) as raised:
        analyze(
            web_shop,
            assessment,
            lints=LintConfig({Lint.UNASSESSED_THREAT: LintLevel.DENY}),
        )
    assert [f.message for f in raised.value.findings] == [finding.message]
    assert len(raised.value.analysis.threats) == 4


def test_the_first_entry_brings_back_a_finding_per_threat() -> None:
    assessment = fresh()
    assessment.threat(REPUDIATION).not_applicable("Logged elsewhere.")
    analysis = analyze(web_shop, assessment)
    assert [f.threats for f in findings_of(analysis, Lint.UNASSESSED_THREAT)] == [
        (threat.id,)
        for threat in sorted(analysis.threats, key=lambda threat: threat.id)
        if threat.id != REPUDIATION
    ]


def test_an_unassessed_threat_with_an_orphaned_entry_does_not_claim_no_entry() -> None:
    assessment = fresh()
    assessment.threat(REPUDIATION).duplicate_of(
        "STRIDE.T.flow-tampering@f-gone", "Same."
    )
    analysis = analyze(web_shop, assessment)
    [finding] = [
        f
        for f in findings_of(analysis, Lint.UNASSESSED_THREAT)
        if REPUDIATION in f.threats
    ]
    assert "has no entry" not in finding.message


def without_threats(**options: Any) -> Model:
    """An unencrypted flow between processes, which `spoofing_only` ignores."""
    source, destination = Process("a", "A"), Process("b", "B")
    flow = Flow("f", "Flow", source, destination, data=[order_data])
    return Model("m", "M", flows=[flow], **options)


@pytest.mark.parametrize(
    "options",
    [
        {},
        {"rating_scheme": acme_risk},
        {"profile": Profile("acme", rating_scheme=acme_risk)},
    ],
    ids=["no profile", "only a scheme", "a profile without rules"],
)
def test_a_model_that_can_have_no_threats_has_a_finding(
    options: dict[str, Any],
) -> None:
    analysis = analyze(without_threats(**options))
    assert analysis.threats == ()
    assert [str(finding) for finding in analysis.lints] == [
        "warn no-threat-sources: no threats are possible: the model has no rules"
        " from a profile and no manual threats"
    ]
    with pytest.raises(LintError):
        analyze(
            without_threats(**options),
            lints=LintConfig({Lint.NO_THREAT_SOURCES: LintLevel.DENY}),
        )


def test_rules_that_match_nothing_are_no_finding() -> None:
    analysis = analyze(without_threats(profile=spoofing_only))
    assert (analysis.threats, analysis.lints) == ((), ())


def test_a_model_with_only_manual_threats_needs_no_profile() -> None:
    model = without_threats()
    theft = ManualThreat("theft", "Theft", element=model.flows[0].source)
    model.threats.append(theft)
    analysis = analyze(model)
    assert [finding.lint for finding in analysis.lints] == [Lint.UNASSESSED_THREAT]


def test_an_empty_model_has_no_finding() -> None:
    assert analyze(Model("m", "M")).lints == ()


class Archive(DataStore):
    """A store type of the user."""


@pytest.mark.parametrize(
    "store",
    [
        DataStore("db", "DB"),
        DataStore("db", "DB", assets=[order_data]),
        Archive("db", "DB"),
    ],
    ids=["nothing", "only a named asset", "a type of the user"],
)
def test_a_store_without_data_is_one_finding(store: DataStore[Any]) -> None:
    # However many flows it has.
    app = Process("app", "App")
    flows = [
        Flow("f-read", "Read", store, app, data=[order_data]),
        Flow("f-write", "Write", app, store, data=[order_data]),
    ]
    analysis = analyze(Model("m", "M", profile=spoofing_only, flows=flows))
    assert [(str(f), f.elements) for f in analysis.lints] == [
        ("warn data-store-without-data: data store 'db' stores no asset", ("db",))
    ]


def test_a_store_needs_not_list_everything_its_flows_carry() -> None:
    # The password only opens the database, which doesn't keep it.
    password = Asset("db-password", "Password of the database")
    app, store = Process("app", "App"), DataStore("db", "DB", data=[order_data])
    flows = [
        Flow("f-ask", "Query", app, store, data=[password]),
        Flow("f-answer", "Result", store, app, data=[order_data]),
    ]
    analysis = analyze(Model("m", "M", profile=spoofing_only, flows=flows))
    assert analysis.lints == ()


# -- deny ------------------------------------------------------------------------


def test_deny_raises_with_all_findings_and_the_analysis() -> None:
    config = LintConfig(
        {
            Lint.UNASSESSED_THREAT: LintLevel.DENY,
            Lint.ORPHANED_ASSESSMENT: LintLevel.DENY,
        }
    )
    with pytest.raises(LintError) as raised:
        analyze(web_shop, web_shop_assessment, lints=config)
    error = raised.value
    assert [finding.lint for finding in error.findings] == [
        Lint.ORPHANED_ASSESSMENT,
        Lint.UNASSESSED_THREAT,
    ]
    assert str(error).startswith("2 lint findings at level deny:")
    assert STORE in str(error)
    assert REPUDIATION in str(error)
    assert isinstance(error.analysis, Analysis)
    assert error.analysis.lints == error.findings
    assert len(error.analysis.threats) == 4


def test_the_error_names_one_finding_in_the_singular() -> None:
    config = LintConfig({Lint.UNASSESSED_THREAT: LintLevel.DENY})
    with pytest.raises(LintError, match=r"^1 lint finding at level deny:"):
        analyze(web_shop, web_shop_assessment, lints=config)


def test_the_error_carries_warnings_in_the_analysis_only() -> None:
    config = LintConfig({Lint.UNASSESSED_THREAT: LintLevel.DENY})
    with pytest.raises(LintError) as raised:
        analyze(web_shop, web_shop_assessment, lints=config)
    assert len(raised.value.findings) == 1
    assert {f.level for f in raised.value.analysis.lints} == {
        LintLevel.DENY,
        LintLevel.WARN,
    }


def test_a_missing_required_property_is_denied_by_default() -> None:
    model, _ = missing_required()
    with pytest.raises(LintError) as raised:
        analyze(model)
    assert [f.lint for f in raised.value.findings] == [Lint.MISSING_REQUIRED_PROPERTY]
    assert "owner" in raised.value.findings[0].message


def test_raise_on_deny_false_returns_the_analysis() -> None:
    model, _ = missing_required()
    analysis = analyze(model, raise_on_deny=False)
    assert [(f.lint, f.level) for f in analysis.lints] == [
        (Lint.MISSING_REQUIRED_PROPERTY, LintLevel.DENY)
    ]


def test_warnings_do_not_raise() -> None:
    assert analyze(web_shop, web_shop_assessment).lints


def test_a_report_can_be_made_from_the_error() -> None:
    model, _ = missing_required()
    with pytest.raises(LintError) as raised:
        analyze(model)
    pdf = raised.value.analysis.report(creation_date=datetime.date(2027, 1, 1))
    assert pdf.startswith(b"%PDF")


def test_allow_runs_nothing() -> None:
    config = LintConfig({lint: LintLevel.ALLOW for lint in Lint})
    analysis = analyze(web_shop, web_shop_assessment, lints=config)
    assert analysis.lints == ()
    model, _ = missing_required()
    assert analyze(model, lints=config).lints == ()


# -- configuration ---------------------------------------------------------------


def test_the_layers_are_the_profile_then_the_model_then_the_call() -> None:
    lint = Lint.UNASSESSED_THREAT

    def levels(
        profile: LintLevel | None, model: LintLevel | None, call: LintLevel | None
    ) -> set[LintLevel]:
        def config(level: LintLevel | None) -> LintConfig:
            return LintConfig() if level is None else LintConfig({lint: level})

        configured = Profile(
            "p",
            rules=three_rules.profile.rules,
            rating_scheme=three_rules.profile.rating_scheme,
            lints=config(profile),
        )
        built = Model(
            "m",
            "M",
            profile=configured,
            flows=[f_order, f_confirm],
            lints=config(model),
        )
        analysis = analyze(
            built, lints=None if call is None else config(call), raise_on_deny=False
        )
        return {f.level for f in analysis.lints if f.lint is lint}

    assert levels(None, None, None) == {LintLevel.WARN}
    assert levels(LintLevel.DENY, None, None) == {LintLevel.DENY}
    assert levels(LintLevel.DENY, LintLevel.WARN, None) == {LintLevel.WARN}
    assert levels(LintLevel.DENY, LintLevel.WARN, LintLevel.DENY) == {LintLevel.DENY}
    assert levels(LintLevel.DENY, LintLevel.DENY, LintLevel.ALLOW) == set()
    assert levels(None, LintLevel.ALLOW, None) == set()


def test_the_risk_level_is_layered_like_the_levels() -> None:
    def untreated(profile: LintConfig, model: LintConfig) -> list[tuple[str, ...]]:
        configured = Profile(
            "p",
            rules=three_rules.profile.rules,
            rating_scheme=three_rules.profile.rating_scheme,
            lints=profile,
        )
        built = Model(
            "m", "M", profile=configured, flows=[f_order, f_confirm], lints=model
        )
        assessment = Assessment(built)
        assessment.threat(three_rules.unencrypted_confidential_flow, f_order).rate(
            rated_high()
        )
        analysis = analyze(built, assessment, raise_on_deny=False)
        return [f.threats for f in findings_of(analysis, Lint.UNTREATED_RISK_ABOVE)]

    on = LintConfig(
        {Lint.UNTREATED_RISK_ABOVE: LintLevel.WARN},
        untreated_risk_above=RiskLevel.HIGH,
    )
    # The profile turns the lint on and sets the risk level.
    assert untreated(on, LintConfig()) == [(DISCLOSURE,)]
    # The model raises the risk level above the rating.
    raised = LintConfig(untreated_risk_above=RiskLevel.CRITICAL)
    assert untreated(on, raised) == []
    # The profile sets the risk level, the model turns the lint on.
    level_only = LintConfig(untreated_risk_above=RiskLevel.HIGH)
    assert untreated(level_only, LintConfig(on.levels)) == [(DISCLOSURE,)]


def test_a_derived_profile_keeps_the_lint_defaults() -> None:
    profile = Profile("p", lints=LintConfig({Lint.FLOW_WITHOUT_DATA: LintLevel.DENY}))
    assert profile.derive("q").lints == profile.lints


def test_layers_can_be_combined_per_lint() -> None:
    base = LintConfig({"a": LintLevel.WARN, Lint.FLOW_WITHOUT_DATA: LintLevel.DENY})
    top = LintConfig({"a": LintLevel.ALLOW}, untreated_risk_above=RiskLevel.LOW)
    merged = top.over(base)
    assert dict(merged.levels) == {
        "a": LintLevel.ALLOW,
        "flow-without-data": LintLevel.DENY,
    }
    assert merged.untreated_risk_above is RiskLevel.LOW
    assert base.over(top).untreated_risk_above is RiskLevel.LOW


def test_the_ir_carries_the_merged_levels_sorted() -> None:
    config = LintConfig(
        {Lint.UNASSESSED_THREAT: LintLevel.DENY, "flow-without-data": LintLevel.ALLOW},
        untreated_risk_above=RiskLevel.HIGH,
    )
    assert lower(web_shop, lints=config)["lints"] == {
        "levels": {"flow-without-data": "allow", "unassessed-threat": "deny"},
        "untreated_risk_above": {
            "id": "threatweaver.rating.RiskLevel",
            "variant": "HIGH",
            "layer": "call",
        },
    }
    assert lower(web_shop)["lints"] == {"levels": {}, "untreated_risk_above": None}


def test_an_unknown_lint_is_a_model_error() -> None:
    with pytest.raises(ModelError, match="unknown lint 'no-such-lint'"):
        analyze(web_shop, lints=LintConfig({"no-such-lint": LintLevel.WARN}))


def test_a_level_that_is_not_a_lint_level_is_a_model_error() -> None:
    config = LintConfig({Lint.FLOW_WITHOUT_DATA: "deny"})  # pyright: ignore[reportArgumentType]
    with pytest.raises(
        ModelError, match="lint 'flow-without-data': expected a LintLevel"
    ):
        analyze(web_shop, lints=config)


def test_untreated_risk_above_needs_a_risk_level_once_it_is_on() -> None:
    config = LintConfig({Lint.UNTREATED_RISK_ABOVE: LintLevel.WARN})
    with pytest.raises(ModelError, match="no risk level is configured"):
        analyze(web_shop, lints=config)
    analyze(web_shop, lints=LintConfig({Lint.UNTREATED_RISK_ABOVE: LintLevel.ALLOW}))


def test_the_risk_level_must_come_from_the_scale_of_the_scheme() -> None:
    with pytest.raises(
        ModelError, match=r"expected a level of 'threatweaver\.rating\.RiskLevel'"
    ):
        analyze(web_shop, lints=LintConfig(untreated_risk_above=OtherScale.HIGH))
    not_a_scale = LintConfig(untreated_risk_above="HIGH")  # pyright: ignore[reportArgumentType]
    with pytest.raises(ModelError, match="expected a member of a Scale"):
        analyze(web_shop, lints=not_a_scale)


def test_a_lint_config_does_not_change_with_the_dict_it_was_made_from() -> None:
    levels: dict[Lint | str, LintLevel] = {Lint.FLOW_WITHOUT_DATA: LintLevel.WARN}
    config = LintConfig(levels)
    levels[Lint.FLOW_WITHOUT_DATA] = LintLevel.DENY
    assert config.levels == {Lint.FLOW_WITHOUT_DATA: LintLevel.WARN}


def test_the_risk_level_is_keyword_only() -> None:
    # A list, so that pyright accepts the call before and after the fix.
    arguments: list[Any] = [{}, RiskLevel.HIGH]
    with pytest.raises(TypeError):
        LintConfig(*arguments)


def test_a_lint_config_can_be_copied_and_pickled() -> None:
    config = LintConfig(
        {Lint.FLOW_WITHOUT_DATA: LintLevel.DENY}, untreated_risk_above=RiskLevel.HIGH
    )
    assert copy.deepcopy(config) == config
    assert pickle.loads(pickle.dumps(config)) == config
    model = copy.deepcopy(web_shop)
    assert analyze(model).lints == analyze(web_shop).lints


def test_an_invalid_assumption_is_denied_by_default() -> None:
    model, assessment = invalid_assumption()
    with pytest.raises(LintError) as info:
        analyze(model, assessment)
    (finding,) = info.value.findings
    assert finding.lint is Lint.TREATMENT_RELIES_ON_INVALID_ASSUMPTION
    assert finding.message == (
        f"threat '{TAMPERING}': the 'accept' treatment relies on the invalid"
        " assumption 'pki'"
    )
    assert (finding.assumptions, finding.assets) == (("pki",), ())


def test_an_unvalidated_assumption_is_a_warning() -> None:
    model, _ = unvalidated_assumption()
    analysis = analyze(model)
    (finding,) = findings_of(analysis, Lint.UNVALIDATED_ASSUMPTION)
    assert (
        str(finding) == "warn unvalidated-assumption: assumption 'vpn' is unvalidated"
    )


# -- rating schemes: the thresholds of profiles and schemes with several factors --


def test_a_profile_threshold_on_the_scale_of_a_replaced_scheme_is_reported() -> None:
    # The lint doesn't run, and says so once.
    model, _ = not_applicable()
    analysis = analyze(model, lints=LintConfig(), raise_on_deny=False)
    findings = findings_of(analysis, Lint.LINT_CONFIG_NOT_APPLICABLE)
    assert [str(finding) for finding in findings] == [
        "warn lint-config-not-applicable: untreated-risk-above doesn't run: its"
        " threshold 'test_rating_schemes.AcmeLevel.HIGH' from the profile 'acme'"
        " isn't on the level scale 'threatweaver.rating.RiskLevel' of the scheme"
        " 'threatweaver.rating.simple'"
    ]
    assert findings_of(analysis, Lint.UNTREATED_RISK_ABOVE) == []
    only = findings[0]
    assert (only.threats, only.elements, only.assets, only.assumptions) == ((),) * 4


def test_a_threshold_that_is_not_enabled_is_no_finding() -> None:
    model, _ = not_applicable()
    quiet = LintConfig({Lint.UNTREATED_RISK_ABOVE: LintLevel.ALLOW})
    analysis = analyze(model, lints=quiet, raise_on_deny=False)
    assert findings_of(analysis, Lint.LINT_CONFIG_NOT_APPLICABLE) == []


def test_a_threshold_of_the_wrong_scale_from_the_model_is_a_problem() -> None:
    # The model or the call wrote it for this model.
    model, _ = not_applicable()
    with pytest.raises(ModelError, match="expected a level of"):
        analyze(
            Model(
                "shop",
                "Web shop",
                profile=acme_profile(),
                rating_scheme=simple_scheme,
                lints=LintConfig(untreated_risk_above=AcmeLevel.LOW),
            )
        )
    with pytest.raises(ModelError, match="expected a level of"):
        analyze(model, lints=LintConfig(untreated_risk_above=AcmeLevel.LOW))


def test_a_threshold_on_the_scale_of_the_scheme_runs_the_lint() -> None:
    model = Model(
        "shop",
        "Web shop",
        profile=three_rules.profile,
        rating_scheme=acme_risk,
        flows=web_shop.flows,
        boundaries=web_shop.boundaries,
        lints=LintConfig(
            {Lint.UNTREATED_RISK_ABOVE: LintLevel.WARN},
            untreated_risk_above=AcmeLevel.HIGH,
        ),
    )
    assessment = Assessment(model)
    assessment.threat(three_rules.unencrypted_confidential_flow, f_order).rate(
        acme_risk.rating(
            likelihood=Likelihood.LIKELY.because("Open."),
            impact=Impact.SEVERE.because("Card data."),
        )
    )
    analysis = analyze(model, assessment)
    untreated = findings_of(analysis, Lint.UNTREATED_RISK_ABOVE)
    assert [finding.threats for finding in untreated] == [(DISCLOSURE,)]
    assert "is rated CRITICAL" in untreated[0].message


def test_a_profile_threshold_that_does_not_fit_its_own_scheme_is_a_problem() -> None:
    profile = Profile(
        "acme",
        rules=three_rules.profile.rules,
        rating_scheme=acme_risk,
        lints=LintConfig(untreated_risk_above=RiskLevel.HIGH),
    )
    model = Model("shop", "Web shop", profile=profile)
    problems = [
        "profile 'acme': untreated_risk_above RiskLevel.HIGH is not on the level"
        " scale AcmeLevel of its scheme 'acme.risk-4x4'"
    ]
    assert lowering_problems(model) == problems
    # The profile wrote it for another scale than its own, whatever scheme the
    # model brings.
    replaced = Model("shop", "Web shop", profile=profile, rating_scheme=simple_scheme)
    assert lowering_problems(replaced) == problems


def acme_assessment() -> tuple[Model[Any], Assessment[Any]]:
    model = Model(
        "shop",
        "Web shop",
        profile=three_rules.profile,
        rating_scheme=acme_risk,
        flows=web_shop.flows,
        boundaries=web_shop.boundaries,
    )
    return model, Assessment(model)


def test_one_finding_per_rating_lists_the_factors_in_the_order_of_the_scheme() -> None:
    model, assessment = acme_assessment()
    assessment.threat(three_rules.flow_tampering, f_order).rate(
        acme_risk.rating(likelihood=Likelihood.POSSIBLE, impact=Impact.MAJOR)
    ).treat(
        Mitigate(
            "Signed orders.",
            controls=[order_signing],
            residual=acme_risk.residual(likelihood=Likelihood.RARE),
        )
    )
    assessment.threat(three_rules.unencrypted_confidential_flow, f_order).rate(
        acme_risk.rating(
            likelihood=Likelihood.LIKELY.because("Open."), impact=Impact.SEVERE
        )
    )
    analysis = analyze(model, assessment)
    messages = [
        finding.message
        for finding in findings_of(analysis, Lint.FACTOR_WITHOUT_RATIONALE)
    ]
    assert messages == [
        f"threat '{DISCLOSURE}': the rating factor 'impact' has no rationale",
        f"threat '{TAMPERING}': the rating factors 'likelihood', 'impact' have no"
        " rationale",
        f"threat '{TAMPERING}': the residual factor 'likelihood' has no rationale",
    ]


def test_a_residual_with_the_same_level_and_a_higher_value_is_above_the_rating() -> (
    None
):
    model = Model(
        "shop",
        "Web shop",
        profile=three_rules.profile,
        rating_scheme=acme_5x5,
        flows=web_shop.flows,
        boundaries=web_shop.boundaries,
    )
    assessment = Assessment(model)
    assessment.threat(three_rules.flow_tampering, f_order).rate(
        acme_5x5.rating(
            exposure=Exposure.LIKELY.because("a"),
            safety=Harm.NOTICEABLE.because("b"),
            financial=Harm.SERIOUS.because("c"),
        )
    ).treat(
        Mitigate(
            "A new interface.",
            controls=[order_signing],
            residual=acme_5x5.residual(exposure=Exposure.CERTAIN.because("d")),
        )
    )
    analysis = analyze(model, assessment)
    assert [
        finding.message for finding in findings_of(analysis, Lint.RESIDUAL_ABOVE_RATING)
    ] == [
        f"threat '{TAMPERING}': the residual risk MEDIUM (4) is above the rating"
        " MEDIUM (3)"
    ]
