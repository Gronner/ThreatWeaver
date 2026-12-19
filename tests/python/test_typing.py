"""Static typing checks, verified by pyright (`just lint`).

Every `assert_type` must hold, and every `# pyright: ignore` marks a misuse that
pyright has to reject. `reportUnnecessaryTypeIgnoreComment` fails the check when
a marked line is no error. The `check_` functions are not collected by pytest:
they only have to type-check, and some would fail at runtime on purpose.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import assert_type

from threatweaver import (
    Accept,
    Analysis,
    Assessment,
    Assumption,
    AssumptionStatus,
    AssumptionView,
    Boundary,
    Component,
    DataAsset,
    DataStore,
    DataStoreProps,
    Eliminate,
    Entry,
    Expr,
    ExternalEntity,
    ExternalEntityProps,
    Flow,
    FlowProps,
    Level,
    ListExpr,
    ManualThreat,
    Mitigate,
    Model,
    Orphan,
    OrphanReason,
    Process,
    ProcessProps,
    Prop,
    Rated,
    RatingView,
    RiskLevel,
    Rule,
    SimpleRating,
    Status,
    Threat,
    Transfer,
    Verification,
    prop,
)
from threatweaver.profiles import generic


class WebAppProps(ProcessProps):
    audit_logging: Prop[bool] = prop(default=False)
    session_ttl: Prop[int] = prop(default=3600)


class WebApp(Process[WebAppProps]):
    pass


class MyFlowProps(FlowProps):
    retries: Prop[int] = prop(default=0)


class MyFlow(Flow[MyFlowProps]):
    pass


def check_instances_hold_plain_values() -> None:
    props = WebAppProps(audit_logging=False)
    assert_type(props.audit_logging, bool)
    assert_type(props.session_ttl, int)
    assert_type(FlowProps(protocol="https").protocol, str)

    api = WebApp("api", "API", props)
    assert_type(api.props, WebAppProps)
    assert_type(api.props.audit_logging, bool)

    entity = ExternalEntity("user", "User")
    flow = Flow(
        "f", "F", entity, api, data=[DataAsset("d", "D", confidentiality=Level.HIGH)]
    )
    assert_type(flow, Flow[FlowProps])  # the default schema
    assert_type(flow.props.encrypted, bool)
    assert_type(flow.data, list[DataAsset])

    mine = MyFlow("m", "M", entity, api, props=MyFlowProps(retries=2))
    assert_type(mine.props.retries, int)
    assert_type(mine.props.encrypted, bool)  # inherited field

    assert_type(DataStore("db", "DB").props, DataStoreProps)
    assert_type(entity.props, ExternalEntityProps)
    assert_type(Process("p", "P").props, ProcessProps)


def check_classes_give_expressions() -> None:
    assert_type(FlowProps.encrypted, Expr[bool])
    assert_type(FlowProps.protocol, Expr[str])
    assert_type(MyFlowProps.retries, Expr[int])
    assert_type(MyFlowProps.encrypted, Expr[bool])
    assert_type(DataAsset.confidentiality, Expr[Level])
    assert_type(Flow.data, ListExpr[DataAsset])
    assert_type(Flow.crosses_boundary, Expr[bool])

    assert_type(~FlowProps.encrypted, Expr[bool])
    assert_type(FlowProps.protocol == "https", Expr[bool])
    assert_type(FlowProps.protocol.is_("https"), Expr[bool])
    assert_type(FlowProps.protocol.in_(["https", "mqtts"]), Expr[bool])
    assert_type(FlowProps.encrypted.is_set(), Expr[bool])
    assert_type(MyFlowProps.retries >= 3, Expr[bool])
    assert_type(DataAsset.confidentiality >= Level.HIGH, Expr[bool])
    assert_type(
        ~FlowProps.encrypted & Flow.data.any(DataAsset.confidentiality >= Level.HIGH),
        Expr[bool],
    )


def check_rules() -> None:
    rule = Rule(id="r", target=WebApp, title="t", when=~WebAppProps.audit_logging)
    assert_type(rule.target, type[WebApp])
    assert_type(Rule(id="r", target=Flow, title="t").target, type[Flow[FlowProps]])


def check_ratings() -> None:
    assert_type(RiskLevel.HIGH.because("why"), Rated[RiskLevel])
    rating = SimpleRating(level=RiskLevel.HIGH.because("why"))
    assert_type(rating, SimpleRating)
    SimpleRating(level=RiskLevel.LOW)
    SimpleRating.residual()
    SimpleRating.residual(level=RiskLevel.LOW.because("why"))


def check_assessment() -> None:
    model = Model("m", "M", profile=generic.profile)
    assessment = Assessment(model)
    customer = ExternalEntity("customer", "Customer")
    f_order = Flow("f-order", "Order", customer, customer)
    rating = SimpleRating(level=RiskLevel.HIGH)
    residual = SimpleRating.residual(level=RiskLevel.LOW)

    entry = assessment.threat(generic.flow_tampering, f_order)
    assert_type(entry, Entry)
    assert_type(assessment.threat(generic.spoofing, customer), Entry)
    assert_type(assessment.threat("STRIDE.T.flow-tampering@f-order"), Entry)
    assert_type(entry.rate(rating), Entry)
    assert_type(entry.treat(Accept("fine")), Entry)
    assert_type(entry.treat(Mitigate("done", residual=residual)), Entry)
    assert_type(entry.treat(Transfer("insured")), Entry)
    assert_type(entry.treat(Transfer("insured", residual=residual)), Entry)
    assert_type(entry.treat(Eliminate("gone", change_reference="ADR-12")), Entry)
    assert_type(
        entry.verify(Verification(evidence=["T-1"], date=date(2027, 1, 1))), Entry
    )
    assert_type(entry.not_applicable("no"), Entry)
    assert_type(entry.duplicate_of("STRIDE.T.flow-tampering@f-order", "same"), Entry)
    assert_type(entry.duplicate_of(generic.flow_tampering, f_order, "same"), Entry)

    vpn = Assumption(
        "vpn",
        "VPN",
        status=AssumptionStatus.VALIDATED,
        relates_to=[customer, f_order, DataAsset("d", "D"), Boundary("b", "B")],
        evidence=["NET-1"],
    )
    assert_type(Model("m", "M", assumptions=[vpn]), Model)
    supply_chain = ManualThreat(
        "supply-chain", "Compromised dependency", element=f_order, references=["CWE-1"]
    )
    assert_type(supply_chain, ManualThreat)
    assert_type(Model("m", "M", threats=[supply_chain]), Model)
    assert_type(assessment.threat(supply_chain), Entry)
    assert_type(entry.duplicate_of(supply_chain, "same"), Entry)
    assert_type(entry.treat(Accept("fine", assumptions=[vpn])), Entry)
    assert_type(
        entry.treat(Mitigate("done", residual=residual, assumptions=[vpn])), Entry
    )


def check_views(analysis: Analysis) -> None:
    threat = analysis.threats[0]
    assert_type(threat, Threat)
    assert_type(threat.status, Status)
    assert_type(threat.rating, RatingView | None)
    if threat.rating is not None:
        assert_type(threat.rating.level, RiskLevel)
    if threat.residual is not None:
        assert_type(threat.residual.level, RiskLevel)
    assert_type(analysis.orphans, tuple[Orphan, ...])
    assert_type(analysis.orphans[0].reason, OrphanReason)
    assert_type(analysis.eliminated[0].status, Status)
    assert_type(analysis.assumptions, tuple[AssumptionView, ...])
    assert_type(analysis.assumptions[0].status, AssumptionStatus)
    assert_type(threat.relies_on_invalid_assumption, bool)
    if threat.treatment is not None:
        assert_type(threat.treatment.assumptions, tuple[AssumptionView, ...])


def check_report(analysis: Analysis) -> None:
    assert_type(analysis.report(), bytes)
    assert_type(
        analysis.report(
            "report.pdf",
            template=Path("template"),
            fonts=["fonts", Path("more")],
            creation_date=date(2027, 1, 15),
            language="de",
            pdf_ua=False,
        ),
        bytes,
    )
    analysis.report(creation_date="2027-01-15")  # pyright: ignore[reportArgumentType]
    analysis.report(pdf_ua="yes")  # pyright: ignore[reportArgumentType]


def check_misuse_is_rejected() -> None:
    props = WebAppProps()
    FlowProps(encrypted="yes")  # pyright: ignore[reportArgumentType]
    FlowProps(typo=True)  # pyright: ignore[reportCallIssue]
    props.audit_logging = "no"  # pyright: ignore[reportAttributeAccessIssue]
    print(props.nonexistent)  # pyright: ignore[reportAttributeAccessIssue, reportUnknownArgumentType, reportUnknownMemberType]

    entity = ExternalEntity("user", "User")
    api = WebApp("api", "API")
    Flow("f", "F", entity, api, props=WebAppProps())  # pyright: ignore[reportArgumentType]
    MyFlow("f", "F", entity, api, props=FlowProps())  # pyright: ignore[reportArgumentType]

    _ = FlowProps.encrypted >= 1  # pyright: ignore[reportOperatorIssue, reportUnknownVariableType]
    _ = FlowProps.protocol.is_(3)  # pyright: ignore[reportArgumentType]
    _ = DataAsset.confidentiality >= 5  # pyright: ignore[reportOperatorIssue, reportUnknownVariableType]
    _ = FlowProps.protocol & FlowProps.encrypted  # pyright: ignore[reportOperatorIssue, reportUnknownVariableType]
    _ = FlowProps.encrypted & FlowProps.protocol  # pyright: ignore[reportOperatorIssue, reportUnknownVariableType]
    _ = Flow.data.any(DataAsset.confidentiality)  # pyright: ignore[reportArgumentType]
    _ = Flow.data.any(Level.HIGH)  # pyright: ignore[reportArgumentType]
    if FlowProps.encrypted:  # pyright: ignore[reportGeneralTypeIssues]
        pass

    Process("p", "P", FlowProps())  # pyright: ignore[reportArgumentType]
    DataAsset("d", "D", confidentiality="high")  # pyright: ignore[reportArgumentType]
    Flow("f", "F", entity, api, data=[api])  # pyright: ignore[reportArgumentType]
    Component("c", "C", ports={"x": DataAsset("d", "D")})  # pyright: ignore[reportArgumentType]
    Boundary("b", "B", [DataAsset("d", "D")])  # pyright: ignore[reportArgumentType]
    Model("m", "M", flows=[api])  # pyright: ignore[reportArgumentType]

    Rule(id="r", target=Flow, title="t", when=Flow.data)  # pyright: ignore[reportArgumentType]
    Rule(id="r", target=Flow, title="t", when=FlowProps.protocol)  # pyright: ignore[reportArgumentType]
    Rule(id="r", target=int, title="t")  # pyright: ignore[reportArgumentType]
    Rule(id="r", target=WebApp, title="t", when=True)  # pyright: ignore[reportArgumentType]

    assessment = Assessment(Model("m", "M"))
    rating = SimpleRating(level=RiskLevel.HIGH)
    residual = SimpleRating.residual(level=RiskLevel.LOW)
    f_order = Flow("f-order", "Order", entity, api)
    SimpleRating(level=Level.HIGH)  # pyright: ignore[reportArgumentType]
    RiskLevel.HIGH.because(3)  # pyright: ignore[reportArgumentType]
    assessment.threat(generic.flow_tampering, entity)  # pyright: ignore[reportArgumentType]
    assessment.threat(generic.flow_tampering)  # pyright: ignore[reportArgumentType, reportCallIssue]
    entry = assessment.threat(generic.flow_tampering, f_order)
    entry.rate(RiskLevel.HIGH)  # pyright: ignore[reportArgumentType]
    entry.rate(residual)  # pyright: ignore[reportArgumentType]
    entry.treat(Mitigate("done"))  # pyright: ignore[reportCallIssue]
    entry.treat(Accept("fine", residual=residual))  # pyright: ignore[reportCallIssue]
    entry.treat(Eliminate("gone"))  # pyright: ignore[reportCallIssue]
    entry.treat(rating)  # pyright: ignore[reportArgumentType]
    entry.verify(Verification(evidence=["T-1"], date="2027-01-01"))  # pyright: ignore[reportArgumentType]
    entry.duplicate_of(generic.flow_tampering, entity, "same")  # pyright: ignore[reportArgumentType]

    ManualThreat("m", "M", element="api")  # pyright: ignore[reportArgumentType]
    ManualThreat("m", "M")  # pyright: ignore[reportCallIssue]
    ManualThreat("m", "M", element=api, category="tampering")  # pyright: ignore[reportArgumentType]
    Model("m", "M", threats=[entity])  # pyright: ignore[reportArgumentType]
    assessment.threat(ManualThreat("m", "M", element=api), api)  # pyright: ignore[reportArgumentType]
    entry.duplicate_of(f_order, "same")  # pyright: ignore[reportArgumentType, reportCallIssue]
    Assumption("a", "A", status="invalid")  # pyright: ignore[reportArgumentType]
    Assumption("a", "A", relates_to=["api"])  # pyright: ignore[reportArgumentType]
    Assumption("a", "A", relates_to=[rating])  # pyright: ignore[reportArgumentType]
    Model("m", "M", assumptions=[entity])  # pyright: ignore[reportArgumentType]
    Accept("fine", assumptions=[api])  # pyright: ignore[reportArgumentType]


def test_the_module_imports() -> None:
    assert callable(check_instances_hold_plain_values)
