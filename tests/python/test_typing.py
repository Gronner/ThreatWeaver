"""Static typing checks, verified by pyright (`just lint`).

Every `assert_type` must hold, and every `# pyright: ignore` marks a misuse that
pyright has to reject. `reportUnnecessaryTypeIgnoreComment` fails the check when
a marked line is no error. The `check_` functions are not collected by pytest:
they only have to type-check, and some would fail at runtime on purpose.
"""

from __future__ import annotations

from datetime import date
from enum import Enum
from pathlib import Path
from typing import Any, assert_type

import three_rules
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
    ControlKind,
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
    PairExpr,
    Process,
    ProcessProps,
    Profile,
    Prop,
    Rated,
    RatingView,
    RequestResponse,
    RiskLevel,
    Rule,
    Scale,
    SimpleRating,
    Status,
    Stride,
    Threat,
    Transfer,
    Treatment,
    Verification,
    analyze,
    prop,
    request_response,
)
from threatweaver.profiles import KEEP, generic, simple
from threatweaver.rating import (
    Factor,
    MatrixRating,
    MatrixResidual,
    Max,
    Rating,
    RatingScheme,
    Residual,
    Sum,
    Thresholds,
    composed_scheme,
    cvss31,
    matrix,
)
from threatweaver.rating.cvss31 import AttackVector as Cvss31AttackVector
from threatweaver.rating.cvss31 import Cvss31Rating
from threatweaver.rating.cvss40 import AttackVector as Cvss40AttackVector
from threatweaver.rating.cvss40 import Cvss40Rating
from threatweaver.rating.cvss40 import scheme as cvss40_scheme


class WebAppProps(ProcessProps):
    audit_logging: Prop[bool] = prop(default=False)
    session_ttl: Prop[int] = prop(default=3600)


class WebApp(Process[WebAppProps]):
    pass


class Severity(Enum):
    MODERATE = 2
    SEVERE = 4


class SafetyAsset(Asset):
    severity: Prop[Severity] = prop()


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
        "f", "F", entity, api, data=[Asset("d", "D", confidentiality=Level.HIGH)]
    )
    assert_type(flow, Flow[FlowProps])  # the default schema
    assert_type(flow.props.encrypted, bool)
    assert_type(flow.data, list[Asset])

    mine = MyFlow("m", "M", entity, api, props=MyFlowProps(retries=2))
    assert_type(mine.props.retries, int)
    assert_type(mine.props.encrypted, bool)  # inherited field

    assert_type(flow.pair, Flow[Any] | None)
    assert_type(request_response("i", "I", entity, api), RequestResponse)
    assert_type(request_response("i", "I", entity, api).request, Flow[Any])

    request_response("i", "I", entity, api, assets=[api])  # pyright: ignore[reportArgumentType]

    assert_type(DataStore("db", "DB").props, DataStoreProps)
    assert_type(entity.props, ExternalEntityProps)
    assert_type(Process("p", "P").props, ProcessProps)


def check_classes_give_expressions() -> None:
    assert_type(FlowProps.encrypted, Expr[bool])
    assert_type(FlowProps.protocol, Expr[str])
    assert_type(MyFlowProps.retries, Expr[int])
    assert_type(MyFlowProps.encrypted, Expr[bool])
    assert_type(Asset.confidentiality, Expr[Level])
    assert_type(Flow.data, ListExpr[Asset])
    assert_type(Flow.crosses_boundary, Expr[bool])
    assert_type(Flow.pair, PairExpr)
    assert_type(Flow.pair.where(~FlowProps.encrypted), Expr[bool])
    assert_type(Flow.pair.is_set(), Expr[bool])

    assert_type(~FlowProps.encrypted, Expr[bool])
    assert_type(FlowProps.protocol == "https", Expr[bool])
    assert_type(FlowProps.protocol.is_("https"), Expr[bool])
    assert_type(FlowProps.protocol.in_(["https", "mqtts"]), Expr[bool])
    assert_type(FlowProps.encrypted.is_set(), Expr[bool])
    assert_type(MyFlowProps.retries >= 3, Expr[bool])
    assert_type(Asset.confidentiality >= Level.HIGH, Expr[bool])
    assert_type(
        ~FlowProps.encrypted & Flow.data.any(Asset.confidentiality >= Level.HIGH),
        Expr[bool],
    )


def check_assets() -> None:
    injury = SafetyAsset("injury", "Injury", severity=Severity.SEVERE)
    assert_type(injury, SafetyAsset)
    assert_type(injury.severity, Severity)
    assert_type(injury.confidentiality, Level)  # inherited from Asset
    SafetyAsset("injury", "Injury", confidentiality=Level.LOW, description="d")

    assert_type(Asset.confidentiality, Expr[Level])
    assert_type(Asset.integrity, Expr[Level])
    assert_type(Asset.availability, Expr[Level])
    assert_type(SafetyAsset.severity, Expr[Severity])
    assert_type(SafetyAsset.severity >= Severity.MODERATE, Expr[bool])

    entity, api = ExternalEntity("user", "User"), Process("api", "API")
    flow = Flow("f", "F", entity, api, assets=[injury])
    assert_type(flow.assets, list[Asset])
    assert_type(flow.affected_assets, list[Asset])
    assert_type(api.affected_assets, list[Asset])
    assert_type(
        DataStore("db", "DB", data=[injury], assets=[injury]).assets, list[Asset]
    )
    Model("m", "M", assets=[injury])

    assert_type(Flow.assets, ListExpr[Asset])
    assert_type(Flow.affected_assets, ListExpr[Asset])
    assert_type(Process.affected_assets, ListExpr[Asset])
    assert_type(Flow.affected_assets.of_type(SafetyAsset), ListExpr[SafetyAsset])
    assert_type(
        Flow.affected_assets.of_type(SafetyAsset).any(
            SafetyAsset.severity >= Severity.SEVERE
        ),
        Expr[bool],
    )


def check_ownership() -> None:
    lock = Control("lock-auth", "Lock auth")
    injury = SafetyAsset("injury", "Injury", severity=Severity.SEVERE)
    component = Component("locker", "Locker", controls=[lock], assets=[injury])
    assert_type(component.controls, tuple[Control, ...])
    assert_type(component.assets, tuple[Asset, ...])
    assert_type(lock.component, Component | None)
    assert_type(injury.component, Component | None)


def check_control_kinds() -> None:
    control = Control(
        "lock-auth",
        "Lock auth",
        kinds=[ControlKind.AUTHENTICATION, Severity.SEVERE],
        evidence=["DOC-31"],
    )
    assert_type(control.kinds, list[Enum])
    Rule(id="r", target=Flow, title="T", addressed_by=[ControlKind.INTEGRITY])
    Rule(id="r", target=Flow, title="T", addressed_by=[])
    ManualThreat("m", "M", element=Process("p", "P"), addressed_by=[Severity.SEVERE])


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
    model = Model("m", "M", profile=three_rules.profile)
    assessment = Assessment(model)
    customer = ExternalEntity("customer", "Customer")
    f_order = Flow("f-order", "Order", customer, customer)
    rating = SimpleRating(level=RiskLevel.HIGH)
    residual = SimpleRating.residual(level=RiskLevel.LOW)

    entry = assessment.threat(three_rules.flow_tampering, f_order)
    assert_type(entry, Entry[SimpleRating])
    assert_type(assessment.threat(three_rules.spoofing, customer), Entry[SimpleRating])
    assert_type(
        assessment.threat("STRIDE.T.flow-tampering@f-order"), Entry[SimpleRating]
    )
    assert_type(entry.rate(rating), Entry[SimpleRating])
    assert_type(entry.treat(Accept("fine")), Entry[SimpleRating])
    assert_type(entry.treat(Mitigate("done", residual=residual)), Entry[SimpleRating])
    assert_type(entry.treat(Transfer("insured")), Entry[SimpleRating])
    assert_type(
        entry.treat(Transfer("insured", residual=residual)), Entry[SimpleRating]
    )
    assert_type(
        entry.treat(Eliminate("gone", change_reference="ADR-12")), Entry[SimpleRating]
    )
    assert_type(
        entry.verify(Verification(evidence=["T-1"], date=date(2027, 1, 1))),
        Entry[SimpleRating],
    )
    assert_type(entry.not_applicable("no"), Entry[SimpleRating])
    assert_type(
        entry.duplicate_of("STRIDE.T.flow-tampering@f-order", "same"),
        Entry[SimpleRating],
    )
    assert_type(
        entry.duplicate_of(three_rules.flow_tampering, f_order, "same"),
        Entry[SimpleRating],
    )

    vpn = Assumption(
        "vpn",
        "VPN",
        status=AssumptionStatus.VALIDATED,
        relates_to=[customer, f_order, Asset("d", "D"), Boundary("b", "B")],
        evidence=["NET-1"],
    )
    assert_type(Model("m", "M", assumptions=[vpn]), Model[SimpleRating])
    supply_chain = ManualThreat(
        "supply-chain", "Compromised dependency", element=f_order, references=["CWE-1"]
    )
    assert_type(supply_chain, ManualThreat)
    assert_type(Model("m", "M", threats=[supply_chain]), Model[SimpleRating])
    assert_type(assessment.threat(supply_chain), Entry[SimpleRating])
    assert_type(entry.duplicate_of(supply_chain, "same"), Entry[SimpleRating])
    assert_type(entry.treat(Accept("fine", assumptions=[vpn])), Entry[SimpleRating])
    assert_type(
        entry.treat(Mitigate("done", residual=residual, assumptions=[vpn])),
        Entry[SimpleRating],
    )


def check_views(analysis: Analysis) -> None:
    threat = analysis.threats[0]
    assert_type(threat, Threat)
    assert_type(threat.status, Status)
    assert_type(threat.category, Enum | None)
    assert_type(threat.category is Stride.TAMPERING, bool)
    assert_type(threat.controls[0].kinds, tuple[Enum, ...])
    print(threat.controls[0].kinds[0].variant)  # pyright: ignore[reportAttributeAccessIssue, reportUnknownArgumentType, reportUnknownMemberType]
    assert_type(threat.rating, RatingView | None)
    if threat.rating is not None:
        assert_type(threat.rating.level, Scale)
    if threat.residual is not None:
        assert_type(threat.residual.level, Scale)
    assert_type(analysis.orphans, tuple[Orphan, ...])
    assert_type(analysis.orphans[0].reason, OrphanReason)
    assert_type(analysis.eliminated[0].status, Status)
    assert_type(analysis.assumptions, tuple[AssumptionView, ...])
    assert_type(analysis.assumptions[0].status, AssumptionStatus)
    assert_type(threat.relies_on_invalid_assumption, bool)
    if threat.treatment is not None:
        assert_type(threat.treatment.assumptions, tuple[AssumptionView, ...])


def relation_has_secrets(data: ListExpr[Asset]) -> Expr[bool]:
    return data.any(Asset.confidentiality >= Level.HIGH)


def treatment_for(level: RiskLevel) -> Treatment[SimpleRating]:
    if level is RiskLevel.LOW:
        return Accept("The risk is low.")
    return Transfer("The supplier takes the risk.")


def check_annotations_of_helpers() -> None:
    assert_type(relation_has_secrets(Flow.data), Expr[bool])
    assert_type(relation_has_secrets(DataStore.data), Expr[bool])
    pair: PairExpr = Flow.pair
    assert_type(pair.is_set(), Expr[bool])
    entry = Assessment(Model("m", "M")).threat("r@e")
    assert_type(entry.treat(treatment_for(RiskLevel.LOW)), Entry[SimpleRating])
    treatments: list[Treatment] = [Accept("fine"), Transfer("insured")]
    entry.treat(treatments[0])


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
    props.audit_loging = True  # pyright: ignore[reportAttributeAccessIssue]
    asset = SafetyAsset("i", "I")
    asset.severty = Severity.SEVERE  # pyright: ignore[reportAttributeAccessIssue]
    print(props.nonexistent)  # pyright: ignore[reportAttributeAccessIssue, reportUnknownArgumentType, reportUnknownMemberType]

    entity = ExternalEntity("user", "User")
    api = WebApp("api", "API")
    Flow("f", "F", entity, api, props=WebAppProps())  # pyright: ignore[reportArgumentType]
    MyFlow("f", "F", entity, api, props=FlowProps())  # pyright: ignore[reportArgumentType]

    _ = FlowProps.encrypted >= 1  # pyright: ignore[reportOperatorIssue, reportUnknownVariableType]
    _ = FlowProps.protocol.is_(3)  # pyright: ignore[reportArgumentType]
    _ = Asset.confidentiality >= 5  # pyright: ignore[reportOperatorIssue, reportUnknownVariableType]
    _ = FlowProps.protocol & FlowProps.encrypted  # pyright: ignore[reportOperatorIssue, reportUnknownVariableType]
    _ = FlowProps.encrypted & FlowProps.protocol  # pyright: ignore[reportOperatorIssue, reportUnknownVariableType]
    _ = Flow.data.any(Asset.confidentiality)  # pyright: ignore[reportArgumentType]
    _ = Flow.data.any(Level.HIGH)  # pyright: ignore[reportArgumentType]
    _ = Flow.pair.where(FlowProps.protocol)  # pyright: ignore[reportArgumentType]
    if FlowProps.encrypted:  # pyright: ignore[reportGeneralTypeIssues]
        pass
    # `and` and `or` aren't reported, they only raise.
    _ = not Flow.pair  # pyright: ignore[reportGeneralTypeIssues]
    _ = not Flow.data  # pyright: ignore[reportGeneralTypeIssues]
    _ = Flow.pair == None  # noqa: E711  # pyright: ignore[reportUnnecessaryComparison]
    _ = Flow.data == []  # pyright: ignore[reportUnnecessaryComparison]

    Process("p", "P", FlowProps())  # pyright: ignore[reportArgumentType]
    Asset("d", "D", confidentiality="high")  # pyright: ignore[reportArgumentType]
    Flow("f", "F", entity, api, data=[api])  # pyright: ignore[reportArgumentType]
    SafetyAsset("i", "I", severity=3)  # pyright: ignore[reportArgumentType]
    SafetyAsset("i", "I", colour=1)  # pyright: ignore[reportCallIssue]
    Asset("d", "D", severity=Severity.SEVERE)  # pyright: ignore[reportCallIssue]
    Flow("f", "F", entity, api, assets=[api])  # pyright: ignore[reportArgumentType]
    Model("m", "M", assets=[api])  # pyright: ignore[reportArgumentType]
    _ = Flow.affected_assets.of_type(Process)  # pyright: ignore[reportArgumentType, reportUnknownVariableType]
    _ = Flow.affected_assets.of_type(SafetyAsset).any(Level.HIGH)  # pyright: ignore[reportArgumentType]
    Control("c", "C", kinds=[1])  # pyright: ignore[reportArgumentType]
    Rule(id="r", target=Flow, title="T", addressed_by=[1])  # pyright: ignore[reportArgumentType]
    Component("c", "C", controls=[api])  # pyright: ignore[reportArgumentType]
    Component("c", "C", assets=[Control("x", "X")])  # pyright: ignore[reportArgumentType]
    Component("c", "C", ports={"x": Asset("d", "D")})  # pyright: ignore[reportArgumentType]
    Boundary("b", "B", [Asset("d", "D")])  # pyright: ignore[reportArgumentType]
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
    assessment.threat(three_rules.flow_tampering, entity)  # pyright: ignore[reportArgumentType]
    assessment.threat(three_rules.flow_tampering)  # pyright: ignore[reportArgumentType, reportCallIssue]
    entry = assessment.threat(three_rules.flow_tampering, f_order)
    entry.rate(RiskLevel.HIGH)  # pyright: ignore[reportArgumentType]
    entry.rate(residual)  # pyright: ignore[reportArgumentType]
    entry.treat(Mitigate("done"))  # pyright: ignore[reportCallIssue]
    entry.treat(Accept("fine", residual=residual))  # pyright: ignore[reportCallIssue]
    entry.treat(Eliminate("gone"))  # pyright: ignore[reportCallIssue]
    entry.treat(rating)  # pyright: ignore[reportArgumentType]
    entry.verify(Verification(evidence=["T-1"], date="2027-01-01"))  # pyright: ignore[reportArgumentType]
    entry.duplicate_of(three_rules.flow_tampering, entity, "same")  # pyright: ignore[reportArgumentType]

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


class OtherRating(Rating):
    """A rating of a scheme that isn't the simple one."""

    level: Factor[RiskLevel]


class OtherResidual(Residual[OtherRating]):
    level: Factor[RiskLevel] | None = None


other_scheme = RatingScheme(
    id="other",
    kind="composed",
    level="level",
    levels=RiskLevel,
    factors={"level": RiskLevel},
    rating=OtherRating,
    residual=OtherResidual,
)


def check_the_scheme_picks_the_rating_class() -> None:
    assert_type(other_scheme, RatingScheme[OtherRating, OtherResidual])
    assert_type(Model("m", "M"), Model[SimpleRating])
    assert_type(Model("m", "M", profile=simple.profile), Model[SimpleRating])
    assert_type(Model("m", "M", profile=generic.profile), Model[Cvss40Rating])
    assert_type(
        Model("m", "M", profile=generic.profile, rating_scheme=cvss31.scheme),
        Model[Cvss31Rating],
    )
    assert_type(generic.profile, Profile[Cvss40Rating])
    assert_type(Model("m", "M", rating_scheme=other_scheme), Model[OtherRating])
    assert_type(
        Model("m", "M", profile=simple.profile, rating_scheme=other_scheme),
        Model[OtherRating],
    )
    assert_type(Profile("p"), Profile[SimpleRating])
    assert_type(Profile("p", rating_scheme=other_scheme), Profile[OtherRating])
    base = Profile("p", rating_scheme=other_scheme)
    assert_type(base.derive("q"), Profile[OtherRating])
    assert_type(base.derive("q", rating_scheme=KEEP), Profile[OtherRating])
    assert_type(base.derive("q", rating_scheme=None), Profile[SimpleRating])
    assert_type(base.derive("q", rating_scheme=cvss40_scheme), Profile[Cvss40Rating])
    assert_type(generic.profile.derive("q", template=None), Profile[Cvss40Rating])
    base.derive("q", add=["STRIDE.S.process"])  # pyright: ignore[reportArgumentType]
    base.derive("q", replace=["STRIDE.S.process"])  # pyright: ignore[reportArgumentType]
    base.derive("q", remove=[3])  # pyright: ignore[reportArgumentType]
    assert_type(
        Model("m", "M", profile=Profile("p", rating_scheme=other_scheme)),
        Model[OtherRating],
    )
    assert_type(Assessment(Model("m", "M")), Assessment[SimpleRating])
    other_model = Model("m", "M", rating_scheme=other_scheme)
    entry = Assessment(other_model).threat("r@e")
    assert_type(entry, Entry[OtherRating])
    assert_type(entry.rate(OtherRating(level=RiskLevel.LOW)), Entry[OtherRating])
    residual = OtherResidual(level=RiskLevel.LOW)
    assert_type(entry.treat(Mitigate("done", residual=residual)), Entry[OtherRating])
    assert_type(entry.treat(Transfer("insured")), Entry[OtherRating])
    assert_type(entry.treat(Accept("fine")), Entry[OtherRating])


def check_a_cvss_rating_of_another_version_is_rejected() -> None:
    entry = Assessment(Model("m", "M", profile=generic.profile)).threat("r@e")
    entry.treat(Mitigate("done", residual=Cvss31Rating.residual()))  # pyright: ignore[reportArgumentType]
    entry.treat(Transfer("insured", residual=Cvss31Rating.residual()))  # pyright: ignore[reportArgumentType]
    entry.treat(
        Mitigate(
            "done",
            residual=Cvss40Rating.residual(attack_vector=Cvss40AttackVector.LOCAL),
        )
    )
    Cvss40Rating.residual(attack_vector=Cvss31AttackVector.LOCAL)  # pyright: ignore[reportArgumentType]


def check_another_scheme_is_rejected(analysis: Analysis) -> None:
    other_model = Model("m", "M", rating_scheme=other_scheme)
    entry = Assessment(other_model).threat("r@e")
    entry.rate(SimpleRating(level=RiskLevel.HIGH))  # pyright: ignore[reportArgumentType]
    entry.treat(Mitigate("done", residual=SimpleRating.residual()))  # pyright: ignore[reportArgumentType]
    entry.treat(Transfer("insured", residual=SimpleRating.residual()))  # pyright: ignore[reportArgumentType]
    simple_entry = Assessment(Model("m", "M")).threat("r@e")
    simple_entry.rate(OtherRating(level=RiskLevel.HIGH))  # pyright: ignore[reportArgumentType]
    simple_entry.treat(Mitigate("done", residual=OtherResidual()))  # pyright: ignore[reportArgumentType]
    simple_entry.rate(SimpleRating.residual())  # pyright: ignore[reportArgumentType]
    analyze(other_model, Assessment(Model("m", "M")))  # pyright: ignore[reportArgumentType]
    Model("m", "M", rating_scheme=simple.profile)  # pyright: ignore[reportArgumentType, reportCallIssue]
    Profile("p", rating_scheme="simple")  # pyright: ignore[reportArgumentType, reportCallIssue]


class Likelihood(Scale):
    RARE = 1
    LIKELY = 2


class Impact(Scale):
    MINOR = 1
    MAJOR = 2


class Exposure(Scale):
    REMOTE = 1
    CERTAIN = 2


class Harm(Scale):
    NEGLIGIBLE = 1
    GRAVE = 2


class AcmeRating(Rating):
    exposure: Factor[Exposure]
    safety: Factor[Harm]


class AcmeResidual(Residual[AcmeRating]):
    exposure: Factor[Exposure] | None = None
    safety: Factor[Harm] | None = None


risk = matrix(
    "r",
    likelihood=Likelihood,
    impact=Impact,
    cells={
        Likelihood.RARE: (RiskLevel.LOW, RiskLevel.MEDIUM),
        Likelihood.LIKELY: (RiskLevel.MEDIUM, RiskLevel.HIGH),
    },
)
acme = composed_scheme(
    "acme",
    rating=AcmeRating,
    residual=AcmeResidual,
    levels=RiskLevel,
    level=Thresholds(
        Sum("exposure", Max("safety", "safety")),
        below=RiskLevel.NONE,
        at_least={1: RiskLevel.LOW},
    ),
)


def check_a_matrix_is_typed_by_its_scales() -> None:
    assert_type(
        risk,
        RatingScheme[
            MatrixRating[Likelihood, Impact], MatrixResidual[Likelihood, Impact]
        ],
    )
    rating = risk.rating(
        likelihood=Likelihood.RARE.because("Needs the key."), impact=Impact.MINOR
    )
    assert_type(rating, MatrixRating[Likelihood, Impact])
    residual = risk.residual(likelihood=Likelihood.RARE)
    assert_type(residual, MatrixResidual[Likelihood, Impact])
    model = Model("m", "M", rating_scheme=risk)
    assert_type(model, Model[MatrixRating[Likelihood, Impact]])
    entry = Assessment(model).threat("r@e")
    assert_type(entry.rate(rating), Entry[MatrixRating[Likelihood, Impact]])
    entry.treat(Mitigate("done", residual=residual))
    # Another scheme, and a factor from another scale.
    entry.rate(SimpleRating(level=RiskLevel.HIGH))  # pyright: ignore[reportArgumentType]
    entry.treat(Mitigate("done", residual=SimpleRating.residual()))  # pyright: ignore[reportArgumentType]
    risk.rating(likelihood=Impact.MINOR, impact=Impact.MINOR)  # pyright: ignore[reportArgumentType]
    MatrixRating[Likelihood, Impact](likelihood=Likelihood.RARE, impact=Likelihood.RARE)  # pyright: ignore[reportArgumentType]
    risk.residual(impact=Likelihood.RARE)  # pyright: ignore[reportArgumentType]
    risk.rating(likelihood=Likelihood.RARE)  # pyright: ignore[reportCallIssue]


def check_a_custom_scheme_is_typed_by_its_classes() -> None:
    assert_type(acme, RatingScheme[AcmeRating, AcmeResidual])
    model = Model("m", "M", profile=three_rules.profile, rating_scheme=acme)
    assert_type(model, Model[AcmeRating])
    entry = Assessment(model).threat("r@e")
    rating = acme.rating(exposure=Exposure.REMOTE, safety=Harm.GRAVE.because("x"))
    assert_type(rating, AcmeRating)
    assert_type(entry.rate(rating), Entry[AcmeRating])
    entry.treat(Mitigate("done", residual=acme.residual(safety=Harm.NEGLIGIBLE)))
    acme.rating(exposure=Harm.GRAVE, safety=Harm.GRAVE)  # pyright: ignore[reportArgumentType]
    acme.rating(exposure=Exposure.REMOTE)  # pyright: ignore[reportCallIssue]
    entry.rate(acme.residual())  # pyright: ignore[reportArgumentType]
    analyze(model, Assessment(Model("m", "M", rating_scheme=risk)))  # pyright: ignore[reportArgumentType]


def test_the_module_imports() -> None:
    assert callable(check_instances_hold_plain_values)
