"""Static typing checks, verified by pyright (`just lint`).

Every `assert_type` must hold, and every `# pyright: ignore` marks a misuse that
pyright has to reject. `reportUnnecessaryTypeIgnoreComment` fails the check when
a marked line is no error. The `check_` functions are not collected by pytest:
they only have to type-check, and some would fail at runtime on purpose.
"""

from __future__ import annotations

from typing import assert_type

from threatweaver import (
    Boundary,
    Component,
    DataAsset,
    DataStore,
    DataStoreProps,
    Expr,
    ExternalEntity,
    ExternalEntityProps,
    Flow,
    FlowProps,
    Level,
    ListExpr,
    Model,
    Process,
    ProcessProps,
    Prop,
    Rule,
    prop,
)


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


def test_the_module_imports() -> None:
    assert callable(check_instances_hold_plain_values)
