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
    FlowProps(encrypted="yes")  # pyright: ignore
    FlowProps(typo=True)  # pyright: ignore
    props.audit_logging = "no"  # pyright: ignore
    print(props.nonexistent)  # pyright: ignore

    entity = ExternalEntity("user", "User")
    api = WebApp("api", "API")
    Flow("f", "F", entity, api, props=WebAppProps())  # pyright: ignore
    MyFlow("f", "F", entity, api, props=FlowProps())  # pyright: ignore

    _ = FlowProps.encrypted >= 1  # pyright: ignore
    _ = FlowProps.protocol.is_(3)  # pyright: ignore
    _ = DataAsset.confidentiality >= 5  # pyright: ignore
    _ = FlowProps.protocol & FlowProps.encrypted  # pyright: ignore
    _ = FlowProps.encrypted & FlowProps.protocol  # pyright: ignore
    _ = Flow.data.any(DataAsset.confidentiality)  # pyright: ignore
    _ = Flow.data.any(Level.HIGH)  # pyright: ignore
    if FlowProps.encrypted:  # pyright: ignore
        pass

    Process("p", "P", FlowProps())  # pyright: ignore
    DataAsset("d", "D", confidentiality="high")  # pyright: ignore
    Flow("f", "F", entity, api, data=[api])  # pyright: ignore
    Component("c", "C", ports={"x": DataAsset("d", "D")})  # pyright: ignore
    Boundary("b", "B", [DataAsset("d", "D")])  # pyright: ignore
    Model("m", "M", flows=[api])  # pyright: ignore

    Rule(id="r", target=Flow, title="t", when=Flow.data)  # pyright: ignore
    Rule(id="r", target=Flow, title="t", when=FlowProps.protocol)  # pyright: ignore
    Rule(id="r", target=int, title="t")  # pyright: ignore
    Rule(id="r", target=WebApp, title="t", when=True)  # pyright: ignore


def test_the_module_imports() -> None:
    assert callable(check_instances_hold_plain_values)
