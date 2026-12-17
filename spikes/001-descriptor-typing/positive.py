"""The M0 example (web shop) written against the sketch. Must type-check."""

from __future__ import annotations

from typing import assert_type

from tw_model import (
    DataAsset,
    DataStore,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    Process,
    ProcessProps,
    Rule,
)
from tw_sketch import Expr, ListExpr, Prop, Props, prop


# -- extended schema bound to a specialized element type (ADR-0023) ---------


class WebAppProps(ProcessProps):
    audit_logging: Prop[bool] = prop(default=False)
    session_ttl: Prop[int] = prop(default=3600)


class WebApp(Process[WebAppProps]):
    """A web application."""


class MyFlowProps(FlowProps):
    retries: Prop[int] = prop(default=0)


class MyFlow(Flow[MyFlowProps]):
    """A flow with an extended schema."""


# -- instances: plain values -------------------------------------------------

props = WebAppProps(audit_logging=False)
assert_type(props.audit_logging, bool)
assert_type(props.session_ttl, int)

flow_props = FlowProps(protocol="https", encrypted=False)
assert_type(flow_props.encrypted, bool)
assert_type(flow_props.protocol, str)

card = DataAsset("card-data", "Card data", Level.HIGH)
assert_type(card.confidentiality, Level)

customer = ExternalEntity("customer", "Customer")
api = WebApp("api", "Orders API", WebAppProps(audit_logging=False))
db = DataStore("db", "Orders DB")
f_order = Flow(
    "f-order",
    "Place order",
    customer,
    api,
    data=[card],
    props=FlowProps(protocol="https", encrypted=False),
)
assert_type(f_order, Flow[FlowProps])
assert_type(f_order.props, FlowProps)
assert_type(f_order.props.encrypted, bool)
assert_type(f_order.data, list[DataAsset])

f_plain = Flow("f-plain", "No props", api, db)
assert_type(f_plain, Flow[FlowProps])  # default type argument

my = MyFlow("f-my", "Mine", api, db, props=MyFlowProps(retries=3))
assert_type(my.props.retries, int)
assert_type(my.props.encrypted, bool)  # inherited field

# -- classes: expressions ------------------------------------------------------

assert_type(FlowProps.encrypted, Expr[bool])
assert_type(FlowProps.protocol, Expr[str])
assert_type(MyFlowProps.retries, Expr[int])
assert_type(MyFlowProps.encrypted, Expr[bool])  # inherited
assert_type(DataAsset.confidentiality, Expr[Level])
assert_type(Flow.data, ListExpr[DataAsset])

assert_type(FlowProps.encrypted.is_(False), Expr[bool])
assert_type(FlowProps.encrypted == False, Expr[bool])  # noqa: E712
assert_type(FlowProps.protocol == "https", Expr[bool])
assert_type(MyFlowProps.retries >= 3, Expr[bool])
assert_type(DataAsset.confidentiality >= Level.HIGH, Expr[bool])
assert_type(FlowProps.protocol.in_(["https", "mqtts"]), Expr[bool])
assert_type(FlowProps.protocol.is_set(), Expr[bool])

# -- rules -------------------------------------------------------------------------

confidential = Flow.data.any(DataAsset.confidentiality >= Level.HIGH)
assert_type(confidential, Expr[bool])

rules = (
    Rule(id="STRIDE.S.external-entity", target=ExternalEntity, title="Spoofing"),
    Rule(
        id="STRIDE.T.flow-tampering",
        target=Flow,
        when=FlowProps.encrypted.is_(False) & Flow.crosses_boundary.is_(True),
        title="Tampering with {{ target.name }}",
    ),
    Rule(
        id="STRIDE.I.unencrypted-confidential-flow",
        target=Flow,
        when=FlowProps.encrypted.is_(False)
        & Flow.data.any(DataAsset.confidentiality >= Level.HIGH),
        title="Confidential data sent unencrypted",
    ),
    Rule(
        id="STRIDE.R.no-audit-logging",
        target=WebApp,
        when=WebAppProps.audit_logging.is_(False),
        title="No audit logging in {{ target.name }}",
    ),
)
assert_type(rules[1].target, type[Flow[FlowProps]])
assert_type(rules[3].target, type[WebApp])

# Boolean logic composes.
both = (FlowProps.encrypted == True) | ~FlowProps.authenticated  # noqa: E712
assert_type(both, Expr[bool])
unused: Props | None = None
