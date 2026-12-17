"""The M0 example: a web shop (see docs/milestones/m0/example-model.md)."""

from __future__ import annotations

from threatweaver import (
    Boundary,
    Component,
    DataAsset,
    DataStore,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    Model,
    Process,
    ProcessProps,
    Prop,
    Rule,
    Stride,
    prop,
)
from threatweaver.profiles import generic


class WebAppProps(ProcessProps):
    audit_logging: Prop[bool] = prop()


class WebApp(Process[WebAppProps]):
    """A web application with an audit log."""


no_audit_logging = Rule(
    id="STRIDE.R.no-audit-logging",
    category=Stride.REPUDIATION,
    target=WebApp,
    when=~WebAppProps.audit_logging,
    title="No audit logging in {{ target.name }}",
)

card_data = DataAsset("card-data", "Card data", confidentiality=Level.HIGH)
order_data = DataAsset("order-data", "Order data", confidentiality=Level.MEDIUM)


def orders(id: str) -> Component:
    api = WebApp("api", "Orders API", WebAppProps(audit_logging=False))
    db = DataStore("db", "Orders database", data=[order_data])
    store = Flow(
        "f-store",
        "Store order",
        api,
        db,
        data=[order_data],
        props=FlowProps(encrypted=False),
    )
    return Component(id, "Orders", flows=[store], ports={"api": api})


customer = ExternalEntity("customer", "Customer")
shop = orders("orders")

f_order = Flow(
    "f-order",
    "Place order",
    customer,
    shop.port("api"),
    data=[card_data, order_data],
    props=FlowProps(protocol="https", encrypted=False),
)
f_confirm = Flow(
    "f-confirm",
    "Confirm order",
    shop.port("api"),
    customer,
    data=[order_data],
    props=FlowProps(protocol="https", encrypted=True),
    pair=f_order,
)

internet = Boundary("internet", "Internet", [customer])
cloud = Boundary("cloud", "Cloud", [shop])

model = Model(
    "shop",
    "Web shop",
    profile=generic.profile.extended("shop", no_audit_logging),
    flows=[f_order, f_confirm],
    boundaries=[internet, cloud],
)
