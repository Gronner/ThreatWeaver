"""The web shop: the reference model of the tests.

The elements, the expected threats, statuses and orphans, and the variations
are described in `tests/data/webshop.md`.
"""

from __future__ import annotations

from datetime import date

import three_rules
from threatweaver import (
    Assessment,
    Asset,
    Boundary,
    Component,
    Control,
    DataStore,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    Mitigate,
    Model,
    Process,
    ProcessProps,
    Prop,
    RiskLevel,
    Rule,
    SimpleRating,
    Stride,
    Verification,
    prop,
)
from threatweaver.profiles import Profile
from threatweaver.rating import simple as simple_scheme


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

card_data = Asset("card-data", "Card data", confidentiality=Level.HIGH)
order_data = Asset("order-data", "Order data", confidentiality=Level.MEDIUM)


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


order_signing = Control(
    "order-signing",
    "Signed orders",
    description="The client signs each order, and the API checks the signature.",
)

customer = ExternalEntity("customer", "Customer")
shop = orders("orders")

f_order = Flow(
    "f-order",
    "Place order",
    customer,
    shop.port("api"),
    data=[card_data, order_data],
    props=FlowProps(protocol="https", encrypted=False),
    controls=[order_signing],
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

profile = Profile(
    "shop",
    rules=[
        three_rules.spoofing,
        three_rules.flow_tampering,
        three_rules.unencrypted_confidential_flow,
        no_audit_logging,
    ],
    rating_scheme=simple_scheme,
)

model = Model(
    "shop",
    "Web shop",
    profile=profile,
    flows=[f_order, f_confirm],
    boundaries=[internet, cloud],
)

assessment = Assessment(model)

assessment.threat(three_rules.flow_tampering, f_order).rate(
    SimpleRating(level=RiskLevel.HIGH.because("Orders cross the internet unencrypted."))
).treat(
    Mitigate(
        "The client signs every order. The API rejects orders with a bad signature.",
        controls=[order_signing],
        residual=SimpleRating.residual(
            level=RiskLevel.LOW.because("Changing an order needs the signing key."),
        ),
    )
).verify(Verification(evidence=["TEST-117"], date=date(2027, 1, 15), by="QA"))

assessment.threat(three_rules.unencrypted_confidential_flow, f_order).rate(
    SimpleRating(level=RiskLevel.HIGH.because("Card data is readable on the way."))
)

assessment.threat(three_rules.spoofing, customer).not_applicable(
    "The shop has no customer accounts. Posing as a customer gains nothing."
)

# No threat: orders/f-store doesn't cross a boundary.
assessment.threat("STRIDE.T.flow-tampering@orders/f-store").rate(
    SimpleRating(level=RiskLevel.MEDIUM.because("The database link is unencrypted."))
)
