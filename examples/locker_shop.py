"""Example A: a web shop with pickup lockers.

This is the running example of ThreatWeaver v1. It shows, on the `generic`
profile (STRIDE per element):

- a profile derived from `generic` with rules of its own, one replaced rule and
  one removed rule,
- a component (`locker`) used twice, with ports,
- a request/response pair (`request_response`),
- assets that no element carries (`reputation`) and a safety asset with its own
  property schema,
- controls with kinds and evidence,
- an assumption and a manual threat,
- an assessment on the organization's own 4x4 risk matrix: rated, mitigated and
  verified, accepted, transferred and not applicable.

Run `python examples/locker_shop.py` to print the threats and the findings and
to write `locker_shop.pdf` next to this file.

`build` makes the model and its assessment. Its arguments change one detail, so
that you can see which threat appears or goes away.
"""

from __future__ import annotations

from datetime import date
from enum import Enum
from pathlib import Path
from typing import Any, NamedTuple

from threatweaver import (
    Accept,
    Assessment,
    Asset,
    Assumption,
    Boundary,
    Component,
    Control,
    ControlKind,
    DataStore,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    ManualThreat,
    Mitigate,
    Model,
    Process,
    ProcessProps,
    Prop,
    Rule,
    Stride,
    Transfer,
    Verification,
    analyze,
    prop,
    request_response,
)
from threatweaver.profiles import generic
from threatweaver.rating import Scale, matrix

# -- Property schemas and asset types of the organization ----------------------


class WebAppProps(ProcessProps):
    audit_logging: Prop[bool] = prop()


class WebApp(Process[WebAppProps]):
    """A process with an audit log setting."""


class Severity(Enum):
    NEGLIGIBLE = 1
    MODERATE = 2
    MAJOR = 3
    SEVERE = 4


class SafetyAsset(Asset):
    """What a failure may hurt. `severity` is unknown until someone sets it."""

    severity: Prop[Severity] = prop()


# -- Rules ---------------------------------------------------------------------
# A condition is a three-valued expression: a property that isn't set is unknown,
# and the rule produces a threat (marked undecided) unless the condition is false.

no_audit_logging = Rule(
    id="SHOP.no-audit-logging",
    category=Stride.REPUDIATION,
    target=WebApp,
    when=~WebAppProps.audit_logging,
    title="No audit logging in {{ target.name }}",
)

# This rule covers commands forged in transit, not whether the lock accepts
# a command from a client that opens its own connection.
unauthenticated_safety_flow = Rule(
    id="SAFETY.unauthenticated-safety-flow",
    category=Stride.ELEVATION_OF_PRIVILEGE,
    target=Flow,
    when=~FlowProps.authenticated
    & Flow.affected_assets.of_type(SafetyAsset).any(
        SafetyAsset.severity >= Severity.MAJOR
    ),
    title="Forged commands on {{ target.name }} may cause an unauthorized action",
    addressed_by=[ControlKind.INTEGRITY, ControlKind.AUTHORIZATION],
)

flow_weaker_than_counterpart = Rule(
    id="SHOP.flow-weaker-than-counterpart",
    category=Stride.INFORMATION_DISCLOSURE,
    target=Flow,
    when=Flow.pair.is_set()
    & ~FlowProps.encrypted
    & Flow.pair.where(FlowProps.encrypted),
    title=(
        "{{ target.name }} is unencrypted, but its counterpart"
        "{% if pair %} {{ pair.name }}{% endif %} is encrypted"
    ),
)

# The shop checks message authentication even within a trust boundary.
# The ID is the one of the generic rule, so this replaces it.
tampering_unauthenticated_flow = Rule(
    id="STRIDE.T.flow",
    category=Stride.TAMPERING,
    target=Flow,
    when=~FlowProps.authenticated,
    title="Data on {{ target.name }} can be tampered with",
    description=(
        "An attacker may change or forge messages on {{ target.name }} without"
        " the receiver detecting it."
    ),
)

# -- The organization's risk matrix --------------------------------------------


class Likelihood(Scale):
    RARE = 1
    UNLIKELY = 2
    POSSIBLE = 3
    LIKELY = 4


class Impact(Scale):
    MINOR = 1
    MODERATE = 2
    MAJOR = 3
    SEVERE = 4


class AcmeLevel(Scale):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


_L, _M, _H, _C = AcmeLevel.LOW, AcmeLevel.MEDIUM, AcmeLevel.HIGH, AcmeLevel.CRITICAL

acme_risk = matrix(
    "acme.risk-4x4",
    likelihood=Likelihood,
    impact=Impact,
    levels=AcmeLevel,
    cells={
        Likelihood.RARE: (_L, _L, _M, _M),
        Likelihood.UNLIKELY: (_L, _M, _M, _H),
        Likelihood.POSSIBLE: (_M, _M, _H, _C),
        Likelihood.LIKELY: (_M, _H, _C, _C),
    },
)

# -- Components ----------------------------------------------------------------


def orders(id: str, order_data: Asset) -> Component:
    """The shop backend: an API and its database."""
    api = WebApp("api", "Orders API", WebAppProps(audit_logging=False))
    database = DataStore("db", "Orders database", data=[order_data])
    store = Flow(
        "f-store",
        "Store order",
        api,
        database,
        data=[order_data],
        props=FlowProps(encrypted=False, authenticated=False),
    )
    return Component(id, "Orders", flows=[store], ports={"api": api})


def locker(id: str, *, authenticated: bool | None = None) -> Component:
    """A pickup locker. Used twice, so every ID gets the prefix of its instance.

    `authenticated` says whether the lock detects changed or forged
    commands in transit. `None` leaves that property unset.
    """
    controller = Process("controller", "Locker controller")
    lock = ExternalEntity("lock", "Door lock")
    command = Asset(
        "command",
        "Unlock command",
        confidentiality=Level.MEDIUM,
        integrity=Level.HIGH,
        availability=Level.HIGH,
    )
    injury = SafetyAsset(
        "injury", "Injury to a person at the locker", severity=Severity.SEVERE
    )
    lock_auth = Control(
        "lock-auth",
        "Lock checks the controller's identity",
        kinds=[ControlKind.AUTHENTICATION, ControlKind.AUTHORIZATION],
        evidence=["DOC-31"],
    )
    lock_signing = Control(
        "lock-signing", "Commands carry a MAC", kinds=[ControlKind.INTEGRITY]
    )
    props = (
        FlowProps(encrypted=True)
        if authenticated is None
        else FlowProps(encrypted=True, authenticated=authenticated)
    )
    unlock = Flow(
        "f-unlock",
        "Unlock door",
        controller,
        lock,
        data=[command],
        assets=[injury],
        props=props,
        controls=[lock_auth, lock_signing],
    )
    return Component(
        id,
        "Pickup locker",
        flows=[unlock],
        controls=[lock_auth, lock_signing],
        assets=[command, injury],
        ports={"controller": controller, "lock": lock},
    )


# -- The model and its assessment ----------------------------------------------


class LockerShop(NamedTuple):
    model: Model[Any]
    assessment: Assessment[Any]


def build(
    *,
    paris_authenticated: bool | None = None,
    card_availability: Level | None = None,
    default_tampering: bool = False,
) -> LockerShop:
    """The example, with three details to change.

    - `paris_authenticated`: whether the Paris lock detects changed or forged
      commands in transit. Unset by default (unknown).
    - `card_availability`: the availability of the card data. Unset by default.
    - `default_tampering`: keep the generic `STRIDE.T.flow` instead of replacing it.
    """
    profile = generic.profile.derive(
        "pickup",
        add=[
            no_audit_logging,
            unauthenticated_safety_flow,
            flow_weaker_than_counterpart,
        ],
        replace=[] if default_tampering else [tampering_unauthenticated_flow],
        remove=[generic.repudiation_data_store],  # the database holds no logs
    )
    tampering = (
        generic.tampering_flow if default_tampering else tampering_unauthenticated_flow
    )

    card_data = (
        Asset(
            "card-data", "Card data", confidentiality=Level.HIGH, integrity=Level.HIGH
        )
        if card_availability is None
        else Asset(
            "card-data",
            "Card data",
            confidentiality=Level.HIGH,
            integrity=Level.HIGH,
            availability=card_availability,
        )
    )
    order_data = Asset(
        "order-data",
        "Order data",
        confidentiality=Level.MEDIUM,
        integrity=Level.HIGH,
        availability=Level.LOW,
    )
    order_signing = Control(
        "order-signing", "Signed orders", kinds=[ControlKind.INTEGRITY]
    )

    customer = ExternalEntity("customer", "Customer")
    shop = orders("orders", order_data)
    berlin = locker("locker-berlin", authenticated=True)
    # By default, both threats about message authentication in Paris stay open.
    paris = locker("locker-paris", authenticated=paris_authenticated)

    place_order = Flow(
        "f-order",
        "Place order",
        customer,
        shop.port("api"),
        data=[card_data, order_data],
        # Before the signing mitigation in the assessment.
        props=FlowProps(encrypted=False, authenticated=False),
        controls=[order_signing],
    )
    confirm_order = Flow(
        "f-confirm",
        "Confirm order",
        shop.port("api"),
        customer,
        data=[order_data],
        props=FlowProps(protocol="https", encrypted=True, authenticated=True),
        pair=place_order,
    )
    # The request is encrypted. The response of Berlin isn't.
    sync_berlin = request_response(
        "sync-berlin",
        "Locker sync",
        shop.port("api"),
        berlin.port("controller"),
        data=[order_data],
        response_data=[order_data],
        props=FlowProps(encrypted=True, authenticated=True),
        response_props=FlowProps(encrypted=False, authenticated=False),
    )
    sync_paris = request_response(
        "sync-paris",
        "Locker sync",
        shop.port("api"),
        paris.port("controller"),
        data=[order_data],
        response_data=[order_data],
        props=FlowProps(encrypted=True, authenticated=True),
        response_props=FlowProps(encrypted=True, authenticated=True),
    )

    # No element names this asset: it lives outside the diagram.
    reputation = Asset("reputation", "Trust in the shop's brand")
    brand_trust = Assumption(
        "brand-trust", "Customers trust the shop", relates_to=[reputation]
    )
    door_forced = ManualThreat(
        "door-forced",
        "Door forced open by hand",
        element=berlin.port("lock"),
        category=Stride.TAMPERING,
    )

    model = Model(
        "pickup",
        "Pickup shop",
        profile=profile,
        rating_scheme=acme_risk,
        flows=[place_order, confirm_order, *sync_berlin, *sync_paris],
        components=[berlin, paris],
        boundaries=[
            Boundary("internet", "Internet", [customer]),
            Boundary("cloud", "Cloud", [shop]),
            Boundary("field", "Field", [berlin, paris]),
        ],
        assets=[reputation],
        assumptions=[brand_trust],
        threats=[door_forced],
    )

    assessment = Assessment(model)
    # Rated, mitigated by a control and verified.
    assessment.threat(tampering, place_order).rate(
        acme_risk.rating(
            likelihood=Likelihood.LIKELY.because("Orders cross the internet."),
            impact=Impact.MAJOR.because(
                "A changed order ships goods to the wrong address."
            ),
        )
    ).treat(
        Mitigate(
            "The client signs every order.",
            controls=[order_signing],
            residual=acme_risk.residual(
                likelihood=Likelihood.UNLIKELY.because(
                    "Changing an order needs the signing key."
                ),
            ),
        )
    ).verify(Verification(evidence=["TEST-117"], date=date(2026, 12, 15), by="QA"))
    # Rated, not treated yet.
    assessment.threat(generic.disclosure_flow, place_order).rate(
        acme_risk.rating(
            likelihood=Likelihood.POSSIBLE.because("The flow is unencrypted."),
            impact=Impact.MAJOR.because("Card data is readable."),
        )
    )
    assessment.threat(generic.spoofing_external_entity, customer).not_applicable(
        "The shop has no accounts."
    )
    # A threat can also be named by its ID.
    assessment.threat("STRIDE.R.process@orders/api").rate(
        acme_risk.rating(
            likelihood=Likelihood.UNLIKELY.because("Few disputes."),
            impact=Impact.MODERATE.because("Small amounts."),
        )
    ).treat(Accept("Disputes are handled by support."))
    assessment.threat(door_forced).rate(
        acme_risk.rating(
            likelihood=Likelihood.POSSIBLE.because("Lockers stand in public."),
            impact=Impact.SEVERE.because("Parcels are stolen."),
        )
    ).treat(Transfer("The locker vendor insures the door."))
    return LockerShop(model, assessment)


shop = build()
model = shop.model
assessment = shop.assessment


def main() -> None:
    analysis = analyze(model, assessment)
    print(analysis.text())
    # The assessment is partial on purpose: say how many threats are open
    # instead of printing one line for each.
    unassessed = [f for f in analysis.lints if f.lint == "unassessed-threat"]
    print(f"{len(unassessed)} threats have no assessment entry yet.")
    for finding in analysis.lints:
        if finding.lint != "unassessed-threat":
            print(f"{finding.level.value}: {finding.lint}: {finding.message}")
    output = Path(__file__).with_suffix(".pdf")
    analysis.report(output)
    print(f"Report: {output}")


if __name__ == "__main__":
    main()
