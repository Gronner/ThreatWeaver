"""Example B: a small web shop rated with CVSS v4.0.

The plain `generic` profile, and no rating scheme on the model: the profile
rates with CVSS v4.0, so every rating is a vector of metrics, each with a
rationale, and the score comes from the CVSS tables.

Run `python examples/web_shop_cvss.py` to print the threats and the findings and
to write `web_shop_cvss.pdf` next to this file. The matrix scheme and a profile
of its own are in `locker_shop.py`.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path

from threatweaver import (
    Assessment,
    Asset,
    Boundary,
    Control,
    ControlKind,
    DataStore,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    Mitigate,
    Model,
    Process,
    Verification,
    analyze,
)
from threatweaver.profiles import generic
from threatweaver.rating.cvss40 import (
    AttackComplexity,
    AttackRequirements,
    AttackVector,
    Cvss40Rating,
    Impact,
    PrivilegesRequired,
    UserInteraction,
)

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
order_signing = Control("order-signing", "Signed orders", kinds=[ControlKind.INTEGRITY])

customer = ExternalEntity("customer", "Customer")
api = Process("api", "Orders API")
database = DataStore("db", "Orders database", data=[order_data])

place_order = Flow(
    "f-order",
    "Place order",
    customer,
    api,
    data=[card_data, order_data],
    # Before the signing mitigation in the assessment.
    props=FlowProps(encrypted=False, authenticated=False),
    controls=[order_signing],
)
confirm_order = Flow(
    "f-confirm",
    "Confirm order",
    api,
    customer,
    data=[order_data],
    props=FlowProps(encrypted=True, authenticated=True),
    pair=place_order,
)
store_order = Flow(
    "f-store",
    "Store order",
    api,
    database,
    data=[order_data],
    props=FlowProps(encrypted=False),
)

model = Model(
    "web-shop",
    "Web shop",
    profile=generic.profile,
    flows=[place_order, confirm_order, store_order],
    boundaries=[
        Boundary("internet", "Internet", [customer]),
        Boundary("cloud", "Cloud", [api, database]),
    ],
)

assessment = Assessment(model)

# Tampering: an attacker on the network changes an order. Rated, mitigated by
# signing (the residual changes two metrics) and verified.
assessment.threat(generic.tampering_flow, place_order).rate(
    Cvss40Rating(
        attack_vector=AttackVector.NETWORK.because("The flow crosses the internet."),
        attack_complexity=AttackComplexity.LOW.because("No special conditions."),
        attack_requirements=AttackRequirements.NONE.because("No deployment needed."),
        privileges_required=PrivilegesRequired.NONE.because("Anyone on the path."),
        user_interaction=UserInteraction.NONE.because("No user involved."),
        vulnerable_confidentiality=Impact.NONE.because("Nothing is read."),
        vulnerable_integrity=Impact.HIGH.because("An order can be changed freely."),
        vulnerable_availability=Impact.NONE.because("Nothing is blocked."),
        subsequent_confidentiality=Impact.NONE.because("No other system is read."),
        subsequent_integrity=Impact.NONE.because("No other system is changed."),
        subsequent_availability=Impact.NONE.because("No other system is blocked."),
    )
).treat(
    Mitigate(
        "The client signs every order.",
        controls=[order_signing],
        residual=Cvss40Rating.residual(
            privileges_required=PrivilegesRequired.HIGH.because(
                "A change needs the signing key."
            ),
            attack_requirements=AttackRequirements.PRESENT.because(
                "The attacker must also steal a key."
            ),
        ),
    )
).verify(Verification(evidence=["TEST-117"], date=date(2026, 12, 15), by="QA"))

# Disclosure: card data in the clear. Rated and left untreated, which the
# `untreated-risk-above` lint of the profile reports.
assessment.threat(generic.disclosure_flow, place_order).rate(
    Cvss40Rating(
        attack_vector=AttackVector.NETWORK.because("The flow crosses the internet."),
        attack_complexity=AttackComplexity.LOW.because("Listening is easy."),
        attack_requirements=AttackRequirements.NONE.because("No deployment needed."),
        privileges_required=PrivilegesRequired.NONE.because("Anyone on the path."),
        user_interaction=UserInteraction.NONE.because("No user involved."),
        vulnerable_confidentiality=Impact.HIGH.because("Card data is readable."),
        vulnerable_integrity=Impact.NONE.because("Nothing is changed."),
        vulnerable_availability=Impact.NONE.because("Nothing is blocked."),
        subsequent_confidentiality=Impact.NONE.because("No other system is read."),
        subsequent_integrity=Impact.NONE.because("No other system is changed."),
        subsequent_availability=Impact.NONE.because("No other system is blocked."),
    )
)

assessment.threat(generic.spoofing_external_entity, customer).not_applicable(
    "The shop has no accounts."
)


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
