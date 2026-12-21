"""Deterministic inputs for the analysis and report benchmarks."""

from __future__ import annotations

from typing import NamedTuple

from threatweaver import (
    Accept,
    Assessment,
    Asset,
    Boundary,
    Component,
    Control,
    ControlKind,
    DataStore,
    DataStoreProps,
    ExternalEntity,
    ExternalEntityProps,
    Flow,
    FlowProps,
    Level,
    Model,
    Process,
    ProcessProps,
    Profile,
    Prop,
    RequestResponse,
    RiskLevel,
    Rule,
    SimpleRating,
    prop,
    request_response,
)
from threatweaver.rating import simple

DOMAINS = 100


class ClientProps(ExternalEntityProps):
    domain: Prop[int] = prop()


class Client(ExternalEntity[ClientProps]):
    pass


class ServiceProps(ProcessProps):
    domain: Prop[int] = prop()
    audit_logging: Prop[bool] = prop()


class ServiceProcess(Process[ServiceProps]):
    pass


class StoreProps(DataStoreProps):
    domain: Prop[int] = prop()


class Store(DataStore[StoreProps]):
    pass


class Order(Asset):
    domain: Prop[int] = prop()


class Service(NamedTuple):
    client: Client
    gateway: ServiceProcess
    store: Store
    zone: Boundary
    interaction: RequestResponse


def _service(index: int) -> Service:
    domain = index % DOMAINS
    order = Order(
        "order",
        "Order",
        domain=domain,
        confidentiality=Level.HIGH,
        integrity=Level.MEDIUM,
        availability=Level.MEDIUM,
    )
    audit = Control("audit", "Audit log", kinds=[ControlKind.NON_REPUDIATION])
    client = Client(
        f"client-{index}", f"Client {index}", ClientProps(domain=domain), assets=[order]
    )
    gateway = ServiceProcess(
        "gateway", "Gateway", ServiceProps(domain=domain, audit_logging=False)
    )
    worker = ServiceProcess(
        "worker",
        "Worker",
        ServiceProps(domain=domain, audit_logging=True),
        controls=[audit],
    )
    store = Store("store", "Store", StoreProps(domain=domain), data=[order])

    def props() -> FlowProps:
        return FlowProps(
            protocol=f"orders-{domain}", authenticated=True, encrypted=True
        )

    internal = request_response(
        "process",
        "Process order",
        gateway,
        worker,
        data=[order],
        response_data=[order],
        props=props(),
        response_props=props(),
    )
    write = Flow("write", "Write order", worker, store, data=[order], props=props())
    read = Flow("read", "Read order", store, worker, data=[order], props=props())
    component = Component(
        f"service-{index}",
        f"Service {index}",
        flows=[*internal, write, read],
        ports={"gateway": gateway},
        assets=[order],
        controls=[audit],
    )
    zone = Boundary(f"zone-{index}", f"Zone {index}", [component])
    interaction = request_response(
        f"submit-{index}",
        f"Submit order {index}",
        client,
        component.port("gateway"),
        data=[order],
        response_data=[order],
        props=props(),
        response_props=props(),
    )
    return Service(client, gateway, store, zone, interaction)


class DomainRules(NamedTuple):
    client: Rule[Client]
    logging: Rule[ServiceProcess]
    store: Rule[Store]
    crossing: Rule[Flow]
    pair: Rule[Flow]


def _rules(domain: int) -> DomainRules:
    protocol = FlowProps.protocol == f"orders-{domain}"
    return DomainRules(
        Rule(
            id=f"client.{domain}",
            target=Client,
            title="Review {{ target.name }}",
            when=(ClientProps.domain == domain)
            & Client.affected_assets.of_type(Order).any(Order.domain == domain),
        ),
        Rule(
            id=f"logging.{domain}",
            target=ServiceProcess,
            title="No audit logging in {{ target.name }}",
            when=(ServiceProps.domain == domain) & ~ServiceProps.audit_logging,
        ),
        Rule(
            id=f"store.{domain}",
            target=Store,
            title="Protect orders in {{ target.name }}",
            when=(StoreProps.domain == domain)
            & Store.data.of_type(Order).any(
                (Order.domain == domain) & (Order.integrity >= Level.MEDIUM)
            ),
        ),
        Rule(
            id=f"crossing.{domain}",
            target=Flow,
            title="Boundary crossing on {{ target.name }}",
            when=protocol & Flow.crosses_boundary,
        ),
        Rule(
            id=f"pair.{domain}",
            target=Flow,
            title="Authenticated counterpart of {{ target.name }}",
            when=protocol
            & Flow.pair.is_set()
            & Flow.pair.where(FlowProps.authenticated),
        ),
    )


def _model(
    services: list[Service], profile: Profile[SimpleRating]
) -> Model[SimpleRating]:
    return Model(
        "benchmark",
        "Orders",
        profile=profile,
        flows=[flow for service in services for flow in service.interaction],
        boundaries=[
            Boundary("public", "Public", [service.client for service in services]),
            Boundary("internal", "Internal", [service.zone for service in services]),
        ],
    )


def _report(services: list[Service]) -> Assessment[SimpleRating]:
    client = Rule(id="client", target=Client, title="Review {{ target.name }}")
    logging = Rule(
        id="logging",
        target=ServiceProcess,
        title="No audit logging in {{ target.name }}",
        when=~ServiceProps.audit_logging,
    )
    crossing = Rule(
        id="crossing",
        target=Flow,
        title="Boundary crossing on {{ target.name }}",
        when=Flow.crosses_boundary,
    )
    profile = Profile("report", rules=[client, logging, crossing], rating_scheme=simple)
    assessment = Assessment(_model(services, profile))
    for service in services:
        assessment.threat(client, service.client)
    return assessment


def _analysis(services: list[Service]) -> Assessment[SimpleRating]:
    domains = [_rules(domain) for domain in range(DOMAINS)]
    rules = [rule for group in domains for rule in group]
    profile = Profile("analysis", rules=rules, rating_scheme=simple)
    assessment = Assessment(_model(services, profile))
    for index, service in enumerate(services):
        group = domains[index % DOMAINS]
        assessment.threat(group.client, service.client)
        assessment.threat(group.logging, service.gateway)
        if index % 4 == 0:
            assessment.threat(group.store, service.store)
    return assessment


def build(
    size: int, *, report: bool = False
) -> tuple[Model[SimpleRating], Assessment[SimpleRating]]:
    """Build a fresh model and partial assessment for `size` services."""
    services = [_service(index) for index in range(size)]
    assessment = _report(services) if report else _analysis(services)
    for position, entry in enumerate(assessment.entries):
        entry.rate(
            SimpleRating(
                level=RiskLevel.MEDIUM.because("A single order could be lost.")
            )
        )
        if position % 2 == 0:
            entry.treat(Accept("The order can be resubmitted."))
    return assessment.model, assessment
