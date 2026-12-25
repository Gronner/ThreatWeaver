from typing import TYPE_CHECKING, Any, Generic, TypeVar

import pytest
import typing_extensions

from threatweaver import (
    Analysis,
    Boundary,
    Component,
    Control,
    DataStore,
    DataStoreProps,
    Element,
    ExternalEntity,
    Flow,
    FlowProps,
    Lint,
    Model,
    ModelError,
    Process,
    ProcessProps,
    Prop,
    Props,
    analyze,
    prop,
)
from threatweaver._lower import lower
from threatweaver.model import element_schema


class MyFlowProps(FlowProps):
    retries: Prop[int] = prop()


class MyFlow(Flow[MyFlowProps]):
    pass


class Plain(Process):
    """Specialized without its own schema."""


def test_element_schema_defaults_to_the_builtin_schema() -> None:
    assert element_schema(Flow) is FlowProps
    assert element_schema(Process) is ProcessProps


def test_element_schema_follows_the_type_argument() -> None:
    assert element_schema(MyFlow) is MyFlowProps


def test_element_schema_is_inherited() -> None:
    class Sub(MyFlow):
        pass

    assert element_schema(Sub) is MyFlowProps
    assert element_schema(Plain) is ProcessProps


class AuditProps(ProcessProps):
    audited: Prop[bool] = prop(required=True)


class MailProps(AuditProps):
    server: Prop[str] = prop(required=True)


class KeyProps(DataStoreProps):
    pass


class HsmProps(KeyProps):
    pass


OldT = TypeVar("OldT", bound=AuditProps)
DefaultT = typing_extensions.TypeVar("DefaultT", bound=AuditProps, default=MailProps)

if TYPE_CHECKING:
    TypingOnlyProps = AuditProps


class Service[P: AuditProps](Process[P]): ...


class BoundService(Service[AuditProps]): ...


class Worker[P: AuditProps, Job](Process[P]): ...


class MailWorker(Worker[MailProps, str]): ...


class Swapped[Job, P: AuditProps](Process[P]): ...


class Nested[Job, Q: AuditProps](Swapped[Job, Q]): ...


class NestedWorker(Nested[str, MailProps]): ...


class Queue[Job](Process[AuditProps]): ...


class IntegerQueue(Queue[int]): ...


class Pipeline[*Stages, P: AuditProps](Process[P]): ...


class EmptyPipeline(Pipeline[MailProps]): ...


class LongPipeline(Pipeline[int, str, bytes, MailProps]): ...


class OpenPipeline(Pipeline[*tuple[int, ...], MailProps]): ...


class NestedPipeline[*Stages, Q: AuditProps](Pipeline[int, *Stages, Q]): ...


class NestedMailPipeline(NestedPipeline[str, bool, MailProps]): ...


class Between[Job, *Stages, P: AuditProps, Result](Process[P]): ...


class BetweenMail(Between[int, MailProps, str]): ...


class Leading[P: AuditProps, *Stages](Process[P]): ...


class LeadingMail(Leading[MailProps, int, str]): ...


class OldService(Process[OldT], Generic[OldT]): ...


class DefaultService(Process[DefaultT]): ...


class KeyStore(DataStore[KeyProps]): ...


class HsmStore(KeyStore, DataStore[HsmProps]): ...


class TypingOnlyService[P: TypingOnlyProps](Process[P]): ...


class BoundTypingOnlyService(TypingOnlyService[AuditProps]): ...


@pytest.mark.parametrize(
    ("element_type", "schema"),
    [
        # An open parameter counts as its default, else as its bound.
        (Service, AuditProps),
        (Worker, AuditProps),
        (Swapped, AuditProps),
        (Nested, AuditProps),
        (OldService, AuditProps),
        (DefaultService, MailProps),
        # The argument is followed through the classes in between.
        (BoundService, AuditProps),
        (MailWorker, MailProps),
        (NestedWorker, MailProps),
        # A variadic parameter takes any number of arguments.
        (Pipeline, AuditProps),
        (EmptyPipeline, MailProps),
        (LongPipeline, MailProps),
        (OpenPipeline, MailProps),
        (NestedMailPipeline, MailProps),
        (BetweenMail, MailProps),
        (LeadingMail, MailProps),
        # The parameter is something else than the schema.
        (Queue, AuditProps),
        (IntegerQueue, AuditProps),
        # The nearest class that names a schema counts.
        (HsmStore, HsmProps),
        # The bound doesn't exist at run time.
        (TypingOnlyService, ProcessProps),
        (BoundTypingOnlyService, AuditProps),
    ],
)
def test_element_schema_of_a_generic_type(
    element_type: type[Element[Any]], schema: type[Props]
) -> None:
    assert element_schema(element_type) is schema


def missing_properties(analysis: Analysis) -> list[str]:
    return [
        finding.message
        for finding in analysis.lints
        if finding.lint is Lint.MISSING_REQUIRED_PROPERTY
    ]


def test_a_generic_type_has_the_properties_of_its_schema() -> None:
    unset: list[Element[Any]] = [
        Service("a", "A"),
        MailWorker("b", "B"),
        EmptyPipeline("c", "C"),
        LongPipeline("d", "D"),
    ]
    model = Model("m", "M", elements=unset)
    assert missing_properties(analyze(model, raise_on_deny=False)) == [
        f"element '{element}': the required property '{name}' has no value"
        for element, names in {
            "a": ["audited"],
            "b": ["audited", "server"],
            "c": ["audited", "server"],
            "d": ["audited", "server"],
        }.items()
        for name in names
    ]
    mail = MailProps(audited=True, server="mx")
    given: list[Element[Any]] = [
        Service("a", "A", AuditProps(audited=True)),
        MailWorker("b", "B", mail),
        EmptyPipeline("c", "C", mail),
        LongPipeline("d", "D", mail),
    ]
    assert missing_properties(analyze(Model("m", "M", elements=given))) == []


def test_props_default_to_an_instance_of_the_schema() -> None:
    flow = MyFlow("f", "F", ExternalEntity("a", "A"), ExternalEntity("b", "B"))
    assert isinstance(flow.props, MyFlowProps)
    assert flow.props is flow.props


def test_flow_pairing_is_symmetric() -> None:
    a, b = ExternalEntity("a", "A"), Process("b", "B")
    request = Flow("request", "Request", a, b)
    response = Flow("response", "Response", b, a, pair=request)
    assert request.pair is response
    assert response.pair is request


def test_a_flow_can_only_have_one_counterpart() -> None:
    a, b = ExternalEntity("a", "A"), Process("b", "B")
    request = Flow("request", "Request", a, b)
    Flow("response", "Response", b, a, pair=request)
    with pytest.raises(ModelError, match="already paired"):
        Flow("again", "Again", b, a, pair=request)


def test_flow_endpoints_belong_to_the_component() -> None:
    api, db = Process("api", "API"), DataStore("db", "DB")
    flow = Flow("f", "F", api, db)
    component = Component("c", "C", flows=[flow])
    assert api._component is component  # pyright: ignore[reportPrivateUsage]
    assert db._component is component  # pyright: ignore[reportPrivateUsage]
    assert flow._component is component  # pyright: ignore[reportPrivateUsage]
    assert list(component.all_elements()) == [api, db]


def test_an_element_belongs_to_one_component() -> None:
    api = Process("api", "API")
    Component("one", "One", elements=[api])
    with pytest.raises(ModelError, match="already belongs to component 'one'"):
        Component("two", "Two", elements=[api])


def test_endpoints_of_other_components_are_not_taken_over() -> None:
    api, db = Process("api", "API"), DataStore("db", "DB")
    one = Component("one", "One", elements=[db])
    two = Component("two", "Two", flows=[Flow("f", "F", api, db)])
    assert db._component is one  # pyright: ignore[reportPrivateUsage]
    assert api._component is two  # pyright: ignore[reportPrivateUsage]


def test_ports_expose_elements_of_the_component() -> None:
    api = Process("api", "API")
    component = Component("c", "C", elements=[api], ports={"api": api})
    assert component.port("api") is api
    with pytest.raises(KeyError, match="no port 'nope'"):
        component.port("nope")


def test_a_port_must_expose_an_element_of_the_component() -> None:
    outside = Process("outside", "Outside")
    with pytest.raises(ModelError, match="isn't part of the component"):
        Component("c", "C", ports={"x": outside})


def test_a_port_cant_expose_a_flow() -> None:
    flow = Flow("f", "F", Process("a", "A"), Process("b", "B"))
    # Whether it is part of the component or not.
    for flows in ([flow], []):
        with pytest.raises(ModelError) as raised:
            Component("c", "C", flows=flows, ports={"x": flow})
        assert raised.value.problems == [
            "port 'x' of component 'c' exposes the flow 'f'"
            " (a port is an element that flows connect to)"
        ]


def test_nested_components_can_expose_their_ports() -> None:
    inner_api = Process("api", "API")
    inner = Component("inner", "Inner", elements=[inner_api], ports={"api": inner_api})
    outer = Component(
        "outer", "Outer", components=[inner], ports={"api": inner.port("api")}
    )
    assert outer.port("api") is inner_api
    assert list(outer.all_elements()) == [inner_api]


def test_a_component_can_only_be_nested_once() -> None:
    inner = Component("inner", "Inner")
    Component("one", "One", components=[inner])
    with pytest.raises(ModelError, match="already belongs to 'one'"):
        Component("two", "Two", components=[inner])


def test_boundary_keeps_its_children() -> None:
    a = ExternalEntity("a", "A")
    inner = Boundary("inner", "Inner", [a])
    outer = Boundary("outer", "Outer", [inner])
    assert outer.children == [inner]
    assert inner.children == [a]


# -- components that fail, wrong flows and views -------------------------------


def test_a_failed_component_leaves_its_elements_free() -> None:
    taken, free = Process("taken", "Taken"), Process("free", "Free")
    Component("one", "One", elements=[taken])
    with pytest.raises(ModelError):
        Component("two", "Two", elements=[free, taken])
    Component("three", "Three", elements=[free])  # `free` must still be free


def test_a_flow_cannot_be_paired_with_itself() -> None:
    flow = Flow("f", "F", ExternalEntity("a", "A"), Process("b", "B"))
    with pytest.raises(ModelError):
        flow.pair_with(flow)


def test_flows_in_elements_are_treated_as_flows() -> None:
    a, b = Process("a", "A"), Process("b", "B")
    flow = Flow("f", "F", a, b)
    component = Component("c", "C", elements=[flow])
    assert component.flows == (flow,)
    assert component.elements == (a, b)
    assert a.component is component


def test_a_failed_component_changes_nothing() -> None:
    taken, free = Process("taken", "Taken"), Process("free", "Free")
    one = Component("one", "One", elements=[taken])
    inner = Component("inner", "Inner")
    Component("outer", "Outer", components=[inner])
    with pytest.raises(ModelError) as info:
        Component("two", "Two", elements=[free, taken], components=[inner])
    assert len(info.value.problems) == 2
    assert free.component is None
    assert taken.component is one
    assert inner.parent is not None and inner.parent.id == "outer"


def test_the_public_views_of_a_component() -> None:
    api = Process("api", "API")
    inner = Component("inner", "Inner")
    component = Component(
        "c", "C", elements=[api], components=[inner], ports={"api": api}
    )
    assert component.elements == (api,)
    assert component.components == (inner,)
    assert component.ports == {"api": api}
    assert inner.parent is component
    assert component.parent is None


def test_controls_are_attached_to_elements() -> None:
    signing = Control("order-signing", "Signed orders", description="HMAC")
    entity = ExternalEntity("user", "User")
    api = Process("api", "API", controls=[signing])
    db = DataStore("db", "DB", controls=(signing,))
    flow = Flow("f", "F", entity, api, controls=[signing])
    assert entity.controls == []
    assert api.controls == db.controls == flow.controls == [signing]
    assert (signing.id, signing.name, signing.description) == (
        "order-signing",
        "Signed orders",
        "HMAC",
    )
    assert repr(signing) == "Control('order-signing')"


def test_an_element_has_no_public_method_for_lowering() -> None:
    assert not hasattr(Process, "explicit_props")


def test_lowering_leaves_unread_properties_alone() -> None:
    # Reading `props` creates them, so lowering must not do that.
    process = Process("api", "API")
    before = dict(vars(process))
    lower(Model("m", "M", elements=[process]))
    assert vars(process) == before
