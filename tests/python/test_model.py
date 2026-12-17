import pytest

from threatweaver import (
    Boundary,
    Component,
    DataStore,
    ExternalEntity,
    Flow,
    FlowProps,
    ModelError,
    Process,
    Prop,
    prop,
)
from threatweaver.model import element_schema


class MyFlowProps(FlowProps):
    retries: Prop[int] = prop()


class MyFlow(Flow[MyFlowProps]):
    pass


class Plain(Process):
    """Specialized without its own schema."""


def test_element_schema_defaults_to_the_builtin_schema() -> None:
    assert element_schema(Flow) is FlowProps
    assert element_schema(Process).__name__ == "ProcessProps"


def test_element_schema_follows_the_type_argument() -> None:
    assert element_schema(MyFlow) is MyFlowProps


def test_element_schema_is_inherited() -> None:
    class Sub(MyFlow):
        pass

    assert element_schema(Sub) is MyFlowProps
    assert element_schema(Plain).__name__ == "ProcessProps"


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


# -- known bugs (review of m0-front-end) ------------------------------------
# strict=True: a fix makes these pass, and the marker must then be removed.


@pytest.mark.xfail(strict=True, reason="adoption happens before validation")
def test_a_failed_component_leaves_its_elements_free() -> None:
    taken, free = Process("taken", "Taken"), Process("free", "Free")
    Component("one", "One", elements=[taken])
    with pytest.raises(ModelError):
        Component("two", "Two", elements=[free, taken])
    Component("three", "Three", elements=[free])  # `free` must still be free


@pytest.mark.xfail(strict=True, reason="pair_with doesn't check its argument")
def test_a_flow_cannot_be_paired_with_itself() -> None:
    flow = Flow("f", "F", ExternalEntity("a", "A"), Process("b", "B"))
    with pytest.raises(ModelError):
        flow.pair_with(flow)
