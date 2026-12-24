import pytest

from threatweaver import (
    Asset,
    Expr,
    ExternalEntity,
    Flow,
    FlowProps,
    Level,
    Prop,
    Props,
    prop,
)


class SampleProps(Props):
    count: Prop[int] = prop(default=3)
    label: Prop[str] = prop()
    on: Prop[bool] = prop(required=True)


def test_instance_access_gives_the_value() -> None:
    props = SampleProps(label="x", on=True)
    assert props.label == "x"
    assert props.on is True


def test_default_applies_until_overridden() -> None:
    assert SampleProps().count == 3
    assert SampleProps(count=5).count == 5


def test_unset_property_raises_on_read() -> None:
    props = SampleProps()
    with pytest.raises(AttributeError, match="unset"):
        _ = props.label


def test_is_set_covers_values_and_defaults() -> None:
    props = SampleProps(label="x")
    assert props.is_set("label")
    assert props.is_set("count")  # has a default
    assert not props.is_set("on")
    with pytest.raises(AttributeError):
        props.is_set("nope")


def test_an_undeclared_property_is_not_set() -> None:
    # Creating the object doesn't raise: lowering reports the name with the
    # element that has the properties.
    props = SampleProps(lable="x")  # pyright: ignore[reportCallIssue]
    assert not props.is_set("label")
    with pytest.raises(AttributeError, match="no property lable"):
        props.is_set("lable")


def test_class_access_gives_an_expression() -> None:
    expr = FlowProps.encrypted
    assert isinstance(expr, Expr)
    assert expr.node.op == "prop"
    assert expr.node.args == (FlowProps, "encrypted")


def test_inherited_property_keeps_its_defining_schema() -> None:
    class Child(SampleProps):
        extra: Prop[int] = prop()

    assert Child.label.node.args == (SampleProps, "label")
    assert Child.extra.node.args == (Child, "extra")


def test_comparisons_build_expressions() -> None:
    assert Asset.confidentiality.node.op == "prop"
    expr = Asset.confidentiality >= Level.HIGH
    assert expr.node.op == "ge"
    left, right = expr.node.args
    assert left.op == "prop"
    assert right.op == "lit"
    assert right.args == (Level.HIGH,)


def test_equality_builds_an_expression_too() -> None:
    expr = FlowProps.protocol == "https"
    assert isinstance(expr, Expr)
    assert expr.node.op == "eq"
    assert FlowProps.protocol.is_("https").node.op == "eq"


def test_boolean_logic_builds_expressions() -> None:
    expr = ~FlowProps.encrypted & FlowProps.authenticated | FlowProps.encrypted
    assert expr.node.op == "or"


def test_expressions_have_no_truth_value() -> None:
    expr = FlowProps.encrypted == True  # noqa: E712
    with pytest.raises(TypeError, match="truth value"):
        bool(expr)
    with pytest.raises(TypeError):
        _ = FlowProps.encrypted and FlowProps.authenticated


def test_expressions_are_not_hashable() -> None:
    with pytest.raises(TypeError):
        hash(FlowProps.encrypted)


def test_relations_and_derived_values_are_expressions_on_the_class() -> None:
    assert Flow.data.node.op == "rel"
    assert Flow.crosses_boundary.node.op == "derived"
    predicate = Asset.confidentiality >= Level.HIGH
    assert Flow.data.any(predicate).node.op == "any"
    assert Flow.data.all(predicate).node.op == "all"


def test_relation_on_an_instance_is_a_list() -> None:
    entity = ExternalEntity("a", "A")
    asset = Asset("d", "D")
    flow = Flow("f", "F", entity, entity, data=[asset])
    assert flow.data == [asset]


def test_derived_value_is_not_readable_on_an_instance() -> None:
    entity = ExternalEntity("a", "A")
    flow = Flow("f", "F", entity, entity)
    with pytest.raises(AttributeError, match="derived by the core"):
        _ = flow.crosses_boundary


class ListDefaultProps(Props):
    tags: Prop[list[str]] = prop(default=[])


def test_a_mutable_default_is_not_shared_between_instances() -> None:
    one, two = ListDefaultProps(), ListDefaultProps()
    one.tags.append("changed")
    assert two.tags == []


class NotASchema:
    pass


def test_a_prop_outside_a_schema_is_rejected() -> None:
    with pytest.raises(TypeError, match="not a property schema"):

        class Odd(NotASchema):  # pyright: ignore[reportUnusedClass]
            secret: Prop[bool] = prop()


def test_a_mutable_default_is_copied_and_then_belongs_to_the_instance() -> None:
    class Tagged(Props):
        tags: Prop[list[str]] = prop(default=[])

    one = Tagged()
    one.tags.append("x")
    assert one.tags == ["x"]  # the same copy again
    assert Tagged().tags == []


def test_the_lists_inside_a_default_are_copied_but_not_the_objects() -> None:
    asset = Asset("a", "A")

    class Grouped(Props):
        groups: Prop[list[list[Asset]]] = prop(default=[[asset], []])
        named: Prop[dict[str, list[Asset]]] = prop(default={"first": [asset]})

    one = Grouped()
    assert one.groups[0][0] is asset
    assert one.named["first"][0] is asset
    one.groups[0].clear()
    one.named["first"].clear()
    assert Grouped().groups == [[asset], []]
    assert Grouped().named == {"first": [asset]}


def test_a_list_inside_of_a_tuple_is_not_shared_between_instances() -> None:
    class Rows(Props):
        rows: Prop[list[tuple[list[str], ...]]] = prop(default=[(["a"],)])
        row: Prop[tuple[list[str], ...]] = prop(default=(["a"],))

    one = Rows()
    one.rows[0][0].append("b")
    one.row[0].append("b")
    assert one.rows == [(["a", "b"],)]
    assert one.row == (["a", "b"],)
    assert Rows().rows == [(["a"],)]
    assert Rows().row == (["a"],)


def test_a_list_that_is_twice_in_a_default_stays_one_list() -> None:
    row = ["a"]

    class Rows(Props):
        rows: Prop[list[list[str]]] = prop(default=[row, row])

    rows = Rows().rows
    assert rows[0] is rows[1]
    assert rows[0] is not row
