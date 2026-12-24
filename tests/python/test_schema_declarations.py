# pyright: reportAssignmentType=false, reportIncompatibleVariableOverride=false
# pyright: reportIncompatibleMethodOverride=false, reportUnknownVariableType=false
# pyright: reportUnknownMemberType=false
"""What a schema class may declare, and what is a problem (chapter 8.2).

A declaration that has no effect is never ignored.
"""

from __future__ import annotations

import functools
import sys
import types
from enum import Enum
from typing import (  # noqa: UP035
    TYPE_CHECKING,
    Annotated,
    Any,
    ClassVar,
    Final,
    List,
    Optional,
)
from typing import ClassVar as Constant
from typing import Final as Fixed

import pytest

from helpers import analysis_problems, lowering_problems
from threatweaver import (
    Asset,
    Expr,
    Model,
    Process,
    ProcessProps,
    Profile,
    Prop,
    Rule,
    analyze,
    prop,
)
from threatweaver._lower import lower


def only(element: Process[Any]) -> Model[Any]:
    return Model("m", "M", elements=[element])


class Paint(Enum):
    RED = 1


# -- declarations that aren't properties ------------------------------------------


class UnannotatedProps(ProcessProps):
    plain = prop()


class Unannotated(Process[UnannotatedProps]):
    pass


UNANNOTATED = f"{__name__}.UnannotatedProps.plain must be annotated Prop[T]"


@pytest.mark.parametrize("values", [{}, {"plain": 3}], ids=["unset", "set"])
def test_a_property_without_an_annotation_is_a_problem(values: dict[str, Any]) -> None:
    model = only(Unannotated("p", "P", UnannotatedProps(**values)))
    assert lowering_problems(model) == [UNANNOTATED]


def test_a_rule_on_a_property_without_an_annotation_gives_the_same_problem() -> None:
    rule = Rule(
        id="r", target=Unannotated, title="t", when=UnannotatedProps.plain.is_set()
    )
    model = Model("m", "M", profile=Profile("p", rules=[rule]))
    assert analysis_problems(model) == [UNANNOTATED]


class PlainValueProps(ProcessProps):
    secure: bool = True


class PlainValue(Process[PlainValueProps]):
    pass


class OnlyAnnotatedProps(ProcessProps):
    secure: bool


class OnlyAnnotated(Process[OnlyAnnotatedProps]):
    pass


@pytest.mark.parametrize("values", [{}, {"secure": False}], ids=["unset", "set"])
@pytest.mark.parametrize(
    ("element", "schema"),
    [(PlainValue, PlainValueProps), (OnlyAnnotated, OnlyAnnotatedProps)],
)
def test_a_field_with_the_annotation_of_its_value_is_a_problem(
    element: type[Process[Any]], schema: type[ProcessProps], values: dict[str, Any]
) -> None:
    # One problem, also if a value is given to it.
    assert lowering_problems(only(element("p", "P", schema(**values)))) == [
        f"{__name__}.{schema.__name__}.secure must be annotated Prop[T],"
        " not <class 'bool'>"
    ]


class WithoutPropProps(ProcessProps):
    given: Prop[bool] = True
    missing: Prop[bool]


class WithoutProp(Process[WithoutPropProps]):
    pass


def test_a_field_that_is_not_declared_with_prop_is_a_problem() -> None:
    values: dict[str, Any] = {"given": False, "missing": False}
    where = f"{__name__}.WithoutPropProps"
    assert lowering_problems(
        only(WithoutProp("p", "P", WithoutPropProps(**values)))
    ) == [
        f"{where}.given must be declared with prop(), not True",
        f"{where}.missing must be declared with prop()",
    ]


class PlainAsset(Asset):
    colour: str = "red"


def test_the_declarations_of_an_asset_are_checked() -> None:
    model = Model("m", "M", assets=[PlainAsset("a", "A")])
    assert lowering_problems(model) == [
        f"{__name__}.PlainAsset.colour must be annotated Prop[T], not <class 'str'>"
    ]


# -- attributes that hide a property ----------------------------------------------


class SwitchProps(ProcessProps):
    on: Prop[bool] = prop(default=True)


class Switch(Process[SwitchProps]):
    pass


class HiddenByValueProps(SwitchProps):
    on = False


class HiddenByValue(Switch, Process[HiddenByValueProps]):
    pass


class HiddenByConstantProps(SwitchProps):
    on: ClassVar[bool] = False


class HiddenByConstant(Switch, Process[HiddenByConstantProps]):
    pass


class HiddenByPropertyProps(SwitchProps):
    @property
    def on(self) -> bool:
        return False


class HiddenByProperty(Switch, Process[HiddenByPropertyProps]):
    pass


class HiddenByMethodProps(SwitchProps):
    def on(self) -> bool:
        return False


class HiddenByMethod(Switch, Process[HiddenByMethodProps]):
    pass


@pytest.mark.parametrize("values", [{}, {"on": False}], ids=["unset", "set"])
@pytest.mark.parametrize(
    ("element", "schema"),
    [
        (HiddenByValue, HiddenByValueProps),
        (HiddenByConstant, HiddenByConstantProps),
        (HiddenByProperty, HiddenByPropertyProps),
        (HiddenByMethod, HiddenByMethodProps),
    ],
)
def test_an_attribute_that_hides_a_property_is_a_problem(
    element: type[Process[Any]], schema: type[SwitchProps], values: dict[str, Any]
) -> None:
    # The object says `False`, and a rule would see the default `True`.
    rule = Rule(id="r", target=Switch, title="t", when=SwitchProps.on)
    model = Model(
        "m",
        "M",
        elements=[element("p", "P", schema(**values))],
        profile=Profile("p", rules=[rule]),
    )
    assert lowering_problems(model) == [
        f"{__name__}.{schema.__name__}.on hides the property 'on' of"
        f" {__name__}.SwitchProps. To change it, it must be annotated Prop[T] and"
        " declared with prop()"
    ]


class SwitchedOff:
    on = False


class MixedProps(SwitchedOff, SwitchProps):
    pass


class MixedChildProps(MixedProps):
    pass


class MixedChild(Process[MixedChildProps]):
    pass


def test_a_mixin_that_hides_a_property_is_reported_once() -> None:
    found = lowering_problems(only(MixedChild("p", "P")))
    assert len(found) == 1, found
    assert found[0].startswith(
        f"{__name__}.SwitchedOff.on hides the property 'on' of {__name__}.SwitchProps"
    )


class PlainOverrideProps(SwitchProps):
    on: bool = False


class PlainOverride(Process[PlainOverrideProps]):
    pass


def test_a_wrong_annotation_that_hides_a_property_is_one_problem() -> None:
    assert lowering_problems(only(PlainOverride("p", "P"))) == [
        f"{__name__}.PlainOverrideProps.on must be annotated Prop[T],"
        " not <class 'bool'>"
    ]


# -- one property under two names -------------------------------------------------


class AliasProps(ProcessProps):
    flagged: Prop[bool] = prop()
    blocked: Prop[bool] = flagged


class Alias(Process[AliasProps]):
    pass


class UnannotatedAliasProps(ProcessProps):
    flagged: Prop[bool] = prop()
    blocked = flagged


class UnannotatedAlias(Process[UnannotatedAliasProps]):
    pass


@pytest.mark.parametrize(
    "values",
    [{}, {"flagged": True, "blocked": False}, {"blocked": False, "flagged": True}],
    ids=["unset", "flagged first", "blocked first"],
)
@pytest.mark.parametrize(
    ("element", "schema"),
    [(Alias, AliasProps), (UnannotatedAlias, UnannotatedAliasProps)],
)
def test_two_names_for_one_property_are_a_problem(
    element: type[Process[Any]], schema: type[ProcessProps], values: dict[str, Any]
) -> None:
    # The order of the arguments would decide which value counts.
    where = f"{__name__}.{schema.__name__}"
    assert lowering_problems(only(element("p", "P", schema(**values)))) == [
        f"{where}.flagged and {where}.blocked share one property."
        " Declare each with a prop() of its own"
    ]


class FlagProps(ProcessProps):
    flagged: Prop[bool] = prop()


class ExpressionAliasProps(FlagProps):
    blocked: Prop[bool] = FlagProps.flagged


class ExpressionAlias(Process[ExpressionAliasProps]):
    pass


class UnannotatedExpressionAliasProps(FlagProps):
    blocked = FlagProps.flagged


class UnannotatedExpressionAlias(Process[UnannotatedExpressionAliasProps]):
    pass


@pytest.mark.parametrize("values", [{}, {"blocked": False}], ids=["unset", "set"])
@pytest.mark.parametrize(
    ("element", "schema"),
    [
        (ExpressionAlias, ExpressionAliasProps),
        (UnannotatedExpressionAlias, UnannotatedExpressionAliasProps),
    ],
)
def test_another_name_for_the_property_of_a_base_class_is_a_problem(
    element: type[Process[Any]], schema: type[ProcessProps], values: dict[str, Any]
) -> None:
    assert lowering_problems(only(element("p", "P", schema(**values)))) == [
        f"{__name__}.{schema.__name__}.blocked and {__name__}.FlagProps.flagged"
        " share one property. Declare each with a prop() of its own"
    ]


class SourceProps(ProcessProps):
    flagged: Prop[bool] = prop()


class Source(Process[SourceProps]):
    pass


class TakenProps(SourceProps):
    blocked: Prop[bool] = vars(SourceProps)["flagged"]


class Taken(Source, Process[TakenProps]):
    pass


@pytest.mark.parametrize("element", [Source, Taken])
def test_the_property_object_of_a_base_class_can_not_be_used_again(
    element: type[Process[Any]],
) -> None:
    # It breaks the base class, too: its property has the other name now.
    assert lowering_problems(only(element("p", "P"))) == [
        f"{__name__}.SourceProps.flagged and {__name__}.TakenProps.blocked share one"
        " property. Declare each with a prop() of its own"
    ]


# -- a property declared again with another type -----------------------------------


class NumberProps(ProcessProps):
    value: Prop[int] = prop()


class Number(Process[NumberProps]):
    pass


class TextProps(NumberProps):
    value: Prop[str] = prop()


class Text(Number, Process[TextProps]):
    pass


class TextChildProps(TextProps):
    pass


class TextChild(Number, Process[TextChildProps]):
    pass


SAME_TYPE = ". A property has the same type in all classes of a schema"


@pytest.mark.parametrize(
    ("element", "schema"), [(Text, TextProps), (TextChild, TextChildProps)]
)
def test_another_type_for_an_inherited_property_is_a_problem(
    element: type[Process[Any]], schema: type[ProcessProps]
) -> None:
    # The rule compares the property with a number, and the element has a text.
    rule = Rule(id="r", target=Number, title="t", when=NumberProps.value >= 3)
    values: dict[str, Any] = {"value": "a"}
    model = Model(
        "m",
        "M",
        elements=[element("p", "P", schema(**values))],
        profile=Profile("p", rules=[rule]),
    )
    # Once, also if a class derives from the one with the mistake.
    assert analysis_problems(model) == [
        f"{__name__}.TextProps: the property 'value' has the type str in"
        f" {__name__}.TextProps, but int in {__name__}.NumberProps{SAME_TYPE}"
    ]


class OptionalProps(ProcessProps):
    value: Prop[int | None] = prop()
    values: Prop[list[int]] = prop()


class NarrowerProps(OptionalProps):
    value: Prop[int] = prop()
    values: Prop[list[bool]] = prop()


class Narrower(Process[NarrowerProps]):
    pass


class OnlyAnnotatedAgainProps(OptionalProps):
    value: Prop[int]  # pyright: ignore[reportGeneralTypeIssues]


class OnlyAnnotatedAgain(Process[OnlyAnnotatedAgainProps]):
    pass


def test_a_narrower_type_is_another_type() -> None:
    narrower, base = f"{__name__}.NarrowerProps", f"{__name__}.OptionalProps"
    assert lowering_problems(only(Narrower("p", "P"))) == [
        f"{narrower}: the property 'value' has the type int in {narrower}, but"
        f" int | None in {base}{SAME_TYPE}",
        f"{narrower}: the property 'values' has the type list[bool] in {narrower}, but"
        f" list[int] in {base}{SAME_TYPE}",
    ]


def test_an_annotation_alone_can_not_change_the_type_either() -> None:
    again, base = f"{__name__}.OnlyAnnotatedAgainProps", f"{__name__}.OptionalProps"
    assert lowering_problems(only(OnlyAnnotatedAgain("p", "P"))) == [
        f"{again}: the property 'value' has the type int in {again}, but int | None"
        f" in {base}{SAME_TYPE}"
    ]


class ColorfulProps(ProcessProps):
    value: Prop[Paint] = prop()


class CombinedProps(NumberProps, ColorfulProps):
    pass


class Combined(Process[CombinedProps]):
    pass


def test_two_base_classes_with_different_types_are_a_problem() -> None:
    assert lowering_problems(only(Combined("p", "P"))) == [
        f"{__name__}.CombinedProps: the property 'value' has the type int in"
        f" {__name__}.NumberProps, but {__name__}.Paint in"
        f" {__name__}.ColorfulProps{SAME_TYPE}"
    ]


class TypingListProps(OptionalProps):
    value: Prop[Optional[int]] = prop(default=1)  # noqa: UP045
    values: Prop[List[int]] = prop(default=[1])  # noqa: UP006


class TypingList(Process[TypingListProps]):
    pass


def test_another_spelling_of_the_same_type_is_accepted() -> None:
    analyze(only(TypingList("p", "P")))


# -- what stays allowed -----------------------------------------------------------


def _helper(value: int) -> int:
    return value


class RichProps(SwitchProps):
    """A schema with everything that isn't a property."""

    # The same type again, without a new default.
    on: Prop[bool]  # pyright: ignore[reportGeneralTypeIssues]
    size: Prop[int] = prop(default=2)

    LIMIT = 5
    MAXIMUM: ClassVar[int] = 7
    BARE: ClassVar = 8
    MINIMUM: Final = 1
    _cache: dict[str, int] = {}  # noqa: RUF012
    _note: str
    is_large = SwitchProps.on == True  # noqa: E712
    CONDITION: ClassVar[Expr[bool]] = SwitchProps.on
    helper = staticmethod(_helper)

    class Unit(Enum):
        METER = 1

    def __init__(self, **values: Any) -> None:
        super().__init__(**values)
        self._seen = 0

    @property
    def doubled(self) -> int:
        return self.size * 2

    @functools.cached_property
    def tripled(self) -> int:
        return self.size * 3

    @classmethod
    def small(cls) -> RichProps:
        return cls(size=1)

    @staticmethod
    def unit() -> str:
        return "m"

    def grow(self) -> None:
        self.size += 1


class Rich(Process[RichProps]):
    pass


class LimitedProps(ProcessProps):
    """The type of the constant is only known to type checkers."""

    if TYPE_CHECKING:
        from collections import OrderedDict

    LIMITS: ClassVar[OrderedDict[str, int]]


class Limited(Process[LimitedProps]):
    pass


def test_the_type_of_a_constant_is_not_resolved() -> None:
    analyze(only(Limited("p", "P")))


class AliasedConstantProps(ProcessProps):
    """Constants under other names of `ClassVar` and `Final`."""

    if TYPE_CHECKING:
        from collections import OrderedDict

    LIMIT: Constant[int] = 4
    RETRIES: Fixed = 3
    TABLE: Constant[OrderedDict[str, int]]


class AliasedConstant(Process[AliasedConstantProps]):
    pass


class HiddenImportProps(ProcessProps):
    if TYPE_CHECKING:
        import typing_extensions as extensions

    LIMIT: extensions.ClassVar[int] = 4


class HiddenImport(Process[HiddenImportProps]):
    pass


class AnnotatedConstantProps(ProcessProps):
    LIMIT: Annotated[Constant[int], "seconds"] = 4
    GROUPED: "(ClassVar[int])" = 42  # noqa: UP037
    BOTH: 'Annotated[(ClassVar[int]), "seconds"]' = 42  # noqa: UP037


class AnnotatedConstant(Process[AnnotatedConstantProps]):
    pass


@pytest.mark.parametrize("element", [AliasedConstant, AnnotatedConstant, HiddenImport])
def test_a_constant_may_be_annotated_with_another_name(
    element: type[Process[Any]],
) -> None:
    analyze(only(element("p", "P")))


class LimitedSwitchProps(LimitedProps):
    """A property next to a constant of a type that only type checkers know."""

    if TYPE_CHECKING:
        from collections import OrderedDict

    MORE: Constant[OrderedDict[str, int]]
    on: Prop[bool] = prop(default=True)


class LimitedSwitch(Process[LimitedSwitchProps]):
    pass


class BelowLimitedProps(LimitedSwitchProps):
    size: Prop[int] = prop(default=3)


class BelowLimited(LimitedSwitch, Process[BelowLimitedProps]):
    pass


def test_a_property_may_stand_next_to_a_constant_of_an_unknown_type() -> None:
    rule = Rule(id="r", target=LimitedSwitch, title="t", when=LimitedSwitchProps.on)
    size = Rule(
        id="size", target=BelowLimited, title="t", when=BelowLimitedProps.size == 3
    )
    model = Model(
        "m",
        "M",
        elements=[LimitedSwitch("a", "A"), BelowLimited("b", "B")],
        profile=Profile("p", rules=[rule, size]),
    )
    assert [threat.id for threat in analyze(model).threats] == ["r@a", "r@b", "size@b"]


class UnknownPropertyProps(LimitedProps):
    if TYPE_CHECKING:
        from fractions import Fraction

    size: Prop[Fraction] = prop()


class UnknownProperty(Process[UnknownPropertyProps]):
    pass


def test_the_type_of_a_property_must_be_known() -> None:
    # The constant of the base class isn't what is wrong.
    assert lowering_problems(only(UnknownProperty("p", "P"))) == [
        f"can't resolve the annotations of {__name__}.UnknownPropertyProps: name"
        " 'Fraction' is not defined"
    ]


def test_the_module_of_a_schema_loads_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    source = """
from __future__ import annotations
from threatweaver import Process, ProcessProps

def __getattr__(name):
    raise ImportError(name)

class LazyProps(ProcessProps):
    from typing import ClassVar
    LIMIT: ClassVar[int] = 4

class Lazy(Process[LazyProps]):
    pass
"""
    module = types.ModuleType("lazy_schema")
    monkeypatch.setitem(sys.modules, "lazy_schema", module)
    exec(source, vars(module))
    analyze(only(module.Lazy("p", "P")))


@pytest.mark.skipif(
    sys.version_info < (3, 14), reason="the class definition itself raises"
)
def test_an_annotation_that_raises_is_a_problem(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = """
from threatweaver import Process, ProcessProps, Prop, prop

class OwnedProps(ProcessProps):
    owner: Prop["Owned" | None] = prop()

class Owned(Process[OwnedProps]):
    pass
"""
    module = types.ModuleType("owned")
    monkeypatch.setitem(sys.modules, "owned", module)
    # Without the postponed annotations of this file.
    exec(compile(source, "owned.py", "exec", dont_inherit=True), vars(module))
    (problem,) = lowering_problems(only(module.Owned("p", "P")))
    assert problem.startswith("can't resolve the annotations of owned.OwnedProps: ")


class ShorthandProps(NumberProps):
    # Without an annotation of its own, it has the one of `NumberProps`.
    value = prop(default=2)


class Shorthand(Number, Process[ShorthandProps]):
    pass


def test_a_new_default_needs_no_annotation_of_its_own() -> None:
    rule = Rule(id="r", target=Number, title="t", when=NumberProps.value == 2)
    model = Model(
        "m",
        "M",
        elements=[Shorthand("p", "P")],
        profile=Profile("p", rules=[rule]),
    )
    assert [threat.id for threat in analyze(model).threats] == ["r@p"]
    wrong: Any = "a"
    text = Model("m", "M", elements=[Shorthand("p", "P", ShorthandProps(value=wrong))])
    assert lowering_problems(text) == ["'p' property 'value': expected int, got 'a'"]


class RichAsset(Asset):
    description: str = ""
    weight: Prop[int] = prop()


def test_a_schema_may_hold_everything_that_is_not_a_property() -> None:
    props = RichProps.small()
    props.grow()
    assert (props.doubled, props.tripled) == (4, 6)
    rule = Rule(id="r", target=Rich, title="t", when=RichProps.is_large)
    model = Model(
        "m",
        "M",
        elements=[Rich("p", "P", props)],
        assets=[RichAsset("a", "A", weight=1)],
        profile=Profile("p", rules=[rule]),
    )
    ir = lower(model)
    schema = next(item for item in ir["schemas"] if item["id"].endswith(".RichProps"))
    assert [field["name"] for field in schema["fields"]] == ["size"]
    assert [threat.id for threat in analyze(model).threats] == ["r@p"]


class RenewedProps(SwitchProps):
    on: Prop[bool] = prop(default=False)


class Renewed(Switch, Process[RenewedProps]):
    pass


def test_a_subclass_may_give_a_property_another_default() -> None:
    rule = Rule(id="r", target=Switch, title="t", when=SwitchProps.on)
    model = Model(
        "m",
        "M",
        elements=[Switch("a", "A"), Renewed("b", "B")],
        profile=Profile("p", rules=[rule]),
    )
    assert [threat.id for threat in analyze(model).threats] == ["r@a"]
