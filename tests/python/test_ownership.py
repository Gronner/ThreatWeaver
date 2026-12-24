"""Component ownership of controls and assets (chapters 8.1 and 8.3)."""

import json
from enum import Enum
from typing import Any

import pytest

from helpers import analysis_problems, duplicate_id, lowering_problems
from threatweaver import (
    Asset,
    Component,
    Control,
    DataStore,
    ExternalEntity,
    Flow,
    Model,
    ModelError,
    Process,
    Prop,
    analyze,
    prop,
)
from threatweaver._lower import lower


class Severity(Enum):
    SEVERE = 4


class SafetyAsset(Asset):
    severity: Prop[Severity] = prop()


def locker(
    id: str, *, owned: bool = True, reverse: bool = False
) -> tuple[Component, Flow[Any]]:
    """The pickup locker of the example: a controller and a lock, a flow with
    two controls, a command asset and a safety asset."""
    controller = Process("controller", "Locker controller")
    lock = Process("lock", "Door lock")
    command = Asset("command", "Unlock command")
    injury = SafetyAsset("injury", "Injury", severity=Severity.SEVERE)
    lock_auth = Control("lock-auth", "Lock checks the controller")
    lock_signing = Control("lock-signing", "Commands carry a MAC")
    controls = [lock_auth, lock_signing]
    assets = [command, injury]
    if reverse:
        controls.reverse()
        assets.reverse()
    unlock = Flow(
        "f-unlock",
        "Unlock door",
        controller,
        lock,
        data=[command],
        assets=[injury],
        controls=controls,
    )
    component = Component(
        id,
        "Pickup locker",
        flows=[unlock],
        controls=controls if owned else (),
        assets=assets if owned else (),
    )
    return component, unlock


def ids(ir: dict[str, Any], key: str) -> list[str]:
    return [item["id"] for item in ir[key]]


# -- IDs and owners ------------------------------------------------------------


def test_without_ownership_the_second_instance_has_duplicate_ids() -> None:
    berlin, _ = locker("locker-berlin", owned=False)
    paris, _ = locker("locker-paris", owned=False)
    found = lowering_problems(Model("m", "M", components=[berlin, paris]))
    assert sorted(found) == [
        duplicate_id("asset", "command"),
        duplicate_id("asset", "injury"),
        duplicate_id("control", "lock-auth"),
        duplicate_id("control", "lock-signing"),
    ]


def test_an_owning_component_prefixes_its_controls_and_assets() -> None:
    berlin, _ = locker("locker-berlin")
    paris, _ = locker("locker-paris")
    ir = lower(Model("m", "M", components=[berlin, paris]))
    assert ids(ir, "controls") == [
        "locker-berlin/lock-auth",
        "locker-berlin/lock-signing",
        "locker-paris/lock-auth",
        "locker-paris/lock-signing",
    ]
    assert ids(ir, "assets") == [
        "locker-berlin/command",
        "locker-berlin/injury",
        "locker-paris/command",
        "locker-paris/injury",
    ]
    owner = {item["id"]: item["component"] for item in [*ir["controls"], *ir["assets"]]}
    assert set(owner.values()) == {"locker-berlin", "locker-paris"}
    assert owner["locker-paris/lock-auth"] == "locker-paris"
    assert owner["locker-berlin/injury"] == "locker-berlin"
    flow = next(e for e in ir["elements"] if e["id"] == "locker-paris/f-unlock")
    assert flow["controls"] == ["locker-paris/lock-auth", "locker-paris/lock-signing"]
    assert flow["assets"] == ["locker-paris/injury"]
    assert flow["flow"]["data"] == ["locker-paris/command"]


def test_an_object_without_an_owner_has_no_component_and_keeps_its_id() -> None:
    control = Control("tls", "TLS")
    asset = Asset("secret", "Secret")
    customer = ExternalEntity("customer", "Customer", controls=[control])
    ir = lower(Model("m", "M", elements=[customer], assets=[asset]))
    assert [(item["id"], item["component"]) for item in ir["controls"]] == [
        ("tls", None)
    ]
    assert [(item["id"], item["component"]) for item in ir["assets"]] == [
        ("secret", None)
    ]


def test_the_owner_is_not_taken_from_the_element_that_uses_the_control() -> None:
    shared = Control("shared", "Shared")
    inside = Process("api", "API", controls=[shared])
    component = Component("web", "Web", elements=[inside])
    outside = ExternalEntity("customer", "Customer", controls=[shared])
    ir = lower(Model("m", "M", components=[component], elements=[outside]))
    assert ids(ir, "controls") == ["shared"]
    assert ir["controls"][0]["component"] is None


def test_an_owned_control_can_be_used_by_an_element_outside_the_component() -> None:
    shared = Control("shared", "Shared")
    inside = Process("api", "API")
    component = Component("web", "Web", elements=[inside], controls=[shared])
    outside = ExternalEntity("customer", "Customer", controls=[shared])
    ir = lower(Model("m", "M", components=[component], elements=[outside]))
    assert ids(ir, "controls") == ["web/shared"]
    customer = next(e for e in ir["elements"] if e["id"] == "customer")
    assert customer["controls"] == ["web/shared"]


def test_nested_components_put_the_whole_path_in_front() -> None:
    signing = Control("signing", "Signing")
    image = Asset("image", "Image")
    inner = Component(
        "inner",
        "Inner",
        elements=[Process("api", "API", controls=[signing])],
        controls=[signing],
        assets=[image],
    )
    outer = Component("outer", "Outer", components=[inner])
    ir = lower(Model("m", "M", components=[outer]))
    assert ids(ir, "controls") == ["outer/inner/signing"]
    assert ids(ir, "assets") == ["outer/inner/image"]
    assert ir["controls"][0]["component"] == "outer/inner"
    assert ir["assets"][0]["component"] == "outer/inner"


def test_the_same_object_twice_in_one_component_is_one_object() -> None:
    signing = Control("signing", "Signing")
    api = Process("api", "API", controls=[signing])
    component = Component(
        "web", "Web", elements=[api], controls=[signing, signing, signing]
    )
    assert component.controls == (signing,)
    assert ids(lower(Model("m", "M", components=[component])), "controls") == [
        "web/signing"
    ]


def test_a_component_lists_its_controls_and_assets_and_they_know_it() -> None:
    signing = Control("signing", "Signing")
    image = Asset("image", "Image")
    assert signing.component is None
    assert image.component is None
    component = Component("web", "Web", controls=[signing], assets=[image])
    assert component.controls == (signing,)
    assert component.assets == (image,)
    assert signing.component is component
    assert image.component is component
    assert Component("empty", "Empty").controls == ()
    assert Component("empty", "Empty").assets == ()


# -- a second owner and wrong items --------------------------------------------


def test_a_second_owner_of_a_control_is_an_error_of_the_second_component() -> None:
    lock_auth = Control("lock-auth", "Lock auth")
    berlin = Component("locker-berlin", "Berlin", controls=[lock_auth])
    with pytest.raises(ModelError) as info:
        Component("locker-paris", "Paris", controls=[lock_auth])
    assert info.value.problems == [
        "control 'lock-auth' already belongs to component 'locker-berlin'"
        " and can't also belong to 'locker-paris'"
    ]
    # Nothing was assigned.
    assert lock_auth.component is berlin


def test_a_second_owner_of_an_asset_is_an_error_of_the_second_component() -> None:
    injury = Asset("injury", "Injury")
    Component("locker-berlin", "Berlin", assets=[injury])
    with pytest.raises(ModelError) as info:
        Component("locker-paris", "Paris", assets=[injury])
    assert info.value.problems == [
        "asset 'injury' already belongs to component 'locker-berlin'"
        " and can't also belong to 'locker-paris'"
    ]


def test_a_failed_component_owns_nothing() -> None:
    owned = Control("owned", "Owned")
    free = Control("free", "Free")
    Component("first", "First", controls=[owned])
    with pytest.raises(ModelError):
        Component("second", "Second", controls=[free, owned])
    assert free.component is None


def test_wrong_items_in_controls_and_assets_are_problems_of_the_component() -> None:
    api = Process("api", "API")
    with pytest.raises(ModelError) as info:
        Component(
            "web",
            "Web",
            controls=[3, api],  # pyright: ignore[reportArgumentType]
            assets=[Control("c", "C")],  # pyright: ignore[reportArgumentType]
        )
    assert info.value.problems == [
        "component 'web': 3 is not a control",
        "component 'web': Process('api') is not a control",
        "component 'web': Control('c') is not an asset",
    ]


def test_a_bare_string_in_controls_is_reported_once() -> None:
    with pytest.raises(ModelError) as info:
        Component("web", "Web", controls="abc")  # pyright: ignore[reportArgumentType]
    assert info.value.problems == ["component 'web': 'abc' is not a control"]


# -- an owner that isn't in the model ------------------------------------------


def test_an_owned_control_whose_component_is_not_in_the_model_is_a_problem() -> None:
    lock_auth = Control("lock-auth", "Lock auth")
    unused = Component("c", "C", controls=[lock_auth])
    customer = ExternalEntity("customer", "Customer", controls=[lock_auth])
    found = lowering_problems(Model("m", "M", elements=[customer]))
    assert found == [
        "control 'lock-auth' belongs to component 'c', which isn't part of the model"
    ]
    # Not added silently.
    assert unused.elements == ()


def test_the_component_of_a_nested_owner_is_named_by_its_path() -> None:
    lock_auth = Control("lock-auth", "Lock auth")
    inner = Component("inner", "Inner", controls=[lock_auth])
    Component("outer", "Outer", components=[inner])
    customer = ExternalEntity("customer", "Customer", controls=[lock_auth])
    assert lowering_problems(Model("m", "M", elements=[customer])) == [
        "control 'lock-auth' belongs to component 'outer/inner',"
        " which isn't part of the model"
    ]


def test_an_owned_asset_whose_component_is_not_in_the_model_is_a_problem() -> None:
    injury = Asset("injury", "Injury")
    Component("c", "C", assets=[injury])
    in_model = Model("m", "M", assets=[injury])
    named = Model(
        "m", "M", elements=[ExternalEntity("customer", "Customer", assets=[injury])]
    )
    carried = Model(
        "m",
        "M",
        elements=[DataStore("db", "DB", data=[injury])],
    )
    expected = [
        "asset 'injury' belongs to component 'c', which isn't part of the model"
    ]
    assert lowering_problems(in_model) == expected
    assert lowering_problems(named) == expected
    assert lowering_problems(carried) == expected


def test_the_problem_is_reported_once_for_an_object_used_many_times() -> None:
    lock_auth = Control("lock-auth", "Lock auth")
    Component("c", "C", controls=[lock_auth])
    first = ExternalEntity("one", "One", controls=[lock_auth])
    second = ExternalEntity("two", "Two", controls=[lock_auth])
    assert len(lowering_problems(Model("m", "M", elements=[first, second]))) == 1


# -- owned, but not used -------------------------------------------------------


def test_an_owned_control_that_no_element_has_is_a_problem() -> None:
    berlin, _ = locker("locker-berlin")
    forgotten = Control("lock-kms", "Key management")
    paris = Component(
        "locker-paris",
        "Pickup locker",
        elements=[Process("controller", "Controller")],
        controls=[forgotten],
    )
    assert lowering_problems(Model("m", "M", components=[berlin, paris])) == [
        "control 'lock-kms' of component 'locker-paris' is not attached"
        " to any element of the model"
    ]


def test_an_owned_asset_that_no_element_names_is_fine() -> None:
    spare = Asset("spare", "Spare")
    component = Component(
        "web", "Web", elements=[Process("api", "API")], assets=[spare]
    )
    ir = lower(Model("m", "M", components=[component]))
    assert ids(ir, "assets") == ["web/spare"]


# -- the syntax of owned IDs ---------------------------------------------------


def test_a_slash_in_a_control_id_of_a_component_is_a_problem() -> None:
    bad = Control("a/b", "Bad")
    component = Component(
        "web", "Web", elements=[Process("api", "API", controls=[bad])], controls=[bad]
    )
    assert lowering_problems(Model("m", "M", components=[component])) == [
        "control 'a/b': IDs consist of lowercase letters, digits and '-',"
        " and start with a letter or a digit"
    ]


def test_a_slash_in_an_asset_id_of_a_component_is_a_problem() -> None:
    bad = Asset("a/b", "Bad")
    component = Component("web", "Web", elements=[Process("api", "API")], assets=[bad])
    assert lowering_problems(Model("m", "M", components=[component])) == [
        "asset 'a/b': IDs consist of lowercase letters, digits and '-',"
        " and start with a letter or a digit"
    ]


def test_another_invalid_character_is_reported_by_the_core_with_the_full_id() -> None:
    bad = Control("Sig", "Bad")
    component = Component(
        "web", "Web", elements=[Process("api", "API", controls=[bad])], controls=[bad]
    )
    assert analysis_problems(Model("m", "M", components=[component])) == [
        "control 'web/Sig': IDs consist of lowercase letters, digits and '-',"
        " and start with a letter or a digit"
    ]


def test_a_slash_in_the_id_of_an_unowned_control_is_a_problem() -> None:
    bad = Control("a/b", "Bad")
    model = Model("m", "M", elements=[ExternalEntity("customer", "C", controls=[bad])])
    assert analysis_problems(model) == [
        "control 'a/b': IDs consist of lowercase letters, digits and '-',"
        " and start with a letter or a digit"
    ]


def test_a_slash_in_the_id_of_an_unowned_asset_is_a_problem() -> None:
    model = Model("m", "M", assets=[Asset("a/b", "Bad")])
    assert analysis_problems(model) == [
        "asset 'a/b': IDs consist of lowercase letters, digits and '-',"
        " and start with a letter or a digit"
    ]


# -- order ---------------------------------------------------------------------


def test_the_order_of_instances_and_lists_does_not_change_the_result() -> None:
    forward_berlin, _ = locker("locker-berlin")
    forward_paris, _ = locker("locker-paris")
    backward_paris, _ = locker("locker-paris", reverse=True)
    backward_berlin, _ = locker("locker-berlin", reverse=True)
    forward = Model("m", "M", components=[forward_berlin, forward_paris])
    backward = Model("m", "M", components=[backward_paris, backward_berlin])
    first, second = lower(forward), lower(backward)
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert [t.id for t in analyze(forward).threats] == [
        t.id for t in analyze(backward).threats
    ]
