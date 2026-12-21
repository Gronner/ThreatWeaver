//! The component of controls and assets in hand-written IR (v1 work package 2,
//! model-features.md, variation 13). The golden IR has the component `orders`,
//! the control `order-signing` and the assets `card-data` and `order-data`.

use _core::analysis::analyze;
use serde_json::{Value, json};

fn golden() -> Value {
    let text = include_str!("data/m0_web_shop.ir.json");
    serde_json::from_str(text).expect("the golden file is JSON")
}

fn problems(ir: &Value) -> Vec<String> {
    analyze(&ir.to_string()).expect_err("the IR should be invalid")
}

/// Rename an object everywhere it is referenced and give it an owner.
fn own(ir: &Value, kind: &str, id: &str, new_id: &str, component: Option<&str>) -> Value {
    let text = ir
        .to_string()
        .replace(&format!("\"{id}\""), &format!("\"{new_id}\""));
    let mut ir: Value = serde_json::from_str(&text).unwrap();
    let item = ir[kind]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|item| item["id"] == new_id)
        .unwrap();
    item["component"] = json!(component);
    ir
}

#[test]
fn an_owned_control_has_the_path_of_its_component_in_front() {
    let ir = own(
        &golden(),
        "controls",
        "order-signing",
        "orders/order-signing",
        Some("orders"),
    );
    analyze(&ir.to_string()).expect("a valid owned control");
}

#[test]
fn an_owned_asset_has_the_path_of_its_component_in_front() {
    let ir = own(
        &golden(),
        "assets",
        "card-data",
        "orders/card-data",
        Some("orders"),
    );
    analyze(&ir.to_string()).expect("a valid owned asset");
}

#[test]
fn an_owned_control_without_the_path_is_a_problem() {
    let ir = own(
        &golden(),
        "controls",
        "order-signing",
        "order-signing",
        Some("orders"),
    );
    assert_eq!(
        problems(&ir),
        ["control 'order-signing': the ID doesn't match its component 'orders'"]
    );
}

#[test]
fn an_owned_asset_without_the_path_is_a_problem() {
    let ir = own(
        &golden(),
        "assets",
        "card-data",
        "card-data",
        Some("orders"),
    );
    assert_eq!(
        problems(&ir),
        ["asset 'card-data': the ID doesn't match its component 'orders'"]
    );
}

#[test]
fn the_path_of_another_component_is_a_problem() {
    let mut ir = golden();
    ir["components"].as_array_mut().unwrap().push(json!({
        "id": "shipping", "name": "Shipping", "description": "",
        "parent": null, "ports": {}
    }));
    let ir = own(
        &ir,
        "controls",
        "order-signing",
        "orders/order-signing",
        Some("shipping"),
    );
    assert_eq!(
        problems(&ir),
        ["control 'orders/order-signing': the ID doesn't match its component 'shipping'"]
    );
}

#[test]
fn a_component_the_model_does_not_define_is_a_problem() {
    let ir = own(
        &golden(),
        "controls",
        "order-signing",
        "ghost/order-signing",
        Some("ghost"),
    );
    assert_eq!(
        problems(&ir),
        ["control 'ghost/order-signing': unknown component 'ghost'"]
    );
    let ir = own(
        &golden(),
        "assets",
        "card-data",
        "ghost/card-data",
        Some("ghost"),
    );
    assert_eq!(
        problems(&ir),
        ["asset 'ghost/card-data': unknown component 'ghost'"]
    );
}

#[test]
fn an_unowned_control_with_a_slash_is_a_problem() {
    let ir = own(
        &golden(),
        "controls",
        "order-signing",
        "orders/order-signing",
        None,
    );
    assert_eq!(
        problems(&ir),
        ["control 'orders/order-signing': IDs consist of lowercase letters, digits and '-'"]
    );
}

#[test]
fn an_unowned_asset_with_a_slash_is_a_problem() {
    let ir = own(&golden(), "assets", "card-data", "orders/card-data", None);
    assert_eq!(
        problems(&ir),
        ["asset 'orders/card-data': IDs consist of lowercase letters, digits and '-'"]
    );
}

#[test]
fn a_second_slash_after_the_path_is_a_problem() {
    let ir = own(
        &golden(),
        "controls",
        "order-signing",
        "orders/a/b",
        Some("orders"),
    );
    assert_eq!(
        problems(&ir),
        ["control 'orders/a/b': IDs consist of lowercase letters, digits and '-'"]
    );
}

#[test]
fn the_local_part_of_an_asset_id_is_checked() {
    let ir = own(&golden(), "assets", "card-data", "Card_Data", None);
    assert_eq!(
        problems(&ir),
        ["asset 'Card_Data': IDs consist of lowercase letters, digits and '-'"]
    );
    let ir = own(
        &golden(),
        "assets",
        "card-data",
        "orders/Card",
        Some("orders"),
    );
    assert_eq!(
        problems(&ir),
        ["asset 'orders/Card': IDs consist of lowercase letters, digits and '-'"]
    );
}
