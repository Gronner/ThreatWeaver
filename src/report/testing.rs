//! Models for the tests of the report.

use serde_json::{Value, json};

use crate::analysis::{Analysis, analyze};

/// The IR of the web shop, with its assessment.
pub fn golden() -> Value {
    serde_json::from_str(include_str!("../../tests/data/webshop.ir.json"))
        .expect("the golden file is JSON")
}

/// The IR of the locker shop example, with its assessment on a 4x4 matrix.
pub fn locker_shop() -> Value {
    serde_json::from_str(include_str!("../../tests/data/locker_shop.ir.json"))
        .expect("the golden file is JSON")
}

/// The golden IR with an assumption of each status. The verified mitigation
/// relies on the validated and the invalid one, an elimination on the invalid
/// one.
pub fn with_assumptions() -> Value {
    let mut ir = golden();
    ir["assumptions"] = json!([
        {"id": "vpn-only", "name": "Orders only come through the VPN",
         "description": "The shop isn't reachable from the internet.",
         "status": "invalid", "elements": ["f-order", "orders/api"],
         "boundaries": ["internet"], "assets": [], "controls": [],
         "evidence": ["NET-12"]},
        {"id": "pki-managed", "name": "The PKI is managed", "description": "",
         "status": "validated", "elements": [], "boundaries": [], "assets": [],
         "controls": ["order-signing"], "evidence": ["PKI-1", "AUDIT-7"]},
        {"id": "dns-secure", "name": "DNS can't be spoofed", "description": "",
         "status": "unvalidated", "elements": [], "boundaries": [],
         "assets": ["order-data"], "controls": [], "evidence": []},
    ]);
    for entry in ir["assessment"].as_array_mut().unwrap() {
        if entry["threat"] == "STRIDE.T.flow-tampering@f-order" {
            entry["treatment"]["assumptions"] = json!(["pki-managed", "vpn-only"]);
        }
    }
    ir["assessment"].as_array_mut().unwrap().push(json!({
        "threat": "STRIDE.I.unencrypted-flow@f-debug-port", "triage": null,
        "rating": null, "verification": null,
        "treatment": {"kind": "eliminate", "rationale": "Removed the debug port.",
                      "change_reference": "ADR-13", "residual": null,
                      "references": [], "assumptions": ["vpn-only"]}}));
    ir
}

/// The golden IR with two manual threats: one on the flow `f-order` that is
/// rated, with a category, references and text that looks like a template, and
/// one on the data store that has no entry.
pub fn with_manual_threats() -> Value {
    let mut ir = golden();
    ir["manual_threats"] = json!([
        {"id": "orders/audit-trail", "element": "orders/db",
         "title": "Audit trail can be rewritten", "description": "",
         "category": null, "references": []},
        {"id": "supply-chain", "element": "f-order",
         "title": "Compromised {{ dependency }} in the order service",
         "description": "A malicious update of {% a package ends up in the build.",
         "category": {"type": "enum", "id": "threatweaver.rules.Stride",
                      "variant": "TAMPERING"},
         "references": ["CAPEC-538", "CWE-1357"]},
    ]);
    ir["assessment"].as_array_mut().unwrap().push(json!({
        "threat": "supply-chain@f-order", "triage": null, "treatment": null,
        "verification": null,
        "rating": {"factors": {"level": {
            "value": {"type": "enum", "id": "threatweaver.rating.RiskLevel",
                      "variant": "MEDIUM"},
            "rationale": "Dependencies are pinned."}}}}));
    ir
}

/// The golden IR with the features of work package 2: the component `orders`
/// owns the control `order-signing` (kinds integrity and authentication, two
/// evidence entries) and the asset `order-data`, and the customer names the
/// asset `card-data`, which `f-order` carries, too. The rule
/// `STRIDE.T.flow-tampering` addresses integrity.
pub fn with_ownership_and_kinds() -> Value {
    let kind = |variant: &str| json!({"type": "enum", "id": "threatweaver.model.ControlKind", "variant": variant});
    let text = golden()
        .to_string()
        .replace("\"order-signing\"", "\"orders/order-signing\"")
        .replace("\"order-data\"", "\"orders/order-data\"");
    let mut ir: Value = serde_json::from_str(&text).unwrap();
    let control = &mut ir["controls"][0];
    control["component"] = json!("orders");
    control["kinds"] = json!([kind("AUTHENTICATION"), kind("INTEGRITY")]);
    control["evidence"] = json!(["DOC-31", "AUDIT-2"]);
    for asset in ir["assets"].as_array_mut().unwrap() {
        if asset["id"] == "orders/order-data" {
            asset["component"] = json!("orders");
        }
    }
    for element in ir["elements"].as_array_mut().unwrap() {
        if element["id"] == "customer" {
            element["assets"] = json!(["card-data"]);
        }
    }
    for rule in ir["rules"].as_array_mut().unwrap() {
        if rule["id"] == "STRIDE.T.flow-tampering" {
            rule["addressed_by"] = json!([kind("INTEGRITY")]);
        }
    }
    ir
}

pub fn analysis_of(ir: &Value) -> Analysis {
    analyze(&ir.to_string()).unwrap_or_else(|problems| panic!("invalid IR: {problems:?}"))
}

/// The golden IR with the elements replaced: `nodes` are external entities
/// `n-<index>` with the boundary the function gives, `flows` are
/// `(source index, destination index)` flows `f-<index>`. The assessment is
/// empty.
pub fn generated(
    nodes: usize,
    flows: &[(usize, usize)],
    boundaries: Value,
    boundary_of: impl Fn(usize) -> Option<String>,
) -> Value {
    let mut ir = golden();
    ir["assessment"] = json!([]);
    ir["components"] = json!([]);
    ir["controls"] = json!([]);
    ir["boundaries"] = boundaries;
    let mut elements: Vec<Value> = (0..nodes)
        .map(|index| {
            json!({
                "id": format!("n-{index}"), "name": format!("Node {index}"),
                "description": "",
                "types": ["threatweaver.model.Element", "threatweaver.model.ExternalEntity"],
                "schema": "threatweaver.props.ExternalEntityProps",
                "props": {}, "component": null, "boundary": boundary_of(index),
                "controls": [], "assets": [],
            })
        })
        .collect();
    elements.extend(
        flows
            .iter()
            .enumerate()
            .map(|(index, (source, destination))| {
                json!({
                    "id": format!("f-{index}"), "name": format!("Flow {index}"),
                    "description": "",
                    "types": ["threatweaver.model.Element", "threatweaver.model.Flow"],
                    "schema": "threatweaver.props.FlowProps",
                    "props": {}, "component": null, "boundary": null, "controls": [],
                    "assets": [],
                    "flow": {
                        "source": format!("n-{source}"),
                        "destination": format!("n-{destination}"),
                        "data": [], "pair": null,
                    },
                })
            }),
    );
    ir["elements"] = Value::Array(elements);
    ir
}
