//! Models for the tests of the report.

use serde_json::{Value, json};

use crate::analysis::{Analysis, analyze};

/// The IR of the M0 web shop, with its assessment.
pub fn golden() -> Value {
    serde_json::from_str(include_str!("../../tests/data/m0_web_shop.ir.json"))
        .expect("the golden file is JSON")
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
                "controls": [],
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
