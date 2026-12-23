//! IR documents for the unit tests.

use serde_json::Value;

/// The IR of the web shop with its assessment, written by the Python front end.
pub fn golden() -> Value {
    serde_json::from_str(include_str!("../tests/data/webshop.ir.json"))
        .expect("the golden file is JSON")
}

/// A valid IR document with every required key and an empty model. Tests add
/// what they need. The enum `t.Level` (`LOW` and `HIGH`) is the scale of the
/// rating scheme.
pub fn minimal() -> Value {
    serde_json::from_str(include_str!("../tests/data/minimal.ir.json"))
        .expect("the minimal document is JSON")
}
