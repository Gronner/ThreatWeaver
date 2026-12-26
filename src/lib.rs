//! Native core of ThreatWeaver, exposed to Python as `threatweaver._core`.
//!
//! The Python front end lowers a model to the IR ([`ir`]). The core validates
//! it ([`validate`]), evaluates the rules ([`engine`]) and keeps the result
//! ([`analysis`]), then runs the lints ([`lint`]). [`report`] turns the result
//! into a PDF. [`bindings`] is the Python API.
//!
//! This documentation is for people who work on ThreatWeaver, and nothing in it
//! is stable. The [internal API] leads from a task to the module, and has the
//! internal Python modules. The comments refer to the chapters of the
//! [architecture documentation] and to its [decision records] (ADR).
//!
//! [internal API]: https://gronner.github.io/ThreatWeaver/latest/internal/index.html
//! [architecture documentation]: https://github.com/Gronner/ThreatWeaver/blob/main/docs/design/README.md
//! [decision records]: https://github.com/Gronner/ThreatWeaver/blob/main/docs/adr/README.md

pub mod analysis;
pub mod assessment;
mod bindings;
pub mod engine;
pub mod ids;
pub mod ir;
pub mod lint;
pub mod model;
mod pool;
pub mod rating;
pub mod render;
pub mod report;
pub mod schema;
#[cfg(test)]
mod testing;
pub mod threat;
pub mod validate;

use pyo3::prelude::*;

/// Version of the native core.
#[pyfunction]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    pool::remember_process();
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(bindings::analyze, m)?)?;
    m.add_class::<bindings::PyAnalysis>()?;
    m.add(
        "ValidationError",
        m.py().get_type::<bindings::ValidationError>(),
    )?;
    m.add("ReportError", m.py().get_type::<bindings::ReportError>())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_matches_package() {
        assert_eq!(version(), env!("CARGO_PKG_VERSION"));
    }
}
