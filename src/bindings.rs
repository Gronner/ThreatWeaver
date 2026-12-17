//! The Python API of the native module.

use std::sync::Arc;

use pyo3::exceptions::PyException;
use pyo3::prelude::*;

use crate::analysis::{self, Analysis};

pyo3::create_exception!(
    _core,
    ValidationError,
    PyException,
    "The IR is invalid. `args[0]` is the list of problems."
);

/// Opaque handle to the result of an analysis. It lives in the core.
#[pyclass(frozen, name = "Analysis", module = "threatweaver._core")]
pub struct PyAnalysis {
    inner: Arc<Analysis>,
}

#[pymethods]
impl PyAnalysis {
    /// The threats as JSON, sorted by element ID and rule ID.
    fn threats_json(&self, py: Python<'_>) -> String {
        let analysis = Arc::clone(&self.inner);
        py.detach(move || analysis.threats_json())
    }

    /// The eliminated threats as JSON, sorted like threats.
    fn eliminated_json(&self, py: Python<'_>) -> String {
        let analysis = Arc::clone(&self.inner);
        py.detach(move || analysis.eliminated_json())
    }

    /// The orphaned entries as JSON, sorted like threats.
    fn orphans_json(&self, py: Python<'_>) -> String {
        let analysis = Arc::clone(&self.inner);
        py.detach(move || analysis.orphans_json())
    }

    fn __repr__(&self) -> String {
        format!(
            "Analysis(model={:?}, threats={})",
            self.inner.model.ir.model.id,
            self.inner.threats.len()
        )
    }
}

/// Validate the IR (a JSON document) and evaluate the rules. The interpreter
/// lock is released meanwhile.
#[pyfunction]
pub fn analyze(py: Python<'_>, ir: &str) -> PyResult<PyAnalysis> {
    match py.detach(|| analysis::analyze(ir)) {
        Ok(analysis) => Ok(PyAnalysis {
            inner: Arc::new(analysis),
        }),
        Err(problems) => Err(ValidationError::new_err(problems)),
    }
}
