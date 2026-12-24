//! The Python API of the native module.

use std::path::PathBuf;
use std::sync::Arc;

use pyo3::exceptions::{PyException, PyRuntimeError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::analysis::{self, Analysis};
use crate::{pool, report};

pyo3::create_exception!(
    _core,
    ValidationError,
    PyException,
    "The IR is invalid. `args[0]` is the list of problems."
);

pyo3::create_exception!(
    _core,
    ReportError,
    PyException,
    "The report couldn't be generated. `args[0]` is the list of problems."
);

/// Run `work` with the interpreter lock released, also in a forked process.
fn detached<T: Send>(py: Python<'_>, work: impl FnOnce() -> T + Send) -> PyResult<T> {
    py.detach(|| pool::run(work))
        .map_err(|error| PyRuntimeError::new_err(format!("can't start threads: {error}")))
}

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

    /// The assumptions as JSON, sorted by ID.
    fn assumptions_json(&self, py: Python<'_>) -> String {
        let analysis = Arc::clone(&self.inner);
        py.detach(move || analysis.assumptions_json())
    }

    /// The lint findings as JSON, sorted.
    fn lints_json(&self, py: Python<'_>) -> String {
        let analysis = Arc::clone(&self.inner);
        py.detach(move || analysis.lints_json())
    }

    /// The PDF report. The interpreter lock is released while the report is
    /// built and compiled.
    #[expect(clippy::too_many_arguments, reason = "the options of the Python API")]
    #[pyo3(signature = (*, template, fonts, creation_date, language, pdf_ua, diagram_risk_colors))]
    fn report<'py>(
        &self,
        py: Python<'py>,
        template: Option<PathBuf>,
        fonts: Vec<PathBuf>,
        creation_date: (i32, u8, u8),
        language: String,
        pdf_ua: bool,
        diagram_risk_colors: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let analysis = Arc::clone(&self.inner);
        let options = report::Options {
            template_dir: template,
            font_paths: fonts,
            creation_date,
            language,
            pdf_ua,
            diagram_risk_colors,
        };
        match detached(py, move || report::generate(&analysis, &options))? {
            Ok(pdf) => Ok(PyBytes::new(py, &pdf)),
            Err(problems) => Err(ReportError::new_err(problems)),
        }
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
    match detached(py, || analysis::analyze(ir))? {
        Ok(analysis) => Ok(PyAnalysis {
            inner: Arc::new(analysis),
        }),
        Err(problems) => Err(ValidationError::new_err(problems)),
    }
}
