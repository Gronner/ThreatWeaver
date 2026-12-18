//! The PDF report (chapter 8.9).
//!
//! The core builds a data model from the analysis, generates the DOT of the
//! overview diagram and compiles a Typst template to a PDF.

pub mod data;
pub mod dot;

#[cfg(test)]
pub(crate) mod testing;
