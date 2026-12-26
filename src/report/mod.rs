//! The PDF report (chapter 8.9).
//!
//! The core builds a data model from the analysis ([`data`]), generates the
//! DOT of the overview diagram ([`dot`]) and compiles a Typst template to a
//! PDF ([`world`] is the file system of the compiler).

pub mod data;
pub mod dot;
pub mod world;
mod wrap;

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

use std::path::PathBuf;

use typst::WorldExt;
use typst::diag::{Severity, SourceDiagnostic};
use typst::foundations::{Datetime, Smart};
use typst::syntax::DiagSpanKind;
use typst_layout::PagedDocument;
use typst_pdf::{PdfOptions, PdfStandard, PdfStandards, Timestamp};

use crate::analysis::Analysis;
use world::{Environment, ReportWorld};

/// What the caller chooses about a report.
#[derive(Debug, Clone)]
pub struct Options {
    /// The directory of a custom template, with `main.typ` as entry point.
    pub template_dir: Option<PathBuf>,
    /// Extra font files or directories of font files.
    pub font_paths: Vec<PathBuf>,
    /// The creation date of the PDF and what `datetime.today()` returns in
    /// the template: year, month and day. The report never reads the clock,
    /// so the same options give the same bytes.
    pub creation_date: (i32, u8, u8),
    /// A two or three letter language code, e.g. `en`. The default template
    /// is in English, whatever the language says.
    pub language: String,
    /// Check the PDF against PDF/UA-1 and fail if it doesn't conform.
    pub pdf_ua: bool,
    /// Color the overview diagram by the highest risk level after treatment.
    /// The template decides how, so a custom template can ignore it.
    pub diagram_risk_colors: bool,
}

/// Build a report as PDF bytes.
///
/// All problems are collected: an unusable template directory or font, and
/// every error Typst reports, with the file and line.
pub fn generate(analysis: &Analysis, options: &Options) -> Result<Vec<u8>, Vec<String>> {
    let world = prepare(analysis, options)?;
    let result = layout(&world).and_then(|document| export(&world, &document, analysis, options));
    // Typst remembers results for the whole process. A report doesn't profit
    // from that after it is done.
    typst::comemo::evict(0);
    result
}

/// Check the options, and build the data and the world of the report.
fn prepare(analysis: &Analysis, options: &Options) -> Result<ReportWorld, Vec<String>> {
    let mut problems = Vec::new();
    if !is_language_code(&options.language) {
        problems.push(format!(
            "language '{}' is not a two or three letter language code",
            options.language
        ));
    }
    let data = serde_json::to_vec(&data::build(analysis)).expect("the report data is serializable");
    let world = match ReportWorld::new(
        data,
        &Environment {
            template_dir: options.template_dir.clone(),
            font_paths: options.font_paths.clone(),
            date: options.creation_date,
            language: options.language.clone(),
            diagram_risk_colors: options.diagram_risk_colors,
        },
    ) {
        Ok(world) => Some(world),
        Err(more) => {
            problems.extend(more);
            None
        }
    };
    let Some(world) = world.filter(|_| problems.is_empty()) else {
        return Err(problems);
    };
    Ok(world)
}

/// The standalone Criterion executable is a separate crate. Keep these
/// entry points out of ordinary builds, including the Python extension.
#[cfg(feature = "bench-report")]
pub mod benchmark {
    use super::{Analysis, Options, PagedDocument, ReportWorld};

    pub fn prepare(analysis: &Analysis, options: &Options) -> Result<ReportWorld, Vec<String>> {
        super::prepare(analysis, options)
    }

    pub fn layout(world: &ReportWorld) -> Result<PagedDocument, Vec<String>> {
        super::layout(world)
    }

    pub fn export(
        world: &ReportWorld,
        document: &PagedDocument,
        analysis: &Analysis,
        options: &Options,
    ) -> Result<Vec<u8>, Vec<String>> {
        super::export(world, document, analysis, options)
    }
}

/// Run the template.
fn layout(world: &ReportWorld) -> Result<PagedDocument, Vec<String>> {
    let warned = typst::compile::<PagedDocument>(world);
    warned
        .output
        .map_err(|errors| describe_all(world, errors.iter()))
}

/// Write the pages as PDF. The identifier and the date are fixed, so the same
/// document gives the same bytes.
fn export(
    world: &ReportWorld,
    document: &PagedDocument,
    analysis: &Analysis,
    options: &Options,
) -> Result<Vec<u8>, Vec<String>> {
    let (year, month, day) = options.creation_date;
    let timestamp = Datetime::from_ymd(year, month, day).map(Timestamp::new_utc);
    let standards = if options.pdf_ua {
        PdfStandards::new(&[PdfStandard::Ua_1])
            .map_err(|error| vec![error.message().to_string()])?
    } else {
        PdfStandards::default()
    };
    let pdf_options = PdfOptions {
        ident: Smart::Custom(format!("threatweaver:{}", analysis.model.ir.model.id)),
        creator: Smart::Custom(Some(format!("ThreatWeaver {}", env!("CARGO_PKG_VERSION")))),
        timestamp,
        standards,
        ..PdfOptions::default()
    };
    typst_pdf::pdf(document, &pdf_options).map_err(|errors| {
        // PDF/UA doesn't allow characters that the fonts can't show. Typst
        // reports each of them at each place of the template, which doesn't help
        // the user: one problem lists them all, each once.
        let mut characters: Vec<&str> = Vec::new();
        let mut others = Vec::new();
        for error in &errors {
            match undisplayed_text(&error.message) {
                Some(text) if characters.contains(&text) => {}
                Some(text) => characters.push(text),
                None => others.push(error),
            }
        }
        let mut problems = Vec::new();
        if !characters.is_empty() {
            let custom_template = options.template_dir.is_some();
            problems.push(describe_undisplayed(&characters, custom_template));
        }
        problems.extend(describe_all(world, others.into_iter()));
        problems
    })
}

/// The text in Typst's message about a text that its font can't show, mostly a
/// single character. Typst writes marks and joiners, which can't be seen alone,
/// as an escape. `None` for any other message.
fn undisplayed_text(message: &str) -> Option<&str> {
    let (_, rest) = message.split_once("the text `\"")?;
    let (text, _) = rest.split_once("\"` could not be displayed with font")?;
    Some(text)
}

/// The problem that lists what the fonts can't show, up to 20 characters.
fn describe_undisplayed(characters: &[&str], custom_template: bool) -> String {
    const SHOWN: usize = 20;
    let shown = characters[..characters.len().min(SHOWN)].join(" ");
    let more = match characters.len().saturating_sub(SHOWN) {
        0 => String::new(),
        rest => format!(" and {rest} more"),
    };
    let mut problem = format!(
        "the fonts of the report can't show these characters: {shown}{more} (hint: pass a \
         font that has them with fonts=, or use pdf_ua=False, which shows a box in their place)"
    );
    if custom_template {
        problem.push_str(
            " (hint: if the template sets fonts with fallback: false, it must name that font)",
        );
    }
    problem
}

fn is_language_code(code: &str) -> bool {
    (2..=3).contains(&code.len()) && code.chars().all(|character| character.is_ascii_lowercase())
}

/// The errors among the messages of Typst, as problems.
fn describe_all<'a>(
    world: &ReportWorld,
    diagnostics: impl Iterator<Item = &'a SourceDiagnostic>,
) -> Vec<String> {
    diagnostics
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .map(|diagnostic| describe(world, diagnostic))
        .collect()
}

/// `file:line:column: message`, followed by the hints.
fn describe(world: &ReportWorld, diagnostic: &SourceDiagnostic) -> String {
    let location = match diagnostic.span.get() {
        DiagSpanKind::Detached => None,
        DiagSpanKind::Number { id, .. } | DiagSpanKind::Range { id, .. } => {
            let position = world
                .range(diagnostic.span)
                .and_then(|range| {
                    use typst::World;
                    let source = world.source(id).ok()?;
                    source.lines().byte_to_line_column(range.start)
                })
                .map(|(line, column)| format!(":{}:{}", line + 1, column + 1))
                .unwrap_or_default();
            Some(format!("{}{position}", world.describe(id)))
        }
    };
    let mut text = match location {
        Some(location) => format!("{location}: {}", diagnostic.message),
        None => diagnostic.message.to_string(),
    };
    for hint in &diagnostic.hints {
        text.push_str(&format!(" (hint: {})", hint.v));
    }
    text
}
