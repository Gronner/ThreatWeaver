//! The file system of the Typst compiler: virtual files only.
//!
//! The world holds the data of the report, the bundled default template and
//! packages and the fonts. It reads the file system in two places: the
//! directory of a custom template, and extra fonts. Nothing else, and never
//! the network.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use typst::diag::{FileError, FileResult, PackageError};
use typst::foundations::{Bytes, Datetime, Dict, Duration, Str, Value};
use typst::syntax::package::PackageSpec;
use typst::syntax::{FileId, RootedPath, Source, VirtualPath, VirtualRoot};
use typst::text::{Font, FontBook};
use typst::utils::LazyHash;
use typst::{Library, LibraryExt, World};

use super::wrap;

/// The entry point of a template.
pub const MAIN: &str = "main.typ";
/// The file the data of the report is available as, next to the entry point.
pub const DATA: &str = "data.json";

/// The fonts that ship with the report. The list is in
/// `resources/fonts/FONTS.md`.
const FONTS: &[&[u8]] = &[
    include_bytes!("../../resources/fonts/LibertinusSerif-Regular.otf"),
    include_bytes!("../../resources/fonts/LibertinusSerif-Bold.otf"),
    include_bytes!("../../resources/fonts/LibertinusSerif-Italic.otf"),
    include_bytes!("../../resources/fonts/LibertinusSerif-BoldItalic.otf"),
    include_bytes!("../../resources/fonts/SourceSans3-Regular.otf"),
    include_bytes!("../../resources/fonts/SourceSans3-Bold.otf"),
    include_bytes!("../../resources/fonts/SourceSans3-It.otf"),
    include_bytes!("../../resources/fonts/SourceSans3-BoldIt.otf"),
    include_bytes!("../../resources/fonts/DejaVuSansMono.ttf"),
    include_bytes!("../../resources/fonts/DejaVuSansMono-Bold.ttf"),
];

/// The entry point of the default template.
const DEFAULT_MAIN: &[u8] = include_bytes!("../../resources/templates/default/main.typ");

/// A Typst package that ships with the report.
struct Package {
    /// `@namespace/name:version`
    spec: &'static str,
    /// Paths inside the package, without a leading slash.
    files: &'static [(&'static str, &'static [u8])],
}

/// The path of a file in its package, and its content.
macro_rules! package_file {
    ($dir:literal, $path:literal) => {
        (
            $path,
            include_bytes!(concat!("../../resources/packages/", $dir, "/", $path)).as_slice(),
        )
    };
}

/// The packages that a template can import. There are no others.
const PACKAGES: &[Package] = &[
    Package {
        spec: "@preview/diagraph:0.3.8",
        files: &[
            package_file!("diagraph-0.3.8", "typst.toml"),
            package_file!("diagraph-0.3.8", "lib.typ"),
            package_file!("diagraph-0.3.8", "src/adjacency.typ"),
            package_file!("diagraph-0.3.8", "src/html_processing.typ"),
            package_file!("diagraph-0.3.8", "src/internals.typ"),
            package_file!("diagraph-0.3.8", "src/selector.typ"),
            package_file!("diagraph-0.3.8", "graphviz_interface/protocol.typ"),
            package_file!("diagraph-0.3.8", "graphviz_interface/diagraph.wasm"),
        ],
    },
    Package {
        spec: "@threatweaver/default-report:1.0.0",
        files: &[
            package_file!("threatweaver-default-report-1.0.0", "typst.toml"),
            package_file!("threatweaver-default-report-1.0.0", "lib.typ"),
            package_file!("threatweaver-default-report-1.0.0", "color.typ"),
            package_file!("threatweaver-default-report-1.0.0", "charts.typ"),
            package_file!("threatweaver-default-report-1.0.0", "style.typ"),
            package_file!("threatweaver-default-report-1.0.0", "sections.typ"),
            package_file!("threatweaver-default-report-1.0.0", "blocks.typ"),
            package_file!("threatweaver-default-report-1.0.0", "blocks/scope.typ"),
            package_file!("threatweaver-default-report-1.0.0", "blocks/diagram.typ"),
            package_file!("threatweaver-default-report-1.0.0", "blocks/elements.typ"),
            package_file!("threatweaver-default-report-1.0.0", "blocks/status.typ"),
            package_file!("threatweaver-default-report-1.0.0", "blocks/threats.typ"),
            package_file!("threatweaver-default-report-1.0.0", "blocks/details.typ"),
            package_file!("threatweaver-default-report-1.0.0", "blocks/controls.typ"),
            package_file!("threatweaver-default-report-1.0.0", "blocks/lints.typ"),
            package_file!("threatweaver-default-report-1.0.0", "blocks/eliminated.typ"),
            package_file!("threatweaver-default-report-1.0.0", "blocks/rules.typ"),
        ],
    },
];

/// What the report needs to know besides the data.
#[derive(Debug, Clone)]
pub struct Environment {
    /// The directory of a custom template. Without it, the default is used.
    pub template_dir: Option<PathBuf>,
    /// Font files and directories of font files, tried before the bundled
    /// fonts.
    pub font_paths: Vec<PathBuf>,
    /// The date `datetime.today()` returns, as year, month and day.
    pub date: (i32, u8, u8),
    /// The language of the report, available to templates as
    /// `sys.inputs.language`.
    pub language: String,
    /// Whether the overview diagram is colored by risk, available to
    /// templates as the boolean `sys.inputs.diagram-risk-colors`.
    pub diagram_risk_colors: bool,
}

/// The files, fonts and inputs of one report, as the compiler asks for them.
pub struct ReportWorld {
    library: LazyHash<Library>,
    book: LazyHash<FontBook>,
    fonts: Vec<Font>,
    main: FileId,
    data: Bytes,
    template_dir: Option<PathBuf>,
    date: Datetime,
    /// The files that were parsed already.
    sources: Mutex<HashMap<FileId, Source>>,
}

impl ReportWorld {
    /// Collect the problems of the environment (a template directory without
    /// entry point, fonts that can't be read) instead of stopping at the
    /// first.
    pub fn new(data: Vec<u8>, environment: &Environment) -> Result<Self, Vec<String>> {
        let mut problems = Vec::new();

        if let Some(directory) = &environment.template_dir {
            let main = directory.join(MAIN);
            if !directory.is_dir() {
                problems.push(format!(
                    "template directory '{}' is not a directory",
                    directory.display()
                ));
            } else if !main.is_file() {
                problems.push(format!(
                    "template directory '{}' has no '{MAIN}'",
                    directory.display()
                ));
            }
        }

        let mut fonts = Vec::new();
        for path in &environment.font_paths {
            fonts.extend(load_fonts(path, &mut problems));
        }
        for data in FONTS {
            fonts.extend(Font::iter(Bytes::new(*data)));
        }
        let (year, month, day) = environment.date;
        let Some(date) = Datetime::from_ymd(year, month, day) else {
            problems.push(format!("{year:04}-{month:02}-{day:02} is not a date"));
            return Err(problems);
        };
        if !problems.is_empty() {
            return Err(problems);
        }

        let mut inputs = Dict::new();
        inputs.insert(
            "language".into(),
            Value::Str(Str::from(environment.language.as_str())),
        );
        inputs.insert(
            "diagram-risk-colors".into(),
            Value::Bool(environment.diagram_risk_colors),
        );
        // For the default template only, so chapter 8.9 doesn't promise it.
        inputs.insert(wrap::NAME.into(), Value::Func(wrap::function()));
        let library = Library::builder().with_inputs(inputs).build();
        let main = RootedPath::new(
            VirtualRoot::Project,
            VirtualPath::new(MAIN).expect("the entry point is a valid path"),
        )
        .intern();
        Ok(Self {
            library: LazyHash::new(library),
            book: LazyHash::new(FontBook::from_fonts(&fonts)),
            fonts,
            main,
            data: Bytes::new(data),
            template_dir: environment.template_dir.clone(),
            date,
            sources: Mutex::new(HashMap::new()),
        })
    }

    /// How a file is called in messages: the path in the template, or the
    /// package it is part of.
    pub fn describe(&self, id: FileId) -> String {
        let rooted = id.get();
        match rooted.root() {
            VirtualRoot::Package(package) => {
                format!("{package}/{}", rooted.vpath().get_without_slash())
            }
            VirtualRoot::Project => rooted.vpath().get_without_slash().to_owned(),
        }
    }

    /// A file of the template, or the data. A custom template can only read
    /// files inside its directory.
    fn project_file(&self, path: &VirtualPath) -> FileResult<Bytes> {
        if path.get_without_slash() == DATA {
            return Ok(self.data.clone());
        }
        let Some(directory) = &self.template_dir else {
            return if path.get_without_slash() == MAIN {
                Ok(Bytes::new(DEFAULT_MAIN))
            } else {
                Err(FileError::NotFound(path.get_without_slash().into()))
            };
        };
        let real = path.realize(directory).map_err(FileError::Realize)?;
        // `realize` rejects `..`, but a symbolic link inside the directory
        // can point anywhere. Resolve both and require the file to stay inside,
        // before anything else is said about it.
        let root = directory
            .canonicalize()
            .map_err(|error| FileError::from_io(error, directory))?;
        let resolved = real
            .canonicalize()
            .map_err(|error| FileError::from_io(error, &real))?;
        if !resolved.starts_with(&root) {
            return Err(FileError::AccessDenied);
        }
        if resolved.is_dir() {
            return Err(FileError::IsDirectory);
        }
        fs::read(&resolved)
            .map(Bytes::new)
            .map_err(|error| FileError::from_io(error, &real))
    }

    /// A file of a bundled package.
    fn package_file(spec: &PackageSpec, path: &VirtualPath) -> FileResult<Bytes> {
        let name = spec.to_string();
        let wanted = path.get_without_slash();
        let package = PACKAGES
            .iter()
            .find(|package| package.spec == name)
            .ok_or_else(|| FileError::Package(PackageError::NotFound(spec.clone())))?;
        package
            .files
            .iter()
            .find(|(file, _)| *file == wanted)
            .map(|(_, data)| Bytes::new(*data))
            .ok_or_else(|| FileError::NotFound(path.get_without_slash().into()))
    }
}

impl World for ReportWorld {
    fn library(&self) -> &LazyHash<Library> {
        &self.library
    }

    fn book(&self) -> &LazyHash<FontBook> {
        &self.book
    }

    fn main(&self) -> FileId {
        self.main
    }

    fn source(&self, id: FileId) -> FileResult<Source> {
        if let Some(source) = self
            .sources
            .lock()
            .expect("no panic holds the lock")
            .get(&id)
        {
            return Ok(source.clone());
        }
        let bytes = self.file(id)?;
        let text = String::from_utf8(bytes.to_vec()).map_err(|_| FileError::InvalidUtf8)?;
        let source = Source::new(id, text);
        self.sources
            .lock()
            .expect("no panic holds the lock")
            .insert(id, source.clone());
        Ok(source)
    }

    fn file(&self, id: FileId) -> FileResult<Bytes> {
        let rooted = id.get();
        match rooted.root() {
            VirtualRoot::Project => self.project_file(rooted.vpath()),
            VirtualRoot::Package(spec) => Self::package_file(spec, rooted.vpath()),
        }
    }

    fn font(&self, index: usize) -> Option<Font> {
        self.fonts.get(index).cloned()
    }

    /// Always the date of the options, so that a report doesn't depend on the
    /// clock.
    fn today(&self, _offset: Option<Duration>) -> Option<Datetime> {
        Some(self.date)
    }
}

/// The fonts in a file, or in the files of a directory (sorted by name, so
/// that the order doesn't depend on the file system).
fn load_fonts(path: &Path, problems: &mut Vec<String>) -> Vec<Font> {
    let mut files = Vec::new();
    if path.is_dir() {
        match fs::read_dir(path) {
            Ok(entries) => {
                files.extend(
                    entries
                        .filter_map(Result::ok)
                        .map(|entry| entry.path())
                        .filter(|file| {
                            file.extension()
                                .and_then(|extension| extension.to_str())
                                .is_some_and(|extension| {
                                    ["ttf", "otf", "ttc", "otc"]
                                        .contains(&extension.to_ascii_lowercase().as_str())
                                })
                        }),
                );
                files.sort();
            }
            Err(error) => {
                problems.push(format!("font directory '{}': {error}", path.display()));
                return Vec::new();
            }
        }
    } else {
        files.push(path.to_owned());
    }
    let mut fonts = Vec::new();
    for file in files {
        match fs::read(&file) {
            Ok(data) => {
                let before = fonts.len();
                fonts.extend(Font::iter(Bytes::new(data)));
                if fonts.len() == before {
                    problems.push(format!("'{}' contains no font", file.display()));
                }
            }
            Err(error) => problems.push(format!("font '{}': {error}", file.display())),
        }
    }
    fonts
}
