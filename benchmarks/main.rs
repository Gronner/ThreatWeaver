//! One size and Rayon configuration per embedded interpreter.
use std::env;
use std::path::Path;
use std::time::{Duration, Instant};

use _core::{analysis, assessment, engine, ir, lint, model::Model, validate};
use criterion::{BatchSize, BenchmarkGroup, Criterion, SamplingMode, measurement::WallTime};
use pyo3::prelude::*;

type Group<'a> = BenchmarkGroup<'a, WallTime>;

// PerIteration drops the returned value after the timer and before the next setup.
fn sample<I, O>(
    group: &mut Group<'_>,
    name: &str,
    setup: impl FnMut() -> I,
    operation: impl FnMut(I) -> O,
) {
    let mut setup = setup;
    let mut operation = operation;
    group.bench_function(name, |bencher| {
        bencher.iter_batched(&mut setup, &mut operation, BatchSize::PerIteration);
    });
}

fn python(
    group: &mut Group<'_>,
    case: &Bound<'_, PyAny>,
    helpers: &Bound<'_, PyModule>,
    full: bool,
) {
    let public = case.getattr("public").unwrap();
    sample(group, "public", || (), |()| public.call0().unwrap());
    if !full {
        return;
    }
    for name in ["construct", "lower", "encode", "consume"] {
        let operation = case.getattr(name).unwrap();
        sample(group, name, || (), |()| operation.call0().unwrap());
    }
    let prepare = case.getattr("prepare").unwrap();
    let cached = helpers.getattr("cached").unwrap();
    for view in ["threats", "lints"] {
        group.bench_function(view, |bencher| {
            bencher.iter_custom(|iterations| {
                let mut elapsed = Duration::ZERO;
                for _ in 0..iterations {
                    let handle = prepare.call1((view,)).unwrap();
                    let start = Instant::now();
                    let value = handle.getattr(view).unwrap();
                    elapsed += start.elapsed();
                    cached.call1((handle, view, value)).unwrap();
                }
                elapsed
            });
        });
    }
}

fn findings(
    model: &Model,
    merged: &assessment::Merged,
) -> (Vec<lint::Setting>, Vec<lint::Finding>) {
    // The simple profile in this workload has no untreated-risk threshold.
    let settings = lint::settings(model);
    let checks = lint::run(&lint::Input {
        model,
        threats: &merged.threats,
        eliminated: &merged.eliminated,
        orphans: &merged.orphans,
        assumptions: &merged.assumptions,
        threshold: None,
    });
    (settings, checks)
}

fn diagnostics(text: &str, threats: &str, lints: &str) -> Model {
    let actual = analysis::analyze(text).unwrap();
    assert_eq!(actual.threats_json(), threats);
    assert_eq!(actual.lints_json(), lints);
    let model = validate::validate(ir::parse(text).unwrap()).unwrap();
    assert!(model.ir.lints.untreated_risk_above.is_none());
    let merged = assessment::merge(&model, engine::run(&model).unwrap()).unwrap();
    let (settings, checks) = findings(&model, &merged);
    assert_eq!(merged.threats, actual.threats);
    assert!(merged.orphans.is_empty());
    assert_eq!(settings, actual.lint_settings);
    assert_eq!(checks, actual.lints);
    model
}

fn core(group: &mut Group<'_>, text: &str, model: &Model, full: bool) {
    sample(group, "engine", || (), |()| engine::run(model).unwrap());
    if !full {
        return;
    }
    sample(group, "parse", || (), |()| ir::parse(text).unwrap());
    sample(
        group,
        "validate",
        || ir::parse(text).unwrap(),
        |input| validate::validate(input).unwrap(),
    );
    let threats = engine::run(model).unwrap();
    sample(
        group,
        "merge",
        || threats.clone(),
        |input| assessment::merge(model, input).unwrap(),
    );
    let merged = assessment::merge(model, threats).unwrap();
    sample(group, "lint", || (), |()| findings(model, &merged));
    sample(group, "core", || (), |()| analysis::analyze(text).unwrap());
}

#[cfg(feature = "bench-report")]
fn reports(
    group: &mut Group<'_>,
    helpers: &Bound<'_, PyModule>,
    size: usize,
    output: &str,
    packages: &str,
    inspect: bool,
) -> PyResult<()> {
    use _core::report::{self, benchmark};
    use pyo3::types::PyBytes;

    let (result, text, status): (Bound<'_, PyAny>, String, String) = helpers
        .call_method1("prepare_report", (size, output, packages))?
        .extract()?;
    let options = report::Options {
        template_dir: None,
        font_paths: vec![],
        creation_date: (2026, 12, 21),
        language: "en".into(),
        pdf_ua: true,
        diagram_risk_colors: false,
    };
    if inspect {
        // Sample the process high-water mark before pypdf or the Rust phases run.
        let pdf = helpers.call_method1("inspect_report", (&result, size, output, &status))?;
        let analysis = analysis::analyze(&text).unwrap();
        let diagram = report::data::build(&analysis).diagram;
        assert_eq!(serde_json::to_value(diagram.status).unwrap(), status);
        let world = benchmark::prepare(&analysis, &options).unwrap();
        let document = benchmark::layout(&world).unwrap();
        let bytes = benchmark::export(&world, &document, &analysis, &options).unwrap();
        typst::comemo::evict(0);
        assert!(
            bytes == pdf.cast::<PyBytes>()?.as_bytes(),
            "phase PDF differs from wheel"
        );
        return Ok(());
    }
    let render = helpers.getattr("render")?;
    sample(
        group,
        "public",
        || (),
        |()| render.call1((&result,)).unwrap(),
    );
    drop(result);
    let analysis = analysis::analyze(&text).unwrap();
    let prepare = || benchmark::prepare(&analysis, &options).unwrap();
    phase(group, "prepare", || (), |()| prepare());
    // ReportWorld caches parsed sources independently of Typst's global cache.
    phase(group, "layout", prepare, |world| {
        benchmark::layout(world).unwrap()
    });
    phase(
        group,
        "export",
        || {
            let world = prepare();
            let document = benchmark::layout(&world).unwrap();
            (world, document)
        },
        |(world, document)| benchmark::export(world, document, &analysis, &options).unwrap(),
    );
    Ok(())
}

// A fresh cache for every iteration, without charging eviction or disposal to the phase.
#[cfg(feature = "bench-report")]
fn phase<I, O>(
    group: &mut Group<'_>,
    name: &str,
    setup: impl Fn() -> I,
    operation: impl Fn(&I) -> O,
) {
    group.bench_function(name, |bencher| {
        bencher.iter_custom(|iterations| {
            let mut elapsed = Duration::ZERO;
            for _ in 0..iterations {
                let input = setup();
                let start = Instant::now();
                let value = operation(&input);
                elapsed += start.elapsed();
                drop(std::hint::black_box(value));
                typst::comemo::evict(0);
            }
            elapsed
        });
    });
}

/// Run only the core, without Criterion and Python, for `just flamegraph`.
fn profile(case: &str, input: &str, iterations: usize) {
    let text = std::fs::read_to_string(input).unwrap();
    if case == "analyze" {
        for _ in 0..iterations {
            std::hint::black_box(analysis::analyze(&text).unwrap());
        }
        return;
    }
    let analysis = analysis::analyze(&text).unwrap();
    let options = _core::report::Options {
        template_dir: None,
        font_paths: vec![],
        creation_date: (2026, 12, 21),
        language: "en".into(),
        pdf_ua: true,
        diagram_risk_colors: false,
    };
    for _ in 0..iterations {
        std::hint::black_box(_core::report::generate(&analysis, &options).unwrap());
    }
}

fn main() -> PyResult<()> {
    // Cargo invokes harness-free targets with no arguments or with --bench.
    let args: Vec<_> = env::args().skip(1).collect();
    if let [mode, case, input, iterations] = args.as_slice()
        && mode == "profile"
    {
        profile(case, input, iterations.parse().unwrap());
        return Ok(());
    }
    let [size, mode, output, packages] = args.as_slice() else {
        eprintln!("run with just bench");
        return Ok(());
    };
    let Ok(size) = size.parse::<usize>() else {
        eprintln!("run with just bench");
        return Ok(());
    };
    let threads = rayon::current_num_threads();
    assert_eq!(threads.to_string(), env::var("RAYON_NUM_THREADS").unwrap());
    Python::initialize();
    Python::attach(|py| {
        let paths: Vec<String> = serde_json::from_str(&env::var("BENCH_PATHS").unwrap()).unwrap();
        py.import("sys")?.setattr("path", paths)?;
        let helpers = py.import("measure")?;
        let mut criterion = Criterion::default()
            .without_plots()
            .output_directory(Path::new(output));
        let report = matches!(mode.as_str(), "inspect" | "report");
        let prefix = if report { "report-" } else { "" };
        let mut group = criterion.benchmark_group(format!("{prefix}{size}-{threads}"));
        group
            .sample_size(10)
            .sampling_mode(SamplingMode::Flat)
            .warm_up_time(Duration::from_secs(1));
        if report {
            #[cfg(feature = "bench-report")]
            return reports(
                &mut group,
                &helpers,
                size,
                output,
                packages,
                mode == "inspect",
            );
            #[cfg(not(feature = "bench-report"))]
            panic!("report measurements require --features bench-report");
        }
        let (case, text, threats, lints): (Bound<'_, PyAny>, String, String, String) = helpers
            .call_method1("prepare", (size, output, packages))?
            .extract()?;
        let model = (mode != "public").then(|| diagnostics(&text, &threats, &lints));
        python(&mut group, &case, &helpers, mode == "full");
        if let Some(model) = model {
            core(&mut group, &text, &model, mode == "full");
        }
        Ok(())
    })
}
