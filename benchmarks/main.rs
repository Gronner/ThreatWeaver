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

fn main() -> PyResult<()> {
    // Cargo invokes harness-free targets with no arguments or with --bench.
    let args: Vec<_> = env::args().skip(1).collect();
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
        let (case, text, threats, lints): (Bound<'_, PyAny>, String, String, String) = helpers
            .call_method1("prepare", (size, output, packages))?
            .extract()?;
        let model = (mode != "public").then(|| diagnostics(&text, &threats, &lints));
        let mut criterion = Criterion::default()
            .without_plots()
            .output_directory(Path::new(output));
        let mut group = criterion.benchmark_group(format!("{size}-{threads}"));
        group
            .sample_size(10)
            .sampling_mode(SamplingMode::Flat)
            .warm_up_time(Duration::from_secs(1));
        python(&mut group, &case, &helpers, mode == "full");
        if let Some(model) = model {
            core(&mut group, &text, &model, mode == "full");
        }
        Ok(())
    })
}
