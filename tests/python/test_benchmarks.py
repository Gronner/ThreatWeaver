"""Correctness checks, never timings or builds."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize("args", [[], ["--bench"]])
def test_plain_cargo(args: list[str]) -> None:
    executable = os.getenv("THREATWEAVER_BENCH_EXE")
    if not executable:
        pytest.skip("requires a separately built analysis executable")
    result = subprocess.run([executable, *args], text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    assert "run with just bench" in result.stderr


def test_profile_input(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import measure
    import profile_input

    output = tmp_path / "ir.json"
    monkeypatch.setattr(sys, "argv", ["profile_input.py", "report-small", str(output)])
    profile_input.main()
    assert output.read_text(encoding="utf-8") == measure.Case(25, report=True).encode()


def test_retry_after_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import run

    def fail_build(root: Path) -> None:
        raise RuntimeError("build failed")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["run.py", "--save-baseline", "before"])
    monkeypatch.setattr(run, "metadata", lambda: {"profile": "release"})
    monkeypatch.setattr(run, "build", fail_build)
    with pytest.raises(RuntimeError, match="build failed"):
        run.main()
    root = tmp_path / "target/benchmarks"
    saved = run.directory(root, "before")
    with pytest.raises(FileExistsError):
        run.main()
    assert saved.is_dir()


@pytest.mark.parametrize(("count", "estimate"), [(9, 3), (10, 4), (10, 3)])
def test_summary(tmp_path: Path, count: int, estimate: int) -> None:
    import run

    directory = tmp_path / "200-8/public/new"
    directory.mkdir(parents=True)
    sample = {"times": [6] * count, "iters": [2] * count}
    (directory / "sample.json").write_text(json.dumps(sample), encoding="utf-8")
    estimates = {"median": {"point_estimate": estimate}}
    (directory / "estimates.json").write_text(json.dumps(estimates), encoding="utf-8")
    medians = tmp_path / "medians.json"
    if (count, estimate) == (10, 3):
        run.summarize(tmp_path, {})
        assert json.loads(medians.read_text(encoding="utf-8")) == {"200-8/public": 3}
    else:
        with pytest.raises(ValueError, match="invalid samples for 200-8/public"):
            run.summarize(tmp_path, {})
        assert not medians.exists()


def test_per_iteration() -> None:
    import run

    assert run.statistics([60, 9, 14, 8], [3, 3, 2, 2]) == (5.5, 3, 4)
    with pytest.raises(ValueError):
        run.statistics([1, 2], [1])


def test_counts() -> None:
    import measure

    case = measure.Case(2)
    result = case.public()
    expected = (8, 12, 20, 500, 3200, 18, 5, 13)
    case.verify(result, expected)
    for index in range(len(expected)):
        changed: list[int] = list(expected)
        changed[index] += 1
        with pytest.raises(ValueError, match="counts"):
            case.verify(result, tuple(changed))


@pytest.mark.parametrize("view", ["lints", "threats"])
def test_uncached(view: str) -> None:
    import measure

    case = measure.Case(1)
    first = case.prepare(view)
    second = case.prepare(view)
    assert first is not second
    assert vars(first)["_" + view] is None
    assert (vars(first)["_lints"] is None) == (view == "lints")
    value = getattr(first, view)
    measure.cached(first, view, value)
    with pytest.raises(ValueError, match="cached"):
        measure.cached(second, view, value)


def test_operations() -> None:
    import measure

    case = measure.Case(1)
    ir, scales = case.lower()
    assert scales and json.loads(case.encode()) == ir
    assert case.construct() is not case.inputs
    result, inputs, threats, findings = case.consume()
    assert inputs[0] is not case.inputs[0]
    assert threats is result.threats and findings is result.lints
    assert len(result.threats) == 9


@pytest.mark.parametrize("wrong", ["threatweaver", "threatweaver._core"])
def test_wrong_import(
    tmp_path: Path, wrong: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    import measure

    import threatweaver

    packages = Path(threatweaver.__file__).resolve().parents[1]
    measure.check_paths(packages)
    monkeypatch.setattr(sys.modules[wrong], "__file__", str(tmp_path / "other"))
    with pytest.raises(RuntimeError, match=wrong):
        measure.check_paths(packages)


def test_thread_comparison(tmp_path: Path) -> None:
    import measure

    measure.compare(tmp_path, 200, "ids", "findings")
    measure.compare(tmp_path, 200, "ids", "findings")
    for threats, findings in [("other", "findings"), ("ids", "other")]:
        with pytest.raises(ValueError, match="threads"):
            measure.compare(tmp_path, 200, threats, findings)


def test_processes() -> None:
    import run

    scaling = [(size, 8, "public") for size in (25, 50, 100, 200, 400)]
    analysis = [(200, 1, "pair"), (200, 8, "full")]
    assert run.processes("analyze", 8) == analysis
    assert run.processes("scaling", 8) == scaling
    reports = [(size, 8, mode) for size in (25, 500) for mode in ("inspect", "report")]
    assert run.processes("report", 8) == reports
    assert run.processes("all", 8) == analysis + scaling[:3] + scaling[4:] + reports
    assert run.processes("analyze", 1) == [(200, 1, "full")]


def test_report_reconstruction() -> None:
    import measure

    from threatweaver._lower import lower

    case = measure.Case(1, report=True)
    assert lower(*case.construct()) == case.ir


def test_report_above_node_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import measure

    monkeypatch.setitem(measure.REPORT_ROWS, 26, (104, 156, 260, 3, 234, 104, 26, 78))
    packages = Path(str(sys.modules["threatweaver"].__file__)).resolve().parents[1]
    _, _, status = measure.prepare_report(26, str(tmp_path), str(packages))
    assert status == "too_large"


def test_diagram_limits() -> None:
    import measure

    assert measure.diagram_status(100, 200) == "drawn"
    assert measure.diagram_status(101, 200) == "too_large"
    assert measure.diagram_status(100, 201) == "too_large"


def test_report_case() -> None:
    import measure

    case = measure.Case(1, report=True)
    result = case.public()
    case.verify(result, (4, 6, 10, 3, 9, 4, 1, 3))
    pdf = measure.render(result)
    assert measure.inspect_pdf(pdf, 1, "drawn") > 0
    with pytest.raises(ValueError, match="omission"):
        measure.inspect_pdf(pdf, 1, "too_large")
    with pytest.raises(ValueError, match="last service"):
        measure.inspect_pdf(pdf, 2, "drawn")


def test_drawn_diagram_content() -> None:
    import measure

    labels = ("Client0", "Worker", "Readorder")
    legend = "Boxesareexternalentities"
    text = "Systemoverview" + "".join(labels) + legend + "logging@service-0/gateway"
    measure.check_content(text, 1, "drawn")
    for missing in (*labels, legend):
        with pytest.raises(ValueError, match="diagram"):
            measure.check_content(text.replace(missing, ""), 1, "drawn")
    with pytest.raises(ValueError, match="diagram"):
        measure.check_content(text + "Thediagramisleftout.", 1, "drawn")


def test_large_report_content() -> None:
    import measure

    overview = "SystemoverviewThediagramisleftout.Themodelhas2000elementsand3000flows"
    text = overview + "logging@service-499/gateway"
    measure.check_content(text, 500, "too_large")
    with pytest.raises(ValueError, match="omission"):
        measure.check_content(text + "Boxesareexternalentities", 500, "too_large")
    for wrong in (text.replace("3000", "2999"), text.replace("2000", "1999")):
        with pytest.raises(ValueError, match="omission"):
            measure.check_content(wrong, 500, "too_large")
    with pytest.raises(ValueError, match="diagram"):
        measure.check_content(text, 500, "drawn")
    with pytest.raises(ValueError, match="last service"):
        measure.check_content(overview, 500, "too_large")


def test_report_metadata(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import measure

    monkeypatch.setitem(measure.REPORT_ROWS, 1, (4, 6, 10, 3, 9, 4, 1, 3))
    packages = Path(str(sys.modules["threatweaver"].__file__)).resolve().parents[1]
    result, text, status = measure.prepare_report(1, str(tmp_path), str(packages))
    assert status == "drawn" and len(json.loads(text)["rules"]) == 3
    pdf = measure.inspect_report(result, 1, str(tmp_path), status)
    metrics = json.loads((tmp_path / "report-1.json").read_text(encoding="utf-8"))
    assert metrics["bytes"] == len(pdf) and metrics["pages"] > 0
    if sys.platform == "linux":
        assert metrics["peak_rss_kib"] > 0
    assert (tmp_path / "counts-report-1.json").is_file()
    assert not (tmp_path / "counts-1.json").exists()


def test_baseline(tmp_path: Path) -> None:
    import run

    saved = run.directory(tmp_path, "before")
    with pytest.raises(FileExistsError):
        run.directory(tmp_path, "before")
    with pytest.raises(ValueError):
        run.directory(tmp_path, "../escape")
    assert run.directory(tmp_path, None) != saved
    assert run.change("200-8/public", 12, {"200-8/public": 8}) == 50
    assert run.change("200-1/public", 12, {"200-8/public": 8}) is None


def test_changed_workload(tmp_path: Path) -> None:
    import run

    before = run.directory(tmp_path, "before")
    current = run.directory(tmp_path, None)
    (before / "counts-200.json").write_text('{"rules": 499}', encoding="utf-8")
    (current / "counts-200.json").write_text('{"rules": 500}', encoding="utf-8")
    with pytest.raises(ValueError, match="workload"):
        run.check_workloads(current, before)
