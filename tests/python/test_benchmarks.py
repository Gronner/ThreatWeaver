"""Correctness checks, never timings or builds."""

from pathlib import Path

import pytest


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
    import json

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
    import sys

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
    assert run.processes("all", 8) == analysis + scaling[:3] + scaling[4:]
    assert run.processes("analyze", 1) == [(200, 1, "full")]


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
    (before / "counts-200.json").write_text('{"rules": 499}')
    (current / "counts-200.json").write_text('{"rules": 500}')
    with pytest.raises(ValueError, match="workload"):
        run.check_workloads(current, before)
