"""The checks of the build scripts in `scripts/` (SBOM merge, notices)."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent.parent / "scripts"


def load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


merge_sbom = load("merge_sbom")
notices = load("notices")


# -- merge_sbom: the versions inside the diagraph module -----------------------


def components() -> list[dict[str, Any]]:
    return json.loads(merge_sbom.COMPONENTS.read_text())["components"]


def inside_diagraph(listed: list[dict[str, Any]], name: str) -> dict[str, Any]:
    diagraph = next(item for item in listed if item["name"] == "diagraph")
    return next(item for item in diagraph["components"] if item["name"] == name)


def test_the_listed_components_match_the_repository() -> None:
    assert merge_sbom.problems_of(components()) == []


@pytest.mark.parametrize("name", ["graphviz", "expat", "emscripten"])
def test_a_version_inside_diagraph_must_be_in_its_source_file(name: str) -> None:
    listed = copy.deepcopy(components())
    inside_diagraph(listed, name)["version"] = "99.0.0"
    assert merge_sbom.problems_of(listed) == [f"{name} 99.0.0 isn't in SOURCE.md"]


@pytest.mark.xfail(
    strict=True,
    reason="substring match: 'expat 2.7' is found in 'expat 2.7.5' of SOURCE.md",
)
def test_a_version_that_is_only_a_prefix_of_the_recorded_one_is_reported() -> None:
    listed = copy.deepcopy(components())
    inside_diagraph(listed, "expat")["version"] = "2.7"
    assert merge_sbom.problems_of(listed) == ["expat 2.7 isn't in SOURCE.md"]


# -- notices: crates without a license file -----------------------------------


def crate(
    directory: Path, name: str, version: str, license_expression: str
) -> dict[str, Any]:
    crate_directory = directory / f"{name}-{version}"
    crate_directory.mkdir()
    (crate_directory / "Cargo.toml").write_text("")
    return {
        "package": {
            "name": name,
            "version": version,
            "license": license_expression,
            "manifest_path": str(crate_directory / "Cargo.toml"),
        }
    }


@pytest.fixture
def crates(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """cargo-about lists five crates, only one of them unreviewed and without
    a license file."""
    with_file = crate(tmp_path, "with-file", "1.0.0", "MIT")
    (Path(with_file["package"]["manifest_path"]).parent / "LICENSE-MIT").write_text(
        "MIT"
    )
    listed = [
        crate(tmp_path, "typst", "99.0.0", "Apache-2.0"),  # reviewed, any version
        crate(tmp_path, "wasmi_core", "0.1.0", "MIT OR Apache-2.0"),  # reviewed
        crate(tmp_path, "unreviewed", "2.3.4", "MIT"),
        crate(tmp_path, "free", "1.0.0", "0BSD OR MIT"),  # needs no attribution
        with_file,
    ]
    output = json.dumps({"crates": listed})

    def run(command: list[str]) -> str:
        return output

    monkeypatch.setattr(notices, "run", run)


def test_reviewed_crates_are_matched_by_name_whatever_the_version(
    crates: None,
) -> None:
    assert notices.crates_without_license_file() == ["unreviewed 2.3.4"]


def test_outside_github_actions_the_warning_is_on_stderr_only(
    crates: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    notices.report_missing_files()  # never exits
    output = capsys.readouterr()
    assert output.out == ""
    assert "warning: 1 crates ship no license file" in output.err
    assert "  unreviewed 2.3.4\n" in output.err


def test_in_github_actions_the_warning_is_also_an_annotation(
    crates: None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    notices.report_missing_files()
    output = capsys.readouterr()
    lines = output.out.splitlines()
    assert len(lines) == 1
    assert lines[0].startswith(
        "::warning file=scripts/notices.py,title=Crates without a license file::"
    )
    assert lines[0].endswith(": unreviewed 2.3.4")
    assert "  unreviewed 2.3.4\n" in output.err


def test_without_unreviewed_crates_nothing_is_printed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setattr(notices, "crates_without_license_file", list)
    notices.report_missing_files()
    assert capsys.readouterr() == ("", "")
