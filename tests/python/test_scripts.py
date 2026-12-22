"""The checks of the build scripts in `scripts/` (SBOM merge, notices, wheel
tests)."""

from __future__ import annotations

import copy
import errno
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import venv
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

import threatweaver

SCRIPTS = Path(__file__).resolve().parent.parent.parent / "scripts"


def load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


merge_sbom = load("merge_sbom")
notices = load("notices")
test_wheel = load("test_wheel")


# -- merge_sbom: the versions inside the diagraph module -----------------------


def components() -> list[dict[str, Any]]:
    return json.loads(merge_sbom.COMPONENTS.read_text(encoding="utf-8"))["components"]


def inside_diagraph(listed: list[dict[str, Any]], name: str) -> dict[str, Any]:
    diagraph = next(item for item in listed if item["name"] == "diagraph")
    return next(item for item in diagraph["components"] if item["name"] == name)


def test_the_listed_components_match_the_repository() -> None:
    assert merge_sbom.problems_of(components()) == []


@pytest.mark.parametrize("name", ["graphviz", "expat", "emscripten"])
def test_a_version_inside_diagraph_must_be_in_its_source_file(name: str) -> None:
    listed = copy.deepcopy(components())
    inside_diagraph(listed, name)["version"] = "99.0.0"
    assert f"{name} 99.0.0 isn't in SOURCE.md" in merge_sbom.problems_of(listed)


def test_a_version_that_is_only_a_prefix_of_the_recorded_one_is_reported() -> None:
    listed = copy.deepcopy(components())
    inside_diagraph(listed, "expat")["version"] = "2.7"
    assert "expat 2.7 isn't in SOURCE.md" in merge_sbom.problems_of(listed)


@pytest.mark.parametrize(
    ("text", "version", "expected"),
    [
        ("uses expat 2.7.5 (MIT)", "2.7.5", True),
        ("downloads expat 2.7.5.", "2.7.5", True),  # the end of a sentence
        ("expat 2.7.5, MIT", "2.7.5", True),
        ("expat 2.7.5", "2.7", False),  # a prefix
        ("expat 2.7.55", "2.7.5", False),
        ("expat 2.7.5.1", "2.7.5", False),
        ("expat 2.7.5-rc1", "2.7.5", False),  # a suffix
        ("libexpat 2.7.5", "2.7.5", False),  # another name
    ],
)
def test_a_version_is_mentioned_as_a_whole(
    text: str, version: str, expected: bool
) -> None:
    assert merge_sbom.mentions(text, "expat", version) is expected


@pytest.mark.parametrize(
    ("field", "value", "ok"),
    [
        ("purl", "pkg:generic/expat@2.7.5", True),
        ("purl", "pkg:generic/expat@2.7.5?download_url=https://example.org/a", True),
        ("purl", "pkg:generic/expat@2.7.5#src/lib.rs", True),
        # The @ of a qualifier is not the version.
        ("purl", "pkg:generic/expat@2.7.4?vcs_url=git+https://x.org/e@2.7.5", False),
        ("purl", "pkg:generic/expat?vcs_url=git+https://x.org/e@2.7.5", False),
        ("purl", "pkg:generic/expat@2.7.5-rc1", False),
        ("purl", "pkg:generic/expat@2.7.55", False),
        ("bom-ref", "pkg:generic/expat@2.7.5.1", False),
        ("cpe", "cpe:2.3:a:libexpat_project:libexpat:2.7.5:*:*:*:*:*:*:*", True),
        # The version sits in another field, not in the version field.
        ("cpe", "cpe:2.3:a:libexpat_project:libexpat:2.7.4:2.7.5:*:*:*:*:*:*", False),
        ("cpe", "cpe:2.3:a:libexpat_project:libexpat:2.7.5-rc1:*:*:*:*:*:*:*", False),
        ("cpe", "not a cpe: 2.7.5:", False),
    ],
)
def test_the_identifiers_have_exactly_the_version(
    field: str, value: str, ok: bool
) -> None:
    listed = copy.deepcopy(components())
    expat = inside_diagraph(listed, "expat")
    expat["bom-ref"] = expat["purl"] = "pkg:generic/expat@2.7.5"
    expat[field] = value
    problems = merge_sbom.identifier_problems(expat)
    assert (problems == []) is ok, problems


@pytest.mark.parametrize("field", ["bom-ref", "purl", "cpe"])
def test_the_version_must_be_the_same_in_every_identifier(field: str) -> None:
    # Dependency-Track matches on the purl and the CPE: a half-updated entry
    # would be matched against the wrong version.
    listed = copy.deepcopy(components())
    expat = inside_diagraph(listed, "expat")
    expat[field] = expat[field].replace("2.7.5", "2.7.4")
    assert f"expat: {field} doesn't have the version 2.7.5" in merge_sbom.problems_of(
        listed
    )


def test_the_version_of_a_font_must_be_in_its_purl() -> None:
    listed = copy.deepcopy(components())
    font = next(item for item in listed if item["name"] == "Source Sans 3")
    font["purl"] = font["purl"].replace("3.052", "3.051")
    assert "Source Sans 3: purl doesn't have the version 3.052" in (
        merge_sbom.problems_of(listed)
    )


# -- notices: crates without a license file -----------------------------------


def crate(
    directory: Path, name: str, version: str, license_expression: str
) -> dict[str, Any]:
    crate_directory = directory / f"{name}-{version}"
    crate_directory.mkdir()
    (crate_directory / "Cargo.toml").write_text("", encoding="utf-8")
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
        "MIT", encoding="utf-8"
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
    assert "warning: 1 crate ships no license file and wasn't reviewed:" in output.err
    assert "  unreviewed 2.3.4\n" in output.err


def test_the_warning_has_the_plural_for_several_crates(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setattr(notices, "crates_without_license_file", lambda: ["a 1", "b 2"])
    notices.report_missing_files()
    output = capsys.readouterr()
    assert "warning: 2 crates ship no license file and weren't reviewed:" in output.err
    assert "::warning " in output.out and "2 crates ship no license file" in output.out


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


# -- test_wheel: the package under test comes from the test environment --------


def test_a_package_from_outside_the_test_environment_is_refused(
    tmp_path: Path,
) -> None:
    # The interpreter running these tests imports threatweaver from somewhere
    # else than an empty directory, so the check must refuse it.
    python = Path(sys.executable)
    with pytest.raises(SystemExit, match="not from the test environment"):
        test_wheel.imported_from(python, tmp_path)
    location = Path(threatweaver.__file__).resolve()
    assert test_wheel.imported_from(python, location.parent.parent) == location


def test_the_interpreter_of_a_virtual_environment(tmp_path: Path) -> None:
    # The interpreter of a real environment, on the platform the tests run on
    # (Windows has `Scripts/python.exe`, the others `bin/python`).
    venv.create(tmp_path / "venv", with_pip=False)
    python = test_wheel.environment_python(tmp_path / "venv")
    assert python.is_file()


def test_the_tests_see_nothing_of_the_callers_python_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A PYTHONPATH that holds the source tree would import it instead of the
    # wheel, and the tests would pass for the wrong code.
    monkeypatch.setenv("PYTHONPATH", str(SCRIPTS.parent / "python"))
    environment = test_wheel.test_environment()
    assert "PYTHONPATH" not in environment
    assert environment["PYTHONDONTWRITEBYTECODE"] == "1"
    # The caller's own environment stays as it is.
    assert "PYTHONPATH" in os.environ


class Commands:
    """Records the commands `test_wheel.main` runs instead of running them."""

    def __init__(self, tmp_path: Path, fail_with: int | None = None) -> None:
        self.recorded: list[tuple[list[str], Path | None]] = []
        self.work = tmp_path / "work"
        self.fail_with = fail_with

    def run(
        self,
        command: list[str | Path],
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
    ) -> None:
        self.recorded.append(([str(part) for part in command], cwd))
        if self.fail_with is not None and "pytest" in command:
            raise subprocess.CalledProcessError(self.fail_with, command)

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def make_directory(prefix: str) -> str:
            self.work.mkdir()
            return str(self.work)

        def imported_from(python: Path, environment: Path) -> Path:
            return environment

        monkeypatch.setattr(test_wheel, "run", self.run)
        monkeypatch.setattr(tempfile, "mkdtemp", make_directory)
        monkeypatch.setattr(test_wheel, "imported_from", imported_from)


def wheel_and_requirements(tmp_path: Path) -> list[str]:
    wheel = tmp_path / "threatweaverlib-0.1.0-cp312-abi3-win_amd64.whl"
    wheel.write_bytes(b"")
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("", encoding="utf-8")
    return [str(wheel), "--requirements", str(requirements)]


def test_the_wheel_is_installed_without_dependencies_and_tested_from_the_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commands = Commands(tmp_path)
    commands.install(monkeypatch)
    arguments = wheel_and_requirements(tmp_path)
    assert test_wheel.main(arguments) == 0
    (_venv, _), (hashed, _), (wheel, _), (pytest_run, cwd) = commands.recorded
    # The test dependencies come from the lock file, with their hashes; the
    # wheel must not pull in anything else.
    assert hashed[-3:] == ["--require-hashes", "-r", arguments[2]]
    assert wheel[-2:] == ["--no-deps", arguments[0]]
    assert pytest_run[1:3] == ["-m", "pytest"]
    assert cwd == test_wheel.ROOT
    assert not commands.work.exists()


def test_a_failing_test_run_is_the_exit_code_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commands = Commands(tmp_path, fail_with=3)
    commands.install(monkeypatch)
    assert test_wheel.main(wheel_and_requirements(tmp_path)) == 3
    assert not commands.work.exists()


def test_a_missing_wheel_is_refused_before_anything_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commands = Commands(tmp_path)
    commands.install(monkeypatch)
    arguments = wheel_and_requirements(tmp_path)
    arguments[0] = str(tmp_path / "missing.whl")
    with pytest.raises(SystemExit, match="no such wheel"):
        test_wheel.main(arguments)
    assert commands.recorded == []


def test_a_glob_that_matches_two_wheels_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commands = Commands(tmp_path)
    commands.install(monkeypatch)
    arguments = wheel_and_requirements(tmp_path)
    second = tmp_path / "threatweaverlib-0.1.0-cp312-abi3-win_arm64.whl"
    second.write_bytes(b"")
    with pytest.raises(SystemExit):
        test_wheel.main([arguments[0], str(second), *arguments[1:]])
    assert commands.recorded == []


def test_only_the_arguments_after_a_double_dash_go_to_pytest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commands = Commands(tmp_path)
    commands.install(monkeypatch)
    arguments = [*wheel_and_requirements(tmp_path), "--", "-k", "report"]
    assert test_wheel.main(arguments) == 0
    pytest_run, _cwd = commands.recorded[-1]
    assert pytest_run[-2:] == ["-k", "report"]
    assert "--" not in pytest_run


# -- test_wheel --offline: SR-DIST-04 and scenario O1 -------------------------


def use_routes(
    monkeypatch: pytest.MonkeyPatch,
    *reachable: socket.AddressFamily,
    error: int = errno.ENETUNREACH,
) -> None:
    """Let the probes of the `reachable` families find a route, and the others
    fail with the error number `error`. No real socket is opened, so the tests
    don't depend on the IPv6 support of the machine."""

    class Socket:
        def __init__(self, family: socket.AddressFamily, kind: int) -> None:
            self.family = family

        def __enter__(self) -> Socket:
            return self

        def __exit__(self, *exception: object) -> None:
            pass

        def connect(self, address: tuple[str, int]) -> None:
            if self.family not in reachable:
                raise OSError(error, os.strerror(error))

    monkeypatch.setattr(socket, "socket", Socket)


def use_tools(monkeypatch: pytest.MonkeyPatch, *tools: str) -> None:
    def which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in tools else None

    monkeypatch.setattr(shutil, "which", which)


def test_offline_installs_only_from_the_directory_and_checks_the_hashes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commands = Commands(tmp_path)
    commands.install(monkeypatch)
    use_routes(monkeypatch)
    use_tools(monkeypatch)
    arguments = [*wheel_and_requirements(tmp_path), "--offline", str(tmp_path)]
    assert test_wheel.main(arguments) == 0
    _venv, (hashed, _), (wheel, _), _pytest = commands.recorded
    for install in (hashed, wheel):
        assert "--no-index" in install
        assert install[install.index("--find-links") + 1] == str(tmp_path)
    assert "--require-hashes" in hashed


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6])
def test_offline_is_refused_with_a_network(
    family: socket.AddressFamily, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A route of one family is enough.
    commands = Commands(tmp_path)
    commands.install(monkeypatch)
    use_routes(monkeypatch, family)
    use_tools(monkeypatch)
    with pytest.raises(SystemExit, match="the network is reachable"):
        test_wheel.main([*wheel_and_requirements(tmp_path), "--offline", str(tmp_path)])
    assert commands.recorded == []


def test_an_unexpected_error_is_no_proof_that_the_network_is_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    use_routes(monkeypatch, error=errno.EACCES)
    with pytest.raises(PermissionError):
        test_wheel.has_network()


@pytest.mark.parametrize("tool", ["cargo", "rustc", "dot", "tex"])
def test_offline_is_refused_next_to_a_tool_users_dont_need(
    tool: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commands = Commands(tmp_path)
    commands.install(monkeypatch)
    use_routes(monkeypatch)
    use_tools(monkeypatch, tool)
    with pytest.raises(SystemExit, match=f"found /usr/bin/{tool}"):
        test_wheel.main([*wheel_and_requirements(tmp_path), "--offline", str(tmp_path)])
    assert commands.recorded == []
