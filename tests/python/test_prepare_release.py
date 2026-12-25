"""Preparing a release (`scripts/prepare_release.py`, `just prepare-release`)."""

from __future__ import annotations

import re
import shutil
import subprocess
import tomllib
from collections.abc import Sequence
from pathlib import Path

import pytest

from helpers import ROOT, load_script

check_dist = load_script("check_dist")
prepare_release = load_script("prepare_release")

CARGO_TOML = """\
[package]
name = "threatweaver-core"
version = "0.1.0-rc.1"
edition = "2024"

[dependencies]
pyo3 = { version = "0.28", features = ["abi3-py312"] }

[dev-dependencies.serde]
version = "1"
"""

CHANGELOG = """\
# Changelog

## [{version}](https://example.org/{version}) - 2026-12-20

### Features

- something
"""


class Commands:
    """Records the commands instead of running them, and plays git-cliff and
    cargo on the files."""

    def __init__(self, changelog_version: str | None = None) -> None:
        self.recorded: list[list[str]] = []
        self.changelog_version = changelog_version

    def __call__(self, command: Sequence[str], cwd: Path) -> None:
        self.recorded.append(list(command))
        if list(command[:2]) == ["just", "changelog"]:
            version = self.changelog_version or command[2]
            (cwd / "CHANGELOG.md").write_text(
                CHANGELOG.format(version=version), encoding="utf-8"
            )


def on_main(root: Path, revision: str) -> str:
    return "1dc0ac5b5f615729c97fcc6510a220df038fa848"


def repository(tmp_path: Path) -> Path:
    (tmp_path / "Cargo.toml").write_text(CARGO_TOML, encoding="utf-8")
    (tmp_path / "CHANGELOG.md").write_text(
        CHANGELOG.format(version="0.1.0-rc.1"), encoding="utf-8"
    )
    return tmp_path


@pytest.mark.parametrize(
    ("older", "newer"),
    [
        ("0.1.0-alpha.1", "0.1.0-alpha.2"),
        ("0.1.0-alpha.9", "0.1.0-beta.1"),
        ("0.1.0-beta.2", "0.1.0-rc.1"),
        ("0.1.0-rc.9", "0.1.0-rc.10"),
        ("0.1.0-rc.2", "0.1.0"),
        ("0.1.0", "0.1.1-alpha.1"),
        ("0.9.0", "0.10.0"),
        ("0.10.3", "1.0.0"),
    ],
)
def test_versions_are_ordered_the_semver_way(older: str, newer: str) -> None:
    assert prepare_release.sort_key(older) < prepare_release.sort_key(newer)
    assert prepare_release.problems_of(newer, older) == []
    assert prepare_release.problems_of(older, newer) == [
        f"{older} is not newer than the version in Cargo.toml ({newer})"
    ]


def test_the_same_version_is_not_newer() -> None:
    assert prepare_release.problems_of("0.1.0", "0.1.0") == [
        "0.1.0 is not newer than the version in Cargo.toml (0.1.0)"
    ]


@pytest.mark.parametrize(
    "version", ["v0.1.0", "0.1", "0.1.0-rc1", "0.1.0rc1", "0.1.0-dev.1", "0.1.0 "]
)
def test_a_version_that_is_not_a_release_tag_is_refused(version: str) -> None:
    assert prepare_release.problems_of(version, "0.0.0") == [
        f"'{version}' is not a release version "
        "(X.Y.Z or X.Y.Z-alpha.N, -beta.N, -rc.N, without a 'v')"
    ]


def test_only_the_version_of_the_package_changes() -> None:
    changed = prepare_release.with_version(CARGO_TOML, "0.1.0")
    assert changed == CARGO_TOML.replace('version = "0.1.0-rc.1"', 'version = "0.1.0"')


def test_the_version_of_the_real_cargo_toml_is_set() -> None:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    changed = prepare_release.with_version(text, "99.0.0")
    old_lines, new_lines = text.splitlines(), changed.splitlines()
    differences = [
        (old, new) for old, new in zip(old_lines, new_lines, strict=True) if old != new
    ]
    assert len(differences) == 1
    assert differences[0][1] == 'version = "99.0.0"'


def test_a_cargo_toml_without_a_package_version_is_refused() -> None:
    with pytest.raises(ValueError, match="0 version lines"):
        prepare_release.with_version(
            '[package]\nname = "x"\n\n[dependencies]\n', "1.0.0"
        )


def test_a_release_is_prepared(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = repository(tmp_path)
    commands = Commands()
    assert prepare_release.main(["0.1.0"], root, commands, on_main) == 0
    assert commands.recorded == [
        ["just", "changelog", "0.1.0"],
        ["cargo", "update", "-p", "threatweaver-core", "--offline"],
    ]
    assert 'version = "0.1.0"\n' in (root / "Cargo.toml").read_text(encoding="utf-8")
    output = capsys.readouterr().out
    assert "Commit as 'chore(release): 0.1.0'" in output
    # The page of a version on PyPI can't be changed.
    assert "README" in output.split("Commit as", 1)[0]
    # Both are required before the tag (ADR-0026, ADR-0031).
    before_the_tag = output.split("jj tag set", 1)[0]
    assert "run release.yaml on main" in before_the_tag
    assert "just bench analyze" in before_the_tag
    assert "ptional" not in output
    assert "jj tag set 0.1.0 -r main && jj git push --tag 0.1.0" in output


def test_a_refused_version_writes_and_runs_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = repository(tmp_path)
    commands = Commands()
    assert prepare_release.main(["0.1.0-rc.1"], root, commands, on_main) == 1
    assert commands.recorded == []
    assert (root / "Cargo.toml").read_text(encoding="utf-8") == CARGO_TOML
    assert "is not newer" in capsys.readouterr().err


def test_without_a_changelog_section_the_version_is_left_alone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = repository(tmp_path)
    # git-cliff leaves out a release without commits it lists.
    commands = Commands(changelog_version="0.1.0-rc.1")
    assert prepare_release.main(["0.1.0"], root, commands, on_main) == 1
    assert commands.recorded == [["just", "changelog", "0.1.0"]]
    assert (root / "Cargo.toml").read_text(encoding="utf-8") == CARGO_TOML
    assert (root / "CHANGELOG.md").read_text(encoding="utf-8") == CHANGELOG.format(
        version="0.1.0-rc.1"
    )
    assert "CHANGELOG.md has no section for 0.1.0" in capsys.readouterr().err


def test_a_failing_command_is_the_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = repository(tmp_path)

    def fail(command: Sequence[str], cwd: Path) -> None:
        raise subprocess.CalledProcessError(3, list(command))

    assert prepare_release.main(["0.1.0"], root, fail, on_main) == 3
    assert (root / "Cargo.toml").read_text(encoding="utf-8") == CARGO_TOML
    assert "error: just changelog 0.1.0 failed" in capsys.readouterr().err


def test_a_failing_cargo_leaves_the_files_as_they_were(tmp_path: Path) -> None:
    # Otherwise the next try finds the new version in Cargo.toml and refuses it
    # as not newer. Cargo fails e.g. if its offline cache is empty.
    root = repository(tmp_path)
    before = {path.name: path.read_bytes() for path in root.iterdir()}
    commands = Commands()

    def fail(command: Sequence[str], cwd: Path) -> None:
        commands(command, cwd)
        if command[0] == "cargo":
            raise subprocess.CalledProcessError(101, list(command))

    assert prepare_release.main(["0.1.0"], root, fail, on_main) == 101
    assert [command[0] for command in commands.recorded] == ["just", "cargo"]
    assert {path.name: path.read_bytes() for path in root.iterdir()} == before


def test_only_the_tags_of_pre_releases_are_ignored_in_the_changelog() -> None:
    # Otherwise the section of a final version lacks what its candidates had, or
    # is missing if nothing changed since the last one. git-cliff isn't there in
    # the wheel tests, so this checks the pattern and not the changelog.
    config = tomllib.loads((ROOT / "cliff.toml").read_text(encoding="utf-8"))["git"]
    ignored = re.compile(config["ignore_tags"])
    for label in check_dist.PRE_RELEASE:
        for tag in (f"0.1.0-{label}.1", f"1.10.0-{label}.12"):
            assert re.search(config["tag_pattern"], tag)
            assert ignored.search(tag), tag
    for tag in ("0.1.0", "1.0.0", "1.10.12", "0.0.1-m0"):
        assert not ignored.search(tag), tag


@pytest.mark.skipif(shutil.which("git-cliff") is None, reason="needs git-cliff")
def test_the_changelog_says_how_to_migrate(tmp_path: Path) -> None:
    def git(*arguments: str) -> None:
        identity = ("-c", "user.name=a", "-c", "user.email=a@example.org")
        unsigned = ("-c", "commit.gpgsign=false")
        subprocess.run(
            ["git", *identity, *unsigned, *arguments], cwd=tmp_path, check=True
        )

    git("init", "--quiet")
    for message in (
        "feat(model)!: remove a\n\nWhy.\n\nBREAKING CHANGE: write `b`\ninstead of `a`.",
        "feat!: remove c",
        "feat: add d",
    ):
        git("commit", "--quiet", "--allow-empty", "--message", message)
    command = ["git-cliff", "--config", str(ROOT / "cliff.toml"), "--tag", "1.0.0"]
    result = subprocess.run(
        command, cwd=tmp_path, check=True, capture_output=True, text=True
    )
    assert [line for line in result.stdout.splitlines() if line.startswith("- ")] == [
        "- **model:** remove a (**breaking**): write `b` instead of `a`.",
        "- remove c (**breaking**)",
        "- add d",
    ]


def test_the_section_is_found_like_the_release_notes_recipe_finds_it() -> None:
    text = CHANGELOG.format(version="0.1.0-rc.1")
    assert prepare_release.has_section(text, "0.1.0-rc.1")
    assert not prepare_release.has_section(text, "0.1.0")
    assert not prepare_release.has_section(text, "0.1.0-rc")


@pytest.mark.parametrize(
    ("head", "main"),
    [("aaaaaaaa11", "bbbbbbbb22"), (None, "bbbbbbbb22"), ("aaaaaaaa11", None)],
)
def test_the_release_is_prepared_only_on_top_of_main(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    head: str | None,
    main: str | None,
) -> None:
    root = repository(tmp_path)
    commands = Commands()

    def commits(root: Path, revision: str) -> str | None:
        return {"HEAD": head, "main": main}[revision]

    assert prepare_release.main(["0.1.0"], root, commands, commits) == 1
    assert commands.recorded == []
    assert (root / "Cargo.toml").read_text(encoding="utf-8") == CARGO_TOML
    assert "`jj new main`" in capsys.readouterr().err
