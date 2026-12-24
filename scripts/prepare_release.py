#!/usr/bin/env python3
"""Prepare a release in the working copy (release process, chapter 7.2).

    python scripts/prepare_release.py <version>

The version is the release tag: `X.Y.Z` or `X.Y.Z-alpha.N`, `-beta.N`,
`-rc.N`, without a `v`. It must be newer than the version in `Cargo.toml`.
Run it on a new change on top of an up-to-date `main` (`jj git fetch`,
`jj new main`): git-cliff reads the history up to HEAD, which jj sets to the
parent of the working copy, so the script refuses to run if HEAD isn't `main`.
The script

1. writes `CHANGELOG.md` with `just changelog` (git-cliff), the version as the
   newest release, and fails if the changelog has no section for it (no
   commits since the last release, or none that git-cliff lists);
2. sets the version in `Cargo.toml` (only in `[package]`) and updates
   `Cargo.lock` with `cargo update -p threatweaver-core --offline`;
3. prints what is left for the maintainer: reviewing the changelog, checking
   `macos_target` and the README, committing, merging, the dry run, the check
   of P1, tagging and publishing.

It commits, tags and pushes nothing, and it leaves the files as they were if
it refuses the version, finds no changelog section or cargo fails. Needs Python
3.11 or newer, git, just, uv (git-cliff from the dev environment) and cargo.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tomllib
from collections.abc import Callable, Sequence
from pathlib import Path

import check_dist

ROOT = Path(__file__).resolve().parent.parent
CRATE = "threatweaver-core"
# The trunk; a release contains exactly its history.
MAIN = "main"
PRE_RELEASE_ORDER = {"alpha": 0, "beta": 1, "rc": 2}

# Runs a command in the repository, raising if it fails.
Runner = Callable[[Sequence[str], Path], None]
# The commit a revision names in the repository, or None.
CommitLookup = Callable[[Path, str], str | None]


def run_command(command: Sequence[str], cwd: Path) -> None:
    subprocess.run(command, cwd=cwd, check=True)


def git_commit(root: Path, revision: str) -> str | None:
    result = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"{revision}^{{commit}}"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip() or None


def sort_key(version: str) -> tuple[int, int, int, int, int, int]:
    """Orders release versions the SemVer way: pre-releases of a version come
    before it, alpha before beta before rc."""
    match = check_dist.TAG_PATTERN.fullmatch(version)
    if match is None:
        raise ValueError(f"'{version}' is not a release version")
    major, minor, patch, label, number = match.groups()
    if label is None:
        return (int(major), int(minor), int(patch), 1, 0, 0)
    return (
        int(major),
        int(minor),
        int(patch),
        0,
        PRE_RELEASE_ORDER[label],
        int(number),
    )


def problems_of(version: str, current: str) -> list[str]:
    """Why the version can't be released after the current one (empty if it
    can)."""
    if check_dist.pep440_version(version) is None:
        return [
            f"'{version}' is not a release version "
            "(X.Y.Z or X.Y.Z-alpha.N, -beta.N, -rc.N, without a 'v')"
        ]
    if check_dist.TAG_PATTERN.fullmatch(current) is None:
        return [f"the version in Cargo.toml ({current}) is not a release version"]
    if sort_key(version) <= sort_key(current):
        return [f"{version} is not newer than the version in Cargo.toml ({current})"]
    return []


def with_version(cargo_toml: str, version: str) -> str:
    """`Cargo.toml` with the version of `[package]` replaced, nothing else."""
    package = re.search(r"(?ms)^\[package\]\n(.*?)(?=^\[|\Z)", cargo_toml)
    if package is None:
        raise ValueError("Cargo.toml has no [package] table")
    body, count = re.subn(
        r'(?m)^version = "[^"]*"$',
        f'version = "{version}"',
        package.group(1),
    )
    if count != 1:
        raise ValueError(f"[package] in Cargo.toml has {count} version lines")
    return cargo_toml[: package.start(1)] + body + cargo_toml[package.end(1) :]


def has_section(changelog: str, version: str) -> bool:
    """Whether CHANGELOG.md has a section for the version, the way
    `just release-notes` finds it."""
    return any(line.startswith(f"## [{version}]") for line in changelog.splitlines())


def prepare(
    version: str,
    root: Path = ROOT,
    run: Runner = run_command,
    commits: CommitLookup | None = None,
) -> list[str]:
    """Prepare the release, returning the problems (empty on success)."""
    cargo_toml = root / "Cargo.toml"
    text = cargo_toml.read_text(encoding="utf-8")
    current = str(tomllib.loads(text)["package"]["version"])
    problems = problems_of(version, current)
    if problems:
        return problems
    lookup = commits or git_commit
    head, main = lookup(root, "HEAD"), lookup(root, MAIN)
    if head is None or head != main:
        return [
            f"HEAD ({(head or 'none')[:8]}) is not {MAIN} ({(main or 'none')[:8]}). "
            "git-cliff reads the history up to HEAD, which jj sets to the parent "
            f"of the working copy: start the release with `jj git fetch` and "
            f"`jj new {MAIN}`"
        ]
    changelog = root / "CHANGELOG.md"
    old_changelog = changelog.read_bytes()
    run(["just", "changelog", version], root)
    if not has_section(changelog.read_text(encoding="utf-8"), version):
        changelog.write_bytes(old_changelog)
        return [
            f"CHANGELOG.md has no section for {version}: no commits since the "
            "last release that git-cliff lists"
        ]
    cargo_toml.write_text(with_version(text, version), encoding="utf-8")
    try:
        run(["cargo", "update", "-p", CRATE, "--offline"], root)
    except subprocess.CalledProcessError:
        cargo_toml.write_text(text, encoding="utf-8")
        changelog.write_bytes(old_changelog)
        raise
    return []


def next_steps(version: str) -> str:
    return f"""\
Prepared {version} (CHANGELOG.md, Cargo.toml, Cargo.lock). Next (details in
chapter 7.2, "Release process"):
  1. Review CHANGELOG.md. Check that macos_target in the justfile is still
     the oldest macOS release with security updates, and that the README fits
     {version}: it is the page on PyPI and can't be changed there later.
  2. Commit as 'chore(release): {version}', review and merge.
  3. Before the tag, run release.yaml on main (dry run or testpypi) and check
     P1 on the idle reference machine (just bench analyze).
  4. Tag the merge commit and push the tag:
       jj tag set {version} -r main && jj git push --tag {version}
  5. Approve the pypi environment, then publish the draft GitHub release."""


def main(
    argv: Sequence[str] | None = None,
    root: Path = ROOT,
    run: Runner = run_command,
    commits: CommitLookup | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("version", help="the release tag, e.g. 0.1.0 or 0.2.0-rc.1")
    arguments = parser.parse_args(argv)
    version: str = arguments.version
    try:
        problems = prepare(version, root, run, commits)
    except subprocess.CalledProcessError as error:
        print(f"error: {' '.join(error.cmd)} failed", file=sys.stderr)
        return error.returncode or 1
    if problems:
        for problem in problems:
            print(f"error: {problem}", file=sys.stderr)
        return 1
    print(next_steps(version))
    return 0


if __name__ == "__main__":
    sys.exit(main())
