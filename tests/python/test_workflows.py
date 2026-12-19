"""The workflows, the justfile and the docs agree where they repeat each other.

Nothing here runs a workflow. These are the facts that are written down in
several places and kept in step by hand, and where a mistake only shows on a
run that takes an hour (the release) or not at all (the allow list of actions
fails the run at startup, before any job). Files are read with regular
expressions, since the test environment of a wheel has no YAML parser.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yaml"))
DEPLOYMENT_VIEW = ROOT / "docs" / "design" / "07_deployment_view.md"


def load_check_dist() -> ModuleType:
    # Under its own name, so the module the other tests patch stays untouched.
    name = "check_dist_of_the_workflow_tests"
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "scripts" / "check_dist.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


check_dist = load_check_dist()


def text_of(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def jobs_of(path: Path) -> dict[str, str]:
    """The jobs of a workflow as text, by job ID."""
    body = text_of(path).split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([\w-]+):\n", body, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def used_actions() -> dict[str, set[str]]:
    """The actions (not the local ones) of every workflow, by workflow name."""
    pattern = re.compile(r"^\s*(?:- )?uses:\s*([\w.-]+/[\w.-]+)@", re.MULTILINE)
    return {
        path.name: set(pattern.findall(text_of(path)))
        for path in WORKFLOWS
        if pattern.search(text_of(path))
    }


def test_there_are_workflows_to_check() -> None:
    # Guards the other tests against passing on an empty list.
    names = {path.name for path in WORKFLOWS}
    assert {"ci.yaml", "wheels.yaml", "build-wheel.yaml", "release.yaml"} <= names
    assert "actions/checkout" in used_actions()["ci.yaml"]


def test_every_action_is_pinned_to_a_commit_with_its_version() -> None:
    # Dependabot updates the commit and the `# vX.Y.Z` comment together.
    pinned = re.compile(r"@[0-9a-f]{40} # v\d+\.\d+\.\d+$")
    unpinned = [
        f"{path.name}: {line.strip()}"
        for path in WORKFLOWS
        for line in text_of(path).splitlines()
        if re.match(r"\s*(- )?uses:\s*[\w.-]+/[\w.-]+@", line)
        and not pinned.search(line)
    ]
    assert unpinned == []


def allowed_actions() -> set[str]:
    """The actions in the allow list table of the deployment view."""
    table = text_of(DEPLOYMENT_VIEW)
    return set(re.findall(r"^\| `([\w.-]+/[\w.-]+)@\*` \|", table, re.MULTILINE))


def test_every_action_a_workflow_uses_is_in_the_allow_list() -> None:
    # An action that isn't allowed fails the run at startup, and that run
    # doesn't even show up in the checks of the pull request.
    allowed = {action.lower() for action in allowed_actions()}
    assert "actions/checkout" in allowed
    missing = {
        f"{workflow}: {action}"
        for workflow, actions in used_actions().items()
        for action in actions
        if action.lower() not in allowed
    }
    assert missing == set()


def test_no_action_stays_in_the_allow_list_after_its_last_use() -> None:
    # The nested actions that composite actions call can't be seen here.
    nested = {
        "Swatinem/rust-cache",
        "extractions/setup-crate",
        "actions/cache",
        "actions/setup-python",
    }
    used = {action for actions in used_actions().values() for action in actions}
    unused = {
        action
        for action in allowed_actions()
        if action not in used and action not in nested
    }
    assert unused == set()


def recipes() -> set[str]:
    """The recipe names of the justfile (assignments and settings excluded)."""
    pattern = re.compile(r"^(?![^\n]*:=)([a-z][\w-]*)(?: [^\n]*)?:", re.MULTILINE)
    return set(pattern.findall(text_of(ROOT / "justfile")))


def test_every_recipe_the_workflows_call_exists() -> None:
    called = {
        (path.name, recipe)
        for path in WORKFLOWS
        for recipe in re.findall(
            r"^\s*(?:run:\s*)?just ([a-z][\w-]*)", text_of(path), re.MULTILINE
        )
    }
    assert ("ci.yaml", "lint") in called
    assert {"wheel", "check-dist", "test-wheel", "release-notes"} <= recipes()
    assert {item for item in called if item[1] not in recipes()} == set()


def values_in_workflows(pattern: str) -> dict[str, set[str]]:
    """What `pattern` (one group) finds, by workflow, for the workflows that
    contain it."""
    found = {
        path.name: set(re.findall(pattern, text_of(path), re.MULTILINE))
        for path in WORKFLOWS
    }
    return {name: values for name, values in found.items() if values}


@pytest.mark.parametrize(
    "pattern",
    [
        # Bumped by hand, since Dependabot sees only the actions.
        r'^\s+RUST_TOOLCHAIN: "([^"]+)"',
        r'^\s+just-version: "([^"]+)"',
        r"cargo-deny@([\d.]+)",
        r"cargo-about@([\d.]+)",
        r"cargo-cyclonedx@([\d.]+)",
    ],
)
def test_a_version_bumped_by_hand_is_the_same_in_every_workflow(pattern: str) -> None:
    found = values_in_workflows(pattern)
    assert len(found) >= 2
    distinct = {value for values in found.values() for value in values}
    assert len(distinct) == 1, found


def test_the_wheel_matrix_is_the_one_the_checker_expects() -> None:
    # A leg that is added or dropped here must change the checker too, or the
    # last job of the pipeline fails after all the wheels are built.
    wheels = jobs_of(ROOT / ".github" / "workflows" / "wheels.yaml")["wheels"]
    linux = {
        f"{compat}_{target.split('-')[0]}"
        for compat, target in re.findall(
            r"^\s+compat: (\w+)\n\s+target: (\S+)", wheels, re.MULTILINE
        )
    }
    assert linux == set(check_dist.LINUX_PLATFORMS)
    runners = re.findall(r"^\s+runner: ([a-z][\w.-]+)", wheels, re.MULTILINE)
    assert len([runner for runner in runners if runner.startswith("macos-")]) == 2
    windows = [runner for runner in runners if runner.startswith("windows-")]
    assert len(windows) == len(check_dist.WINDOWS_PLATFORMS)
    assert len(runners) == check_dist.MATRIX_SIZE


# A release builds the shipped wheels from scratch (7.2, ADR-0026). The jobs of
# wheels.yaml that run in a release are the ones without this condition.
QUICK_ONLY = "if: ${{ !inputs.release }}"
CACHE_SETTING = re.compile(
    r"^\s+(cache|enable-cache|cache-python): (.+)$", re.MULTILINE
)


def test_a_release_restores_no_rust_or_uv_cache() -> None:
    workflows = ROOT / ".github" / "workflows"
    assert re.search(
        r"uses: \./\.github/workflows/wheels\.yaml\n\s+with:\n"
        r"(\s+#.*\n)*\s+release: true\n",
        text_of(workflows / "release.yaml"),
    )
    settings = [
        ("release.yaml", job, value)
        for job, text in jobs_of(workflows / "release.yaml").items()
        for _, value in CACHE_SETTING.findall(text)
    ] + [
        ("wheels.yaml", job, value)
        for job, text in jobs_of(workflows / "wheels.yaml").items()
        if QUICK_ONLY not in text
        for _, value in CACHE_SETTING.findall(text)
    ]
    assert ("wheels.yaml", "lint", "${{ !inputs.release }}") in settings
    allowed = {"false", "${{ !inputs.release }}"}
    assert [setting for setting in settings if setting[2] not in allowed] == []
    # build-wheel.yaml caches only when asked to.
    build_wheel = text_of(workflows / "build-wheel.yaml")
    assert re.search(
        r"\n      cache:\n(.*\n){2}\s+type: boolean\n\s+default: false\n", build_wheel
    )
    assert CACHE_SETTING.findall(build_wheel) == [
        ("cache", "${{ inputs.cache }}"),
        ("enable-cache", "false"),
    ]


def test_only_the_quick_wheel_uses_a_cache_and_the_quick_profile() -> None:
    jobs = jobs_of(ROOT / ".github" / "workflows" / "wheels.yaml")
    using = {
        job: re.findall(r"^\s+(cache: true|profile: [\w-]+)$", text, re.MULTILINE)
        for job, text in jobs.items()
    }
    assert {job: found for job, found in using.items() if found} == {
        "quick-wheel": ["profile: release-quick", "cache: true"],
        "wheels": ["profile: release"],
    }
    assert QUICK_ONLY in jobs["quick-wheel"]
    assert "if: ${{ inputs.release }}" in jobs["wheels"]


def test_every_profile_the_workflows_build_with_is_a_cargo_profile() -> None:
    profiles = {"release"} | set(
        re.findall(
            r"^\[profile\.([\w-]+)\]$", text_of(ROOT / "Cargo.toml"), re.MULTILINE
        )
    )
    used = set(values_in_workflows(r"^\s+profile: ([\w-]+)$").get("wheels.yaml", set()))
    assert used == {"release", "release-quick"}
    assert used <= profiles
