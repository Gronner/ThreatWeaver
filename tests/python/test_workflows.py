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
import tomllib
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from helpers import ROOT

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


def test_the_container_tests_run_without_network() -> None:
    # SR-DIST-04, O1. Only the download of the test dependencies has a network.
    text = text_of(ROOT / "justfile")
    recipe = text.split("\ntest-wheel-container ", 1)[1].split("\n\n", 1)[0]
    download, test = [line for line in recipe.splitlines() if "docker run" in line]
    assert " download " in download and "--require-hashes" in download
    assert "scripts/test_wheel.py" in test
    assert "--network none" in test and "--offline " in test
    # Both images go through this recipe.
    for name in ("test-wheel-musl", "test-wheel-manylinux"):
        (line,) = re.findall(rf"^{name} .*$", text, re.MULTILINE)
        assert line.count("(test-wheel-container ") == 2
        assert name in text_of(ROOT / ".github" / "workflows" / "build-wheel.yaml")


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


def all_jobs() -> list[tuple[str, str, str]]:
    """(workflow, job ID, text) of every job of every workflow."""
    return [
        (path.name, job, text)
        for path in WORKFLOWS
        for job, text in jobs_of(path).items()
    ]


def test_a_manual_release_run_attests_and_publishes_nothing() -> None:
    # A manual run can be started on a tag, too, so the type of the ref doesn't
    # tell a dry run from a release.
    push = "github.event_name == 'push'"
    release = ROOT / ".github" / "workflows" / "release.yaml"
    # A push is a release, since only tags start the workflow.
    trigger = text_of(release).split("\non:\n", 1)[1].split("\n\n", 1)[0]
    assert "  push:\n    tags:\n" in trigger and "branches" not in trigger
    jobs = jobs_of(release)
    powerful = {
        job
        for job, text in jobs.items()
        if re.search(r"^      [\w-]+: write$|\bsecrets\.", text, re.MULTILINE)
    }
    # TestPyPI is for manual runs. Of the job `files`, only one step attests.
    assert {"files", "github-release", "pypi", "testpypi"} <= powerful
    for job in powerful - {"files", "testpypi"}:
        condition = re.search(r"^    if: (.+)$", jobs[job], re.MULTILINE)
        assert condition is not None and push in condition.group(1), job
    attest = re.search(r"if: (.+)\n\s+uses: actions/attest@", jobs["files"])
    assert attest is not None and attest.group(1) == push


def test_only_main_writes_the_rust_cache() -> None:
    # A pull request that could write the cache could poison the wheel build of
    # every other pull request (ADR-0026).
    main_only = "${{ github.ref == 'refs/heads/main' }}"
    workflows = ROOT / ".github" / "workflows"
    for name in ("wheels.yaml", "build-wheel.yaml"):
        text = text_of(workflows / name)
        toolchains = re.findall(
            r"setup-rust-toolchain@.*\n\s+with:\n((?:\s+.*\n)+?)\s+- name:", text
        )
        assert toolchains, name
        for settings in toolchains:
            if re.search(r"^\s+cache: false$", settings, re.MULTILINE):
                continue
            saves = re.findall(r"^\s+cache-save-if: (.+)$", settings, re.MULTILINE)
            assert saves == [main_only], (name, settings)


def test_the_wheel_builds_wait_for_the_source_distribution_and_the_lint() -> None:
    jobs = jobs_of(ROOT / ".github" / "workflows" / "wheels.yaml")
    for job in ("quick-wheel", "wheels", "sdist-wheel"):
        assert "needs: [sdist, lint]" in jobs[job], job
    assert re.search(r"run: just lint$", jobs["lint"], re.MULTILINE)
    # The last job of a release waits for every file it checks.
    assert "needs: [wheels, sdist-wheel]" in jobs["check"]


def test_the_cargo_tools_come_from_the_cache_on_the_runner_that_writes_it() -> None:
    # The cache key contains the glibc version, so a job on another image
    # compiles the tool again, in the release only.
    installing = [
        (workflow, job, text)
        for workflow, job, text in all_jobs()
        if "cache-cargo-install-action" in text
    ]
    assert {workflow for workflow, _, _ in installing} == {
        "ci.yaml",
        "sbom.yaml",
        "release.yaml",
    }
    for workflow, job, text in installing:
        assert re.search(r"^    runs-on: ubuntu-latest$", text, re.MULTILINE), (
            workflow,
            job,
        )
    for workflow, job, text in all_jobs():
        assert not re.search(r"run:.*\bcargo install\b", text), (workflow, job)


def test_cargo_about_is_installed_with_its_cli_feature_everywhere() -> None:
    # Without the feature the crate installs a library and no binary.
    found = [
        (workflow, job, "features: cli" in text)
        for workflow, job, text in all_jobs()
        if "tool: cargo-about@" in text
    ]
    assert {workflow for workflow, _, _ in found} == {"ci.yaml", "release.yaml"}
    assert [item for item in found if not item[2]] == []


def cargo_manifest() -> dict[str, Any]:
    return tomllib.loads(text_of(ROOT / "Cargo.toml"))


def test_the_quick_profile_is_release_without_lto() -> None:
    # With LTO the core is linked from scratch each time and the quick wheel
    # takes minutes, which is what the profile exists to avoid.
    profiles = cargo_manifest()["profile"]
    assert profiles["release-quick"]["inherits"] == "release"
    assert profiles["release-quick"]["lto"] is False
    # What a release ships is not weakened by the profile that it inherits from.
    assert profiles["release"].get("lto") in ("fat", True)


def test_dependencies_are_optimized_in_dev_builds() -> None:
    packages = cargo_manifest()["profile"]["dev"]["package"]
    assert packages["*"]["opt-level"] == 1
    # The WebAssembly interpreter keeps its own, higher setting.
    assert packages["wasmi"]["opt-level"] == 3


def test_the_editable_install_is_built_with_the_dev_profile() -> None:
    config = tomllib.loads(text_of(ROOT / "pyproject.toml"))
    assert config["tool"]["maturin"]["editable-profile"] == "dev"
    # `editable-profile` is unknown to older maturin versions.
    requirement = next(
        item for item in config["build-system"]["requires"] if "maturin" in item
    )
    match = re.search(r">=1\.(\d+)", requirement)
    assert match is not None
    assert int(match.group(1)) >= 10


def test_the_wheel_recipe_takes_the_profile_the_workflow_passes() -> None:
    justfile = text_of(ROOT / "justfile")
    # The workflow passes compat, target and profile by position.
    assert re.search(
        r'^wheel compat="" target="" profile="release":$', justfile, re.MULTILINE
    )
    recipe = re.search(r"^wheel [^\n]*:\n    ([^\n]+)", justfile, re.MULTILINE)
    assert recipe is not None
    assert "--profile {{ profile }}" in recipe.group(1)
    assert "--release" not in recipe.group(1)
    call = re.search(
        r"run: just wheel (.+)$",
        text_of(ROOT / ".github" / "workflows" / "build-wheel.yaml"),
        re.MULTILINE,
    )
    assert call is not None
    assert call.group(1) == '"${COMPAT}" "${TARGET}" "${PROFILE}"'


def test_the_documentation_is_built_for_every_pull_request() -> None:
    # The check is a required one, so the workflow must not have a path filter.
    ci = ROOT / ".github" / "workflows" / "ci.yaml"
    assert "paths:" not in text_of(ci)
    job = jobs_of(ci)["docs"]
    assert re.search(r"^    name: Documentation$", job, re.MULTILINE)
    assert re.search(r"run: just docs$", job, re.MULTILINE)
    # It reads the Rust cache of the job `test` and doesn't write a copy.
    assert "test" in jobs_of(ci)
    assert "cache-shared-key: test\n          cache-save-if: false\n" in job


def test_a_release_has_the_documentation_of_its_tested_wheel() -> None:
    jobs = jobs_of(ROOT / ".github" / "workflows" / "release.yaml")
    # The wheels are uploaded only after their tests.
    assert re.search(r"^    needs: wheels$", jobs["docs"], re.MULTILINE)
    assert "name: wheel-manylinux-x86_64\n" in jobs["docs"]
    assert "run: just docs 'dist/*.whl'\n" in jobs["docs"]
    assert "needs: [wheels, sbom, docs]" in jobs["files"]
    assert 'pattern: "{wheel-*,sdist,sbom,docs}"' in jobs["files"]
    # `sha256sum` fails if there is no such file.
    checksums = text_of(ROOT / "justfile").split("\nchecksums:\n", 1)[1]
    assert " *.zip " in checksums.split("\n", 1)[0]
    # PyPI gets the wheels and the source distribution only.
    for job in ("pypi", "testpypi"):
        assert "mv release/*.whl release/*.tar.gz dist/" in jobs[job]


def test_the_pages_workflow_writes_nothing_but_the_site() -> None:
    pages = ROOT / ".github" / "workflows" / "pages.yaml"
    assert "pull_request" not in text_of(pages).split("\njobs:\n", 1)[0]
    jobs = jobs_of(pages)
    writing = {
        job: set(re.findall(r"^      ([\w-]+): write$", text, re.MULTILINE))
        for job, text in jobs.items()
    }
    assert writing == {
        "start": {"actions"},
        "site": set(),
        "deploy": {"pages", "id-token"},
    }
    # The job that can start workflows runs no code of the repository.
    assert "uses:" not in jobs["start"]
    # A manual run can have another ref, but `/latest/` is main.
    assert re.search(r"^          ref: main$", jobs["site"], re.MULTILINE)
    # What is published is never built from a cache.
    assert CACHE_SETTING.findall(jobs["site"]) == [
        ("cache", "false"),
        ("enable-cache", "false"),
    ]


def test_a_published_release_deploys_the_site_from_a_run_on_main() -> None:
    # GitHub Pages drops deployments from the event `release` and reports
    # success, so that event may only start another run.
    pages = ROOT / ".github" / "workflows" / "pages.yaml"
    triggers = text_of(pages).split("\njobs:\n", 1)[0]
    release = "\n  release:\n    types:\n      - published\n  workflow_dispatch:\n"
    assert release in triggers
    jobs = jobs_of(pages)
    assert re.search(
        r"^    if: github\.event_name == 'release' && ", jobs["start"], re.MULTILINE
    )
    assert "gh workflow run pages.yaml --ref main " in jobs["start"]
    assert re.search(
        r"^    if: github\.event_name != 'release' && ", jobs["site"], re.MULTILINE
    )
    # It is skipped together with `site`.
    assert re.search(r"^    needs: site$", jobs["deploy"], re.MULTILINE)
    assert not re.search(r"^    if:", jobs["deploy"], re.MULTILINE)
    # The tag of the release gets to the run that needs it.
    assert "RELEASE: ${{ github.event.release.tag_name }}\n" in jobs["start"]
    assert '--raw-field "release=${RELEASE}"' in jobs["start"]
    assert "PUBLISHED: ${{ inputs.release }}\n" in jobs["site"]


def test_the_audit_covers_the_documentation_tools() -> None:
    # pip-audit silently skips packages that its own Python can't install, so
    # both commands need the Python of the documentation.
    recipe = text_of(ROOT / "justfile").split("\naudit-python:\n", 1)[1]
    sync, export = recipe.split("\n\n", 1)[0].splitlines()
    environment = "target/audit/environment"
    assert f"UV_PROJECT_ENVIRONMENT={environment} uv sync " in sync
    assert sync.endswith("--python {{ docs_python }}")
    exported, audited = export.split(" | ")
    assert "--all-groups" in exported
    assert exported.endswith("--python {{ docs_python }}")
    assert audited.startswith(f"{environment}/bin/pip-audit ")
