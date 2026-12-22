"""The checks of built wheels and source distributions (`scripts/check_dist.py`).

Every test builds a small artifact from the files of the repository (with a
fake native module), breaks one thing and expects exactly the problem that
names it. The good artifacts must pass without a problem.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import sys
import tarfile
import zipfile
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent


def load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # Dataclasses look their module up in `sys.modules`.
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


check_dist = load("check_dist")
REPOSITORY = check_dist.Repository(ROOT)

PLATFORMS = [
    "manylinux_2_28_x86_64",
    "manylinux_2_28_aarch64",
    "musllinux_1_2_x86_64",
    "musllinux_1_2_aarch64",
    "macosx_15_0_arm64",
    "macosx_15_0_x86_64",
    "win_amd64",
    "win_arm64",
]
VERSION = "0.1.0"
DIST_INFO = f"threatweaverlib-{VERSION}.dist-info"
SBOM = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5"}).encode()

Members = dict[str, bytes]


def record_line(member: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
    return f"{member},sha256={digest.decode()},{len(data)}"


def wheel_members(platform: str, version: str = VERSION) -> Members:
    dist_info = f"threatweaverlib-{version}.dist-info"
    members: Members = dict(REPOSITORY.python_modules())
    native = "_core.pyd" if platform.startswith("win_") else "_core.abi3.so"
    members[f"threatweaver/{native}"] = b"\x7fELF not really"
    for name, data in REPOSITORY.license_files().items():
        members[f"{dist_info}/licenses/{name}"] = data
    members[f"{dist_info}/sboms/threatweaver-core.cyclonedx.json"] = SBOM
    members[f"{dist_info}/WHEEL"] = (
        "Wheel-Version: 1.0\nGenerator: maturin (1.16.0)\n"
        f"Root-Is-Purelib: false\nTag: cp312-abi3-{platform}\n"
    ).encode()
    members[f"{dist_info}/METADATA"] = (
        "Metadata-Version: 2.4\nName: ThreatWeaverLib\n"
        f"Version: {version}\nRequires-Python: >=3.12\n"
        "License-Expression: Apache-2.0\n"
    ).encode()
    return members


def write_wheel(
    directory: Path,
    platform: str = "manylinux_2_28_x86_64",
    change: Callable[[Members], None] | None = None,
    change_record: Callable[[list[str]], None] | None = None,
    name: str | None = None,
    version: str = VERSION,
) -> Path:
    """A wheel built like maturin does, with `change` applied to its files
    before RECORD is written and `change_record` to the lines of RECORD."""
    members = wheel_members(platform, version)
    if change is not None:
        change(members)
    dist_info = f"threatweaverlib-{version}.dist-info"
    lines = [record_line(member, data) for member, data in members.items()]
    lines.append(f"{dist_info}/RECORD,,")
    if change_record is not None:
        change_record(lines)
    members[f"{dist_info}/RECORD"] = ("\n".join(lines) + "\n").encode()
    path = directory / (name or f"threatweaverlib-{version}-cp312-abi3-{platform}.whl")
    with zipfile.ZipFile(path, "w") as archive:
        for member, data in members.items():
            archive.writestr(member, data)
    return path


def sdist_members(version: str = VERSION) -> Members:
    members: Members = dict(REPOSITORY.sdist_files())
    for name in ("Cargo.toml", "Cargo.lock", "pyproject.toml", "README.md"):
        members[name] = (ROOT / name).read_bytes()
    for name in check_dist.TOP_LICENSE_FILES:
        members[name] = (ROOT / name).read_bytes()
    members["PKG-INFO"] = (
        f"Metadata-Version: 2.4\nName: ThreatWeaverLib\nVersion: {version}\n"
    ).encode()
    return members


def write_sdist(
    directory: Path,
    change: Callable[[Members], None] | None = None,
    version: str = VERSION,
    top: str | None = None,
) -> Path:
    members = sdist_members(version)
    if change is not None:
        change(members)
    path = directory / f"threatweaverlib-{version}.tar.gz"
    prefix = top if top is not None else f"threatweaverlib-{version}"
    with tarfile.open(path, "w:gz") as archive:
        for member, data in members.items():
            info = tarfile.TarInfo(f"{prefix}/{member}")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return path


def remove(member: str) -> Callable[[Members], None]:
    def change(members: Members) -> None:
        del members[member]

    return change


def wheel_problems(path: Path, **options: object) -> list[str]:
    return check_dist.check_wheel(path, REPOSITORY, **options)


# -- wheels --------------------------------------------------------------------


def test_build_output_in_the_working_tree_is_not_expected(tmp_path: Path) -> None:
    """`maturin develop` leaves the native module and bytecode in python/, which
    must not count as files a wheel or sdist needs."""
    package = tmp_path / "python" / "threatweaver"
    (package / "__pycache__").mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "py.typed").write_text("", encoding="utf-8")
    (package / "__pycache__" / "__init__.cpython-312.pyc").write_bytes(b"")
    (package / "_core.abi3.so").write_bytes(b"")
    (package / "_core.pyd").write_bytes(b"")
    repository = check_dist.Repository(tmp_path)
    assert sorted(repository.python_modules()) == [
        "threatweaver/__init__.py",
        "threatweaver/py.typed",
    ]


@pytest.mark.parametrize("platform", PLATFORMS)
def test_a_good_wheel_has_no_problem(platform: str, tmp_path: Path) -> None:
    path = write_wheel(tmp_path, platform)
    assert wheel_problems(path, expected_version=VERSION, macos_target="15.0") == []


@pytest.mark.parametrize(
    ("tag", "problem"),
    [
        ("cp312-cp312", "tag 'cp312-cp312', expected 'cp312-abi3'"),
        ("cp313-abi3", "tag 'cp313-abi3', expected 'cp312-abi3'"),
    ],
)
def test_the_wheel_must_be_cp312_abi3(tag: str, problem: str, tmp_path: Path) -> None:
    platform = "manylinux_2_28_x86_64"
    path = write_wheel(tmp_path, name=f"threatweaverlib-{VERSION}-{tag}-{platform}.whl")
    problems = wheel_problems(path)
    assert problem in problems
    # WHEEL still says cp312-abi3, so its tag disagrees with the file name.
    assert any(item.startswith("WHEEL tags") for item in problems)


@pytest.mark.parametrize(
    "platform", ["linux_x86_64", "manylinux_2_17_x86_64", "musllinux_1_1_x86_64"]
)
def test_a_platform_outside_the_matrix_is_rejected(
    platform: str, tmp_path: Path
) -> None:
    path = write_wheel(tmp_path, platform)
    assert wheel_problems(path) == [
        f"platform tag '{platform}' is not in the platform matrix"
    ]


def test_the_macos_tag_must_match_the_deployment_target(tmp_path: Path) -> None:
    path = write_wheel(tmp_path, "macosx_11_0_arm64")
    assert wheel_problems(path, macos_target="15.0") == [
        "platform tag 'macosx_11_0_arm64' has macOS 11.0, the deployment target is 15.0"
    ]
    assert wheel_problems(path, macos_target="11.0") == []


def test_a_windows_wheel_needs_a_pyd(tmp_path: Path) -> None:
    def rename(members: Members) -> None:
        members["threatweaver/_core.abi3.so"] = members.pop("threatweaver/_core.pyd")

    path = write_wheel(tmp_path, "win_amd64", rename)
    assert wheel_problems(path) == [
        "missing threatweaver/_core.pyd",
        "unexpected file threatweaver/_core.abi3.so",
    ]


@pytest.mark.parametrize(
    "member",
    [
        "threatweaver/py.typed",
        "threatweaver/_core.pyi",
        "threatweaver/model.py",
        "threatweaver/profiles/generic.py",
        "threatweaver/_core.abi3.so",
        f"{DIST_INFO}/licenses/LICENSE",
        f"{DIST_INFO}/licenses/THIRD-PARTY-NOTICES.md",
        f"{DIST_INFO}/licenses/THIRD-PARTY-LICENSES.md",
        f"{DIST_INFO}/licenses/licenses/graphviz-EPL-2.0.txt",
    ],
)
def test_a_missing_file_is_reported(member: str, tmp_path: Path) -> None:
    path = write_wheel(tmp_path, change=remove(member))
    assert wheel_problems(path) == [f"missing {member}"]


def test_a_license_text_must_be_the_one_of_the_repository(tmp_path: Path) -> None:
    member = f"{DIST_INFO}/licenses/licenses/expat-MIT.txt"

    def change(members: Members) -> None:
        members[member] = b"stale"

    path = write_wheel(tmp_path, change=change)
    assert wheel_problems(path) == [f"{member} differs from the repository"]


def test_a_module_must_be_the_one_of_the_repository(tmp_path: Path) -> None:
    def change(members: Members) -> None:
        members["threatweaver/rules.py"] += b"\n# changed\n"

    path = write_wheel(tmp_path, change=change)
    assert wheel_problems(path) == ["threatweaver/rules.py differs from the repository"]


@pytest.mark.parametrize(
    "member",
    [
        "AGENTS.md",
        "tests/data/webshop.ir.json",
        "threatweaver/__pycache__/model.cpython-312.pyc",
        "threatweaver/tests/test_x.py",
        "target/release/lib_core.so",
        ".jj/repo/store",
        f"{DIST_INFO}/entry_points.txt",
    ],
)
def test_a_stray_file_is_reported(member: str, tmp_path: Path) -> None:
    def change(members: Members) -> None:
        members[member] = b"x"

    path = write_wheel(tmp_path, change=change)
    assert wheel_problems(path) == [f"unexpected file {member}"]


def test_the_sbom_must_be_there_and_cyclonedx(tmp_path: Path) -> None:
    sbom = f"{DIST_INFO}/sboms/threatweaver-core.cyclonedx.json"
    missing = write_wheel(tmp_path, change=remove(sbom))
    assert wheel_problems(missing) == [f"missing the Cargo SBOM in {DIST_INFO}/sboms/"]

    def replace(data: bytes) -> Callable[[Members], None]:
        def change(members: Members) -> None:
            members[sbom] = data

        return change

    other = tmp_path / "other"
    other.mkdir()
    assert wheel_problems(write_wheel(other, change=replace(b"{"))) == [
        f"{sbom} is not JSON"
    ]
    spdx = tmp_path / "spdx"
    spdx.mkdir()
    assert wheel_problems(write_wheel(spdx, change=replace(b'{"spdxVersion": 2}'))) == [
        f"{sbom} is not a CycloneDX SBOM"
    ]


def test_record_must_list_every_file_with_its_hash(tmp_path: Path) -> None:
    def wrong_hash(lines: list[str]) -> None:
        index = next(i for i, line in enumerate(lines) if "model.py" in line)
        lines[index] = record_line("threatweaver/model.py", b"other")

    def unlisted(lines: list[str]) -> None:
        lines[:] = [line for line in lines if "py.typed" not in line]

    def ghost(lines: list[str]) -> None:
        lines.append(record_line("threatweaver/ghost.py", b""))

    cases = {
        "hash": (
            wrong_hash,
            "RECORD has the wrong hash or size for threatweaver/model.py",
        ),
        "unlisted": (unlisted, "threatweaver/py.typed is not in RECORD"),
        "ghost": (ghost, "RECORD lists threatweaver/ghost.py, which is missing"),
    }
    for case, (change, problem) in cases.items():
        directory = tmp_path / case
        directory.mkdir()
        assert wheel_problems(write_wheel(directory, change_record=change)) == [problem]


def test_wheel_metadata_is_checked(tmp_path: Path) -> None:
    def edit(member: str, old: str, new: str) -> Callable[[Members], None]:
        def change(members: Members) -> None:
            text = members[f"{DIST_INFO}/{member}"].decode()
            assert old in text
            members[f"{DIST_INFO}/{member}"] = text.replace(old, new).encode()

        return change

    cases = {
        "purelib": (
            edit("WHEEL", "Root-Is-Purelib: false", "Root-Is-Purelib: true"),
            "WHEEL must have 'Root-Is-Purelib: false'",
        ),
        "python": (
            edit("METADATA", "Requires-Python: >=3.12", "Requires-Python: >=3.11"),
            "METADATA Requires-Python is '>=3.11', expected '>=3.12'",
        ),
        "license": (
            edit("METADATA", "License-Expression: Apache-2.0\n", ""),
            "METADATA License-Expression is None, expected 'Apache-2.0'",
        ),
        "version": (
            edit("METADATA", f"Version: {VERSION}", "Version: 9.9.9"),
            "METADATA Version is '9.9.9', expected '0.1.0'",
        ),
        "name": (
            edit("METADATA", "Name: ThreatWeaverLib", "Name: threatweaver"),
            "METADATA Name is 'threatweaver', expected 'ThreatWeaverLib'",
        ),
    }
    for case, (change, problem) in cases.items():
        directory = tmp_path / case
        directory.mkdir()
        assert wheel_problems(write_wheel(directory, change=change)) == [problem]


def test_the_wheel_version_must_be_the_expected_one(tmp_path: Path) -> None:
    path = write_wheel(tmp_path)
    assert wheel_problems(path, expected_version="0.2.0") == [
        "version 0.1.0, expected 0.2.0"
    ]


def test_a_wheel_above_the_size_limit_is_rejected(tmp_path: Path) -> None:
    path = write_wheel(tmp_path)
    size = path.stat().st_size
    assert wheel_problems(path, max_bytes=size) == []
    assert wheel_problems(path, max_bytes=size - 1) == [
        f"{size} bytes, more than the limit of {size - 1}"
    ]


def test_a_file_that_is_no_wheel(tmp_path: Path) -> None:
    broken = tmp_path / f"threatweaverlib-{VERSION}-cp312-abi3-win_amd64.whl"
    broken.write_bytes(b"no zip")
    problems = wheel_problems(broken)
    assert len(problems) == 1 and problems[0].startswith("not a zip file")
    named = tmp_path / "threatweaver.whl"
    named.write_bytes(b"")
    assert wheel_problems(named) == ["'threatweaver.whl' is not a wheel file name"]


# -- source distributions ------------------------------------------------------


def sdist_problems(path: Path, expected_version: str | None = None) -> list[str]:
    return check_dist.check_sdist(path, REPOSITORY, expected_version)


def test_a_good_sdist_has_no_problem(tmp_path: Path) -> None:
    assert sdist_problems(write_sdist(tmp_path), VERSION) == []


@pytest.mark.parametrize(
    "member",
    ["AGENTS.md", "docs/roadmap.md", "tests/webshop.rs", ".github/workflows/ci.yaml",
     "target/release/x", "scripts/notices.py", "sbom.json"],
)  # fmt: skip
def test_a_stray_file_in_the_sdist_is_reported(member: str, tmp_path: Path) -> None:
    def change(members: Members) -> None:
        members[member] = b"x"

    assert sdist_problems(write_sdist(tmp_path, change)) == [
        f"unexpected file {member}"
    ]


@pytest.mark.parametrize(
    "member",
    [
        "Cargo.lock",
        "pyproject.toml",
        "resources/fonts/DejaVuSansMono.ttf",
        "resources/templates/default/main.typ",
        "resources/packages/diagraph-0.3.8/typst.toml",
        "src/report/world.rs",
        "python/threatweaver/model.py",
        "licenses/graphviz-EPL-2.0.txt",
        "THIRD-PARTY-LICENSES.md",
    ],
)
def test_a_file_missing_from_the_sdist_is_reported(member: str, tmp_path: Path) -> None:
    path = write_sdist(tmp_path, remove(member))
    assert sdist_problems(path) == [f"missing {member}"]


def test_sdist_files_must_be_those_of_the_repository(tmp_path: Path) -> None:
    def change(members: Members) -> None:
        members["resources/templates/default/main.typ"] = b"changed"

    assert sdist_problems(write_sdist(tmp_path, change)) == [
        "resources/templates/default/main.typ differs from the repository"
    ]


def test_the_sdist_name_and_version_are_checked(tmp_path: Path) -> None:
    def change(members: Members) -> None:
        members["PKG-INFO"] = (
            b"Metadata-Version: 2.4\nName: threatweaver\nVersion: 0.0.9\n"
        )

    assert sdist_problems(write_sdist(tmp_path, change), "0.2.0") == [
        "version 0.1.0, expected 0.2.0",
        "PKG-INFO Name is 'threatweaver', expected 'ThreatWeaverLib'",
        "PKG-INFO Version is '0.0.9', expected '0.1.0'",
    ]


def test_sdist_files_must_be_in_one_top_directory(tmp_path: Path) -> None:
    problems = sdist_problems(write_sdist(tmp_path, top="other"))
    assert (
        "Cargo.toml is outside the top directory threatweaverlib-0.1.0/" not in problems
    )
    assert "other/Cargo.toml is outside the top directory threatweaverlib-0.1.0/" in (
        problems
    )
    assert "missing Cargo.toml" in problems


def cargo_version(version: str) -> Callable[[object], str]:
    """A replacement for `Repository.cargo_version`."""

    def read(_repository: object) -> str:
        return version

    return read


# -- release versions ----------------------------------------------------------


@pytest.mark.parametrize(
    ("tag", "version"),
    [
        ("0.1.0", "0.1.0"),
        ("1.12.3", "1.12.3"),
        ("0.1.0-alpha.2", "0.1.0a2"),
        ("0.1.0-beta.1", "0.1.0b1"),
        ("0.1.0-rc.1", "0.1.0rc1"),
        ("0.0.1-m0", None),
        ("v0.1.0", None),
        ("0.1", None),
        ("0.1.0-rc1", None),
        ("0.1.0+local", None),
    ],
)
def test_release_tags_and_their_pep440_form(tag: str, version: str | None) -> None:
    assert check_dist.pep440_version(tag) == version


def test_the_tag_must_be_the_cargo_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_wheel(tmp_path, version="0.1.0rc1")
    write_sdist(tmp_path, version="0.1.0rc1")
    monkeypatch.setattr(
        check_dist.Repository, "cargo_version", cargo_version("0.1.0-rc.1")
    )
    assert check_dist.check([tmp_path], REPOSITORY, tag="0.1.0-rc.1") == []
    problems = check_dist.check([tmp_path], REPOSITORY, tag="0.1.0")
    assert (
        problems[0] == "tag '0.1.0' differs from the version in Cargo.toml (0.1.0-rc.1)"
    )
    assert (
        "threatweaverlib-0.1.0rc1-cp312-abi3-manylinux_2_28_x86_64.whl: version "
        "0.1.0rc1, expected 0.1.0" in problems
    )
    assert (
        "threatweaverlib-0.1.0rc1.tar.gz: version 0.1.0rc1, expected 0.1.0" in problems
    )


def test_a_tag_without_a_pep440_form_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_sdist(tmp_path)
    monkeypatch.setattr(
        check_dist.Repository, "cargo_version", cargo_version("0.0.1-m0")
    )
    assert check_dist.check([tmp_path], REPOSITORY, tag="0.0.1-m0") == [
        "tag '0.0.1-m0' is not a release version (X.Y.Z or X.Y.Z-alpha.N, -beta.N, "
        "-rc.N)"
    ]


# -- the complete matrix and the command line ----------------------------------


def test_a_complete_release_has_all_eight_wheels_and_one_sdist(tmp_path: Path) -> None:
    for platform in PLATFORMS:
        write_wheel(tmp_path, platform)
    write_sdist(tmp_path)
    assert check_dist.check([tmp_path], REPOSITORY, complete=True) == []

    (tmp_path / f"threatweaverlib-{VERSION}-cp312-abi3-win_arm64.whl").unlink()
    (tmp_path / f"threatweaverlib-{VERSION}-cp312-abi3-macosx_15_0_x86_64.whl").unlink()
    (tmp_path / f"threatweaverlib-{VERSION}.tar.gz").unlink()
    assert check_dist.check([tmp_path], REPOSITORY, complete=True) == [
        "no wheel for win_arm64",
        "no wheel for macOS x86_64",
        "0 source distributions, expected one",
    ]


def test_two_wheels_for_one_platform_are_rejected(tmp_path: Path) -> None:
    for platform in PLATFORMS:
        write_wheel(tmp_path, platform)
    write_wheel(tmp_path, "macosx_14_0_arm64")
    write_sdist(tmp_path)
    assert check_dist.check([tmp_path], REPOSITORY, complete=True) == [
        "9 wheels, the matrix has 8"
    ]
    duplicate = tmp_path / "duplicate"
    duplicate.mkdir()
    write_wheel(duplicate, name=f"threatweaverlib-{VERSION}-cp312-abi3-win_amd64.whl")
    problems = check_dist.check_complete([*tmp_path.glob("*"), *duplicate.glob("*")])
    assert any(
        problem.startswith("more than one wheel per platform") for problem in problems
    )


def test_the_command_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write_wheel(tmp_path)
    assert check_dist.main([str(tmp_path), "--root", str(ROOT)]) == 0
    assert "ok: threatweaverlib-0.1.0-cp312-abi3-manylinux_2_28_x86_64.whl" in (
        capsys.readouterr().out
    )
    write_wheel(tmp_path, "linux_x86_64")
    assert check_dist.main([str(tmp_path)]) == 1
    error = capsys.readouterr().err
    assert (
        "threatweaverlib-0.1.0-cp312-abi3-linux_x86_64.whl: "
        "platform tag 'linux_x86_64' is not in the platform matrix" in error
    )
    assert error.endswith("1 problem(s)\n")
    empty = tmp_path / "empty"
    empty.mkdir()
    assert check_dist.main([str(empty)]) == 1
    assert "no wheel or source distribution found" in capsys.readouterr().err


# -- parts that only one condition guards ---------------------------------------


def record_with(
    member: str, digest_of: bytes, size: int
) -> Callable[[list[str]], None]:
    """Replaces the RECORD line of `member` by one with the hash of `digest_of`
    and the given size."""

    def change(lines: list[str]) -> None:
        index = next(i for i, line in enumerate(lines) if line.startswith(member))
        digest = base64.urlsafe_b64encode(hashlib.sha256(digest_of).digest())
        lines[index] = f"{member},sha256={digest.rstrip(b'=').decode()},{size}"

    return change


def test_record_checks_the_hash_and_the_size_each_on_its_own(tmp_path: Path) -> None:
    member = "threatweaver/py.typed"
    data = REPOSITORY.python_modules()[member]
    problem = f"RECORD has the wrong hash or size for {member}"
    right_size = tmp_path / "size"
    right_size.mkdir()
    wrong_hash = write_wheel(
        right_size, change_record=record_with(member, b"other", len(data))
    )
    right_hash = tmp_path / "hash"
    right_hash.mkdir()
    wrong_size = write_wheel(
        right_hash, change_record=record_with(member, data, len(data) + 1)
    )
    assert wheel_problems(wrong_hash) == [problem]
    assert wheel_problems(wrong_size) == [problem]


def without_member(path: Path, member: str) -> None:
    """Rewrites a wheel without one of its files (RECORD is written last by
    `write_wheel`, so it can't be removed through `change`)."""
    with zipfile.ZipFile(path) as archive:
        members = {
            info.filename: archive.read(info)
            for info in archive.infolist()
            if info.filename != member
        }
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)


@pytest.mark.parametrize("file", ["WHEEL", "METADATA"])
def test_a_missing_dist_info_file_is_reported(file: str, tmp_path: Path) -> None:
    member = f"{DIST_INFO}/{file}"
    path = write_wheel(tmp_path, change=remove(member))
    assert wheel_problems(path) == [f"missing {member}"]


def test_a_missing_record_is_reported(tmp_path: Path) -> None:
    path = write_wheel(tmp_path)
    without_member(path, f"{DIST_INFO}/RECORD")
    assert wheel_problems(path) == [f"missing {DIST_INFO}/RECORD"]


def test_a_wheel_of_another_distribution_is_rejected(tmp_path: Path) -> None:
    path = write_wheel(
        tmp_path, name="other-0.1.0-cp312-abi3-manylinux_2_28_x86_64.whl"
    )
    assert "distribution name 'other', expected 'threatweaverlib'" in wheel_problems(
        path
    )


@pytest.mark.parametrize(
    ("target", "tag", "accepted"),
    [
        ("15", "macosx_15_0_arm64", True),
        ("15", "macosx_14_0_arm64", False),
        ("15.0", "macosx_15_0_x86_64", True),
        ("15.1", "macosx_15_0_x86_64", False),
    ],
)
def test_the_deployment_target_with_and_without_a_minor_version(
    target: str, tag: str, accepted: bool
) -> None:
    assert (check_dist.check_platform(tag, target) == []) is accepted


def test_a_stale_top_level_license_file_in_the_sdist_is_reported(
    tmp_path: Path,
) -> None:
    def change(members: Members) -> None:
        members["THIRD-PARTY-NOTICES.md"] = b"stale"

    assert sdist_problems(write_sdist(tmp_path, change)) == [
        "THIRD-PARTY-NOTICES.md differs from the repository"
    ]


def test_a_file_that_is_no_tar_archive(tmp_path: Path) -> None:
    broken = tmp_path / f"threatweaverlib-{VERSION}.tar.gz"
    broken.write_bytes(b"no archive")
    problems = sdist_problems(broken)
    assert len(problems) == 1
    assert problems[0].startswith("not a gzip-compressed tar archive")


def test_a_file_that_is_neither_wheel_nor_sdist(tmp_path: Path) -> None:
    other = tmp_path / "notes.txt"
    other.write_text("x", encoding="utf-8")
    assert check_dist.check([other], REPOSITORY) == [
        "notes.txt: neither a wheel nor a source distribution"
    ]


def test_two_source_distributions_are_rejected(tmp_path: Path) -> None:
    for platform in PLATFORMS:
        write_wheel(tmp_path, platform)
    write_sdist(tmp_path)
    write_sdist(tmp_path, version="0.1.1")
    problems = check_dist.check_complete(list(tmp_path.glob("*")))
    assert problems == ["2 source distributions, expected one"]


# -- the command line passes every option on -----------------------------------


def write_release(directory: Path) -> None:
    for platform in PLATFORMS:
        write_wheel(directory, platform)
    write_sdist(directory)


@pytest.mark.parametrize(
    ("options", "message"),
    [
        (["--tag", "0.2.0"], "tag '0.2.0' differs from the version in Cargo.toml"),
        (["--macos-target", "14.0"], "the deployment target is 14.0"),
        (["--complete"], "no wheel for win_arm64"),
    ],
)
def test_every_command_line_option_changes_the_result(
    options: list[str],
    message: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(check_dist.Repository, "cargo_version", cargo_version("0.1.0"))
    write_release(tmp_path)
    arguments = [str(tmp_path), "--root", str(ROOT)]
    good = ["--tag", "0.1.0", "--macos-target", "15.0", "--complete"]
    assert check_dist.main([*arguments, *good]) == 0
    capsys.readouterr()

    if options == ["--complete"]:
        # Completeness needs a missing file; the other options don't.
        (tmp_path / f"threatweaverlib-{VERSION}-cp312-abi3-win_arm64.whl").unlink()
        assert check_dist.main(arguments) == 0
        capsys.readouterr()
    assert check_dist.main([*arguments, *options]) == 1
    assert message in capsys.readouterr().err


# -- broken input is a problem, not a traceback --------------------------------


def test_a_record_line_that_is_no_csv_row_is_reported(tmp_path: Path) -> None:
    def change(lines: list[str]) -> None:
        lines.append("not a record line")

    problems = wheel_problems(write_wheel(tmp_path, change_record=change))
    assert any("RECORD" in problem for problem in problems)


@pytest.mark.parametrize("file", ["WHEEL", "METADATA"])
def test_metadata_that_is_no_text_is_reported(file: str, tmp_path: Path) -> None:
    def change(members: Members) -> None:
        members[f"{DIST_INFO}/{file}"] = b"\xff\xfe"

    problems = wheel_problems(write_wheel(tmp_path, change=change))
    assert any(file in problem for problem in problems)


def test_a_record_that_is_no_text_is_reported() -> None:
    record = f"{DIST_INFO}/RECORD"
    problems = check_dist.check_record({record: b"\xff\xfe"}, DIST_INFO)
    assert problems == [f"{record} is not UTF-8 text"]


def test_a_pkg_info_that_is_no_text_is_reported(tmp_path: Path) -> None:
    def change(members: Members) -> None:
        members["PKG-INFO"] = b"\xff\xfe"

    problems = sdist_problems(write_sdist(tmp_path, change))
    assert any("PKG-INFO" in problem for problem in problems)


def test_a_file_that_doesnt_exist_is_reported(tmp_path: Path) -> None:
    missing = tmp_path / f"threatweaverlib-{VERSION}-cp312-abi3-win_amd64.whl"
    problems = check_dist.check([missing], REPOSITORY)
    assert problems
    assert all(problem.startswith(missing.name) for problem in problems)
