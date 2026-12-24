"""Check built wheels and source distributions before they are published.

Usage:
    python scripts/check_dist.py [<file or directory>...] [--tag TAG]
        [--macos-target X.Y] [--complete]

The default path is `dist`. A directory stands for the wheels (`*.whl`) and
source distributions (`*.tar.gz`) in it. Every problem is printed, and the exit
code is 1 if there is one. Checks (chapter 7.2, ADR-0025, ADR-0026):

- wheels: the file name and the `WHEEL` tags (`cp312-abi3`, a platform of the
  matrix, macOS with the deployment target), the metadata (name, version,
  `Requires-Python`, license), `RECORD` (every file listed with its hash and
  size), the package (every module of `python/threatweaver`, the stubs,
  `py.typed`, one native module for the platform), the license texts (the same
  bytes as in the repository), the Cargo SBOM, nothing else, and the size;
- source distributions: the name and version in the file name and in
  `PKG-INFO`, one top directory, the files the build needs (every file of
  `src/`, `resources/`, `licenses/` and `python/threatweaver`, with the same
  bytes), nothing else;
- `--tag`: the tag is a release version (`X.Y.Z` or `X.Y.Z-alpha|beta|rc.N`),
  equal to the version in `Cargo.toml`, and every file has its PEP 440 form;
- `--complete`: all eight wheels of the matrix and one source distribution.

Needs only the standard library.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import json
import re
import sys
import tarfile
import tomllib
import zipfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from email.message import Message
from email.parser import Parser
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
# The import package, and the distribution name. Wheel and sdist file names
# carry the name normalized (lowercase, runs of `-_.` as `_`), METADATA as
# given in pyproject.toml.
PACKAGE = "threatweaver"
with (ROOT / "pyproject.toml").open("rb") as pyproject:
    NAME = str(tomllib.load(pyproject)["project"]["name"])
FILE_NAME = re.sub(r"[-_.]+", "_", NAME).lower()
PYTHON_TAG = "cp312"
ABI_TAG = "abi3"
REQUIRES_PYTHON = ">=3.12"
LICENSE_EXPRESSION = "Apache-2.0"
# A wheel above this size most likely bundles something by accident (the
# Linux x86_64 wheel is about 16 MB).
MAX_WHEEL_BYTES = 25 * 1000 * 1000

# Platform tags of the matrix (ADR-0025). macOS carries the deployment target.
LINUX_PLATFORMS = (
    "manylinux_2_28_x86_64",
    "manylinux_2_28_aarch64",
    "musllinux_1_2_x86_64",
    "musllinux_1_2_aarch64",
)
WINDOWS_PLATFORMS = ("win_amd64", "win_arm64")
MACOS_PLATFORM = re.compile(r"macosx_(\d+)_(\d+)_(arm64|x86_64)")
MATRIX_SIZE = len(LINUX_PLATFORMS) + len(WINDOWS_PLATFORMS) + 2

# License files of the wheel, relative to `<dist-info>/licenses/`, and their
# source in the repository (`license-files` in pyproject.toml).
TOP_LICENSE_FILES = ("LICENSE", "THIRD-PARTY-NOTICES.md", "THIRD-PARTY-LICENSES.md")

# Files at the top of the source distribution, next to the directories below.
SDIST_TOP_FILES = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        "pyproject.toml",
        "README.md",
        "PKG-INFO",
        *TOP_LICENSE_FILES,
    }
)
# Directories of the source distribution whose files must all be there, with
# the same bytes as in the repository.
SDIST_TREES = ("src", "resources", "licenses", "python/threatweaver")

# A number of a SemVer version has no leading zero. Cargo refuses it, too.
NUMBER = r"(0|[1-9][0-9]*)"
TAG_PATTERN = re.compile(
    rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-(alpha|beta|rc)\.{NUMBER})?"
)
PRE_RELEASE = {"alpha": "a", "beta": "b", "rc": "rc"}


@dataclass(frozen=True)
class Repository:
    """The files of the repository that the artifacts are compared with."""

    root: Path

    def python_modules(self) -> dict[str, bytes]:
        """The package files a wheel must contain, by their path in it."""
        package = self.root / "python"
        return {
            path.relative_to(package).as_posix(): path.read_bytes()
            for path in sorted((package / PACKAGE).rglob("*"))
            if path.is_file() and is_source_file(path)
        }

    def license_files(self) -> dict[str, bytes]:
        """The license files of a wheel, relative to `licenses/` in dist-info."""
        files = {name: (self.root / name).read_bytes() for name in TOP_LICENSE_FILES}
        for path in sorted((self.root / "licenses").iterdir()):
            if path.is_file():
                files[f"licenses/{path.name}"] = path.read_bytes()
        return files

    def sdist_files(self) -> dict[str, bytes]:
        """The files of the trees a source distribution must contain."""
        files: dict[str, bytes] = {}
        for tree in SDIST_TREES:
            for path in sorted((self.root / tree).rglob("*")):
                if path.is_file() and is_source_file(path):
                    files[path.relative_to(self.root).as_posix()] = path.read_bytes()
        return files

    def cargo_version(self) -> str:
        with (self.root / "Cargo.toml").open("rb") as file:
            return str(tomllib.load(file)["package"]["version"])


def is_source_file(path: Path) -> bool:
    """False for bytecode and native modules that `maturin develop` leaves in
    the working tree."""
    return "__pycache__" not in path.parts and path.suffix not in {
        ".so",
        ".pyd",
        ".dll",
        ".dylib",
    }


def pep440_version(tag: str) -> str | None:
    """The PEP 440 form of a release tag, or None if it isn't one."""
    match = TAG_PATTERN.fullmatch(tag)
    if match is None:
        return None
    major, minor, patch, label, number = match.groups()
    version = f"{major}.{minor}.{patch}"
    if label is not None:
        version += f"{PRE_RELEASE[label]}{number}"
    return version


def record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def parse_metadata(text: str) -> Message:
    return Parser().parsestr(text)


def decode(member: str, data: bytes, problems: list[str]) -> str | None:
    """The text of a metadata file, or None after noting that it isn't UTF-8."""
    try:
        return data.decode()
    except UnicodeDecodeError:
        problems.append(f"{member} is not UTF-8 text")
        return None


@dataclass(frozen=True)
class WheelName:
    name: str
    version: str
    python: str
    abi: str
    platform: str


def parse_wheel_name(filename: str) -> WheelName | None:
    parts = filename.removesuffix(".whl").split("-")
    if not filename.endswith(".whl") or len(parts) != 5:
        return None
    return WheelName(*parts)


def check_platform(platform: str, macos_target: str | None) -> list[str]:
    if platform in LINUX_PLATFORMS or platform in WINDOWS_PLATFORMS:
        return []
    match = MACOS_PLATFORM.fullmatch(platform)
    if match is None:
        return [f"platform tag '{platform}' is not in the platform matrix"]
    if macos_target is not None:
        major, minor = match.group(1), match.group(2)
        target_major, _, target_minor = macos_target.partition(".")
        if (major, minor) != (target_major, target_minor or "0"):
            return [
                f"platform tag '{platform}' has macOS {major}.{minor}, "
                f"the deployment target is {macos_target}"
            ]
    return []


def native_module(platform: str) -> str:
    if platform.startswith("win_"):
        return f"{PACKAGE}/_core.pyd"
    return f"{PACKAGE}/_core.abi3.so"


def check_wheel(
    path: Path,
    repository: Repository,
    expected_version: str | None = None,
    macos_target: str | None = None,
    max_bytes: int = MAX_WHEEL_BYTES,
) -> list[str]:
    """The problems of one wheel (empty if it is fine)."""
    problems: list[str] = []
    name = parse_wheel_name(path.name)
    if name is None:
        return [f"'{path.name}' is not a wheel file name"]
    if name.name != FILE_NAME:
        problems.append(f"distribution name '{name.name}', expected '{FILE_NAME}'")
    if (name.python, name.abi) != (PYTHON_TAG, ABI_TAG):
        problems.append(
            f"tag '{name.python}-{name.abi}', expected '{PYTHON_TAG}-{ABI_TAG}'"
        )
    problems += check_platform(name.platform, macos_target)
    if expected_version is not None and name.version != expected_version:
        problems.append(f"version {name.version}, expected {expected_version}")
    size = path.stat().st_size
    if size > max_bytes:
        problems.append(f"{size} bytes, more than the limit of {max_bytes}")

    try:
        archive = zipfile.ZipFile(path)
    except zipfile.BadZipFile as error:
        return [*problems, f"not a zip file: {error}"]
    with archive:
        members = {
            info.filename: archive.read(info)
            for info in archive.infolist()
            if not info.is_dir()
        }
    dist_info = f"{FILE_NAME}-{name.version}.dist-info"
    problems += check_wheel_metadata(members, dist_info, name)
    problems += check_record(members, dist_info)

    expected: dict[str, bytes | None] = {
        module: data for module, data in repository.python_modules().items()
    }
    expected[native_module(name.platform)] = None
    for license_name, data in repository.license_files().items():
        expected[f"{dist_info}/licenses/{license_name}"] = data
    for member, data in sorted(expected.items()):
        if member not in members:
            problems.append(f"missing {member}")
        elif data is not None and members[member] != data:
            problems.append(f"{member} differs from the repository")

    sboms = [member for member in members if member.startswith(f"{dist_info}/sboms/")]
    if not sboms:
        problems.append(f"missing the Cargo SBOM in {dist_info}/sboms/")
    for sbom in sboms:
        problems += check_sbom(sbom, members[sbom])

    known = {
        *expected,
        *sboms,
        f"{dist_info}/METADATA",
        f"{dist_info}/WHEEL",
        f"{dist_info}/RECORD",
    }
    problems += [
        f"unexpected file {member}" for member in sorted(members) if member not in known
    ]
    return problems


def check_wheel_metadata(
    members: dict[str, bytes], dist_info: str, name: WheelName
) -> list[str]:
    problems: list[str] = []
    wheel_name = f"{dist_info}/WHEEL"
    wheel = members.get(wheel_name)
    if wheel is None:
        problems.append(f"missing {wheel_name}")
    elif (text := decode(wheel_name, wheel, problems)) is not None:
        fields = parse_metadata(text)
        tags = fields.get_all("Tag") or []
        expected_tag = f"{name.python}-{name.abi}-{name.platform}"
        if tags != [expected_tag]:
            problems.append(f"WHEEL tags {tags}, expected ['{expected_tag}']")
        if fields.get("Root-Is-Purelib") != "false":
            problems.append("WHEEL must have 'Root-Is-Purelib: false'")
    metadata_name = f"{dist_info}/METADATA"
    metadata = members.get(metadata_name)
    if metadata is None:
        problems.append(f"missing {metadata_name}")
        return problems
    text = decode(metadata_name, metadata, problems)
    if text is None:
        return problems
    fields = parse_metadata(text)
    for field, expected in (
        ("Name", NAME),
        ("Version", name.version),
        ("Requires-Python", REQUIRES_PYTHON),
        ("License-Expression", LICENSE_EXPRESSION),
    ):
        if fields.get(field) != expected:
            problems.append(
                f"METADATA {field} is {fields.get(field)!r}, expected {expected!r}"
            )
    return problems


def check_record(members: dict[str, bytes], dist_info: str) -> list[str]:
    record_name = f"{dist_info}/RECORD"
    record = members.get(record_name)
    if record is None:
        return [f"missing {record_name}"]
    problems: list[str] = []
    text = decode(record_name, record, problems)
    if text is None:
        return problems
    listed: set[str] = set()
    for number, row in enumerate(csv.reader(text.splitlines()), start=1):
        if not row:
            continue
        if len(row) != 3:
            problems.append(f"RECORD line {number} is not 'path,hash,size'")
            continue
        member, digest, size = row
        listed.add(member)
        if member == record_name:
            continue
        data = members.get(member)
        if data is None:
            problems.append(f"RECORD lists {member}, which is missing")
        elif digest != record_hash(data) or size != str(len(data)):
            problems.append(f"RECORD has the wrong hash or size for {member}")
    problems += [
        f"{member} is not in RECORD"
        for member in sorted(members)
        if member not in listed
    ]
    return problems


def check_sbom(member: str, data: bytes) -> list[str]:
    try:
        document: object = json.loads(data)
    except ValueError:
        return [f"{member} is not JSON"]
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        return [f"{member} is not a CycloneDX SBOM"]
    return []


def check_sdist(
    path: Path, repository: Repository, expected_version: str | None = None
) -> list[str]:
    """The problems of one source distribution (empty if it is fine)."""
    problems: list[str] = []
    match = re.fullmatch(rf"{FILE_NAME}-(.+)\.tar\.gz", path.name)
    if match is None:
        return [f"'{path.name}' is not a source distribution name"]
    version = match.group(1)
    if expected_version is not None and version != expected_version:
        problems.append(f"version {version}, expected {expected_version}")
    top = f"{FILE_NAME}-{version}"
    try:
        with tarfile.open(path, "r:gz") as archive:
            members: dict[str, bytes] = {}
            for info in archive.getmembers():
                if info.isdir():
                    continue
                file = archive.extractfile(info) if info.isfile() else None
                members[info.name] = file.read() if file is not None else b""
    except (tarfile.TarError, OSError) as error:
        return [*problems, f"not a gzip-compressed tar archive: {error}"]

    relative: dict[str, bytes] = {}
    for member, data in members.items():
        parts = PurePosixPath(member).parts
        if len(parts) < 2 or parts[0] != top:
            problems.append(f"{member} is outside the top directory {top}/")
            continue
        relative[PurePosixPath(*parts[1:]).as_posix()] = data

    pkg_info = relative.get("PKG-INFO")
    if pkg_info is not None:
        text = decode("PKG-INFO", pkg_info, problems)
        fields = parse_metadata(text) if text is not None else None
        for field, expected_value in (("Name", NAME), ("Version", version)):
            if fields is not None and fields.get(field) != expected_value:
                problems.append(
                    f"PKG-INFO {field} is {fields.get(field)!r}, "
                    f"expected {expected_value!r}"
                )
    expected: dict[str, bytes | None] = {file: None for file in SDIST_TOP_FILES}
    expected.update(repository.sdist_files())
    for license_name in TOP_LICENSE_FILES:
        expected[license_name] = (repository.root / license_name).read_bytes()
    for member, data in sorted(expected.items()):
        if member not in relative:
            problems.append(f"missing {member}")
        elif data is not None and relative[member] != data:
            problems.append(f"{member} differs from the repository")
    problems += [
        f"unexpected file {member}"
        for member in sorted(relative)
        if member not in expected
    ]
    return problems


def check_complete(paths: Sequence[Path]) -> list[str]:
    wheels = [parse_wheel_name(path.name) for path in paths if path.suffix == ".whl"]
    platforms = sorted(name.platform for name in wheels if name is not None)
    sdists = [path for path in paths if path.name.endswith(".tar.gz")]
    problems: list[str] = []
    expected = set(LINUX_PLATFORMS) | set(WINDOWS_PLATFORMS)
    for platform in sorted(expected - set(platforms)):
        problems.append(f"no wheel for {platform}")
    for architecture in ("arm64", "x86_64"):
        if not any(
            (match := MACOS_PLATFORM.fullmatch(platform))
            and match.group(3) == architecture
            for platform in platforms
        ):
            problems.append(f"no wheel for macOS {architecture}")
    if len(platforms) != len(set(platforms)):
        problems.append(f"more than one wheel per platform: {platforms}")
    if len(platforms) > MATRIX_SIZE:
        problems.append(f"{len(platforms)} wheels, the matrix has {MATRIX_SIZE}")
    if len(sdists) != 1:
        problems.append(f"{len(sdists)} source distributions, expected one")
    return problems


def collect(paths: Iterable[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files += sorted(path.glob("*.whl")) + sorted(path.glob("*.tar.gz"))
        else:
            files.append(path)
    return files


def check(
    paths: Iterable[Path],
    repository: Repository,
    tag: str | None = None,
    macos_target: str | None = None,
    complete: bool = False,
) -> list[str]:
    """All problems, each prefixed with the file it concerns."""
    files = collect(paths)
    problems: list[str] = []
    expected_version: str | None = None
    if tag is not None:
        expected_version = pep440_version(tag)
        if expected_version is None:
            problems.append(
                f"tag '{tag}' is not a release version "
                "(X.Y.Z or X.Y.Z-alpha.N, -beta.N, -rc.N)"
            )
        cargo = repository.cargo_version()
        if cargo != tag:
            problems.append(
                f"tag '{tag}' differs from the version in Cargo.toml ({cargo})"
            )
    if not files:
        problems.append("no wheel or source distribution found")
    for file in files:
        if not file.is_file():
            found = ["no such file"]
        elif file.name.endswith(".whl"):
            found = check_wheel(file, repository, expected_version, macos_target)
        elif file.name.endswith(".tar.gz"):
            found = check_sdist(file, repository, expected_version)
        else:
            found = ["neither a wheel nor a source distribution"]
        problems += [f"{file.name}: {problem}" for problem in found]
    if complete:
        problems += check_complete(files)
    return problems


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check built wheels and source distributions."
    )
    parser.add_argument(
        "paths", nargs="*", type=Path, default=[Path("dist")], help="default: dist"
    )
    parser.add_argument("--tag", help="the release tag the files must match")
    parser.add_argument("--macos-target", help="the macOS deployment target, e.g. 15.0")
    parser.add_argument(
        "--complete", action="store_true", help="require every wheel of the matrix"
    )
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    options = parser.parse_args(arguments)
    problems = check(
        options.paths,
        Repository(options.root),
        tag=options.tag,
        macos_target=options.macos_target,
        complete=options.complete,
    )
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        print(f"{len(problems)} problem(s)", file=sys.stderr)
        return 1
    for file in collect(options.paths):
        print(f"ok: {file.name} ({file.stat().st_size / 1e6:.1f} MB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
