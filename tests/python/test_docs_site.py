"""The documentation site: its versions (`scripts/docs_site.py`) and the links of
its pages to the repository."""

from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path
from typing import Any

import pytest

from helpers import ROOT, load_script

check_dist = load_script("check_dist")
prepare_release = load_script("prepare_release")
docs_site = load_script("docs_site")


def built(directory: Path, text: str) -> Path:
    """A made-up build of the documentation."""
    (directory / "guide").mkdir(parents=True)
    (directory / "index.html").write_text(text, encoding="utf-8")
    (directory / "guide" / "index.html").write_text(text, encoding="utf-8")
    (directory / ".buildinfo").write_text("hidden", encoding="utf-8")
    return directory


def assembled(tmp_path: Path, *versions: str) -> Path:
    archives = tmp_path / "archives"
    archives.mkdir()
    for version in versions:
        html = built(tmp_path / "html" / version, version)
        docs_site.pack(html, archives / f"docs-{version}.zip")
    site = tmp_path / "site"
    docs_site.assemble(built(tmp_path / "main", "main"), archives, site)
    return site


def shown(site: Path, directory: str) -> str:
    return (site / directory / "guide" / "index.html").read_text(encoding="utf-8")


def entries_of(site: Path) -> list[dict[str, Any]]:
    return json.loads((site / "versions.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("versions", "stable"),
    [
        ([], "main"),
        (["1.0.0-rc.1"], "1.0.0-rc.1"),
        (["1.0.0-rc.2", "1.0.0-rc.10"], "1.0.0-rc.10"),
        (["1.0.0-rc.1", "1.0.0"], "1.0.0"),
        (["1.0.0", "1.1.0-rc.1"], "1.0.0"),
        (["1.9.0", "1.10.0", "1.0.0"], "1.10.0"),
    ],
)
def test_stable_is_the_newest_final_release_or_what_comes_closest(
    tmp_path: Path, versions: list[str], stable: str
) -> None:
    site = assembled(tmp_path, *versions)
    assert shown(site, "stable") == stable
    assert shown(site, "latest") == "main"
    assert {path.name for path in site.iterdir()} == {
        "index.html",
        "latest",
        "stable",
        "versions.json",
        *versions,
    }
    for version in versions:
        assert shown(site, version) == version


def test_the_switcher_lists_main_and_the_newest_release_first(tmp_path: Path) -> None:
    site = assembled(tmp_path, "1.0.0", "1.1.0-rc.1", "1.0.0-rc.1")
    assert entries_of(site) == [
        {
            "name": "latest (main)",
            "version": "latest",
            "url": "/ThreatWeaver/latest/",
        },
        {
            "name": "1.1.0-rc.1",
            "version": "1.1.0-rc.1",
            "url": "/ThreatWeaver/1.1.0-rc.1/",
        },
        {
            "name": "1.0.0 (stable)",
            "version": "1.0.0",
            "url": "/ThreatWeaver/stable/",
            "preferred": True,
        },
        {
            "name": "1.0.0-rc.1",
            "version": "1.0.0-rc.1",
            "url": "/ThreatWeaver/1.0.0-rc.1/",
        },
    ]


def test_no_banner_leads_to_a_pre_release(tmp_path: Path) -> None:
    site = assembled(tmp_path, "1.0.0-rc.1")
    assert not any("preferred" in entry for entry in entries_of(site))


def test_a_new_site_has_nothing_of_the_old_one(tmp_path: Path) -> None:
    site = assembled(tmp_path, "1.0.0")
    empty = tmp_path / "empty"
    empty.mkdir()
    docs_site.assemble(tmp_path / "main", empty, site)
    assert not (site / "1.0.0").exists()


def test_the_archive_has_the_same_bytes_and_no_hidden_file(tmp_path: Path) -> None:
    first, second = tmp_path / "docs-1.0.0.zip", tmp_path / "again.zip"
    docs_site.pack(built(tmp_path / "one", "text"), first)
    docs_site.pack(built(tmp_path / "two", "text"), second)
    assert first.read_bytes() == second.read_bytes()
    with zipfile.ZipFile(first) as archive:
        assert archive.namelist() == ["guide/index.html", "index.html"]


@pytest.mark.parametrize("name", ["docs-1.0.zip", "docs-v1.0.0.zip", "1.0.0.zip"])
def test_an_archive_without_a_release_version_is_refused(
    tmp_path: Path, name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    main = built(tmp_path / "main", "main")
    archives = tmp_path / "archives"
    docs_site.pack(main, archives / name)
    arguments = ["assemble", str(main), str(archives), str(tmp_path / "site")]
    assert docs_site.main(arguments) == 1
    assert capsys.readouterr().err == f"'{name}' is not named docs-<version>.zip\n"


def test_documentation_without_a_start_page_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    archives = tmp_path / "archives"
    archives.mkdir()
    assert docs_site.main(["archive", str(empty), str(tmp_path / "docs.zip")]) == 1
    site = str(tmp_path / "site")
    assert docs_site.main(["assemble", str(empty), str(archives), site]) == 1
    message = f"{empty} has no index.html\n"
    assert capsys.readouterr().err == message * 2
    with zipfile.ZipFile(archives / "docs-1.0.0.zip", "w"):
        pass
    main = built(tmp_path / "main", "main")
    assert docs_site.main(["assemble", str(main), str(archives), site]) == 1
    assert capsys.readouterr().err == "docs-1.0.0.zip has no index.html\n"


def test_the_pages_link_to_files_that_are_in_the_repository() -> None:
    # Sphinx checks the links between the pages, but not these.
    pages = sorted((ROOT / "docs" / "site").rglob("*.md"))
    links = {
        (page.name, target)
        for page in pages
        for target in re.findall(r"\]\(repo:([^)]+)\)", page.read_text("utf-8"))
    }
    assert ("licenses.md", "THIRD-PARTY-NOTICES.md") in links
    assert {link for link in links if not (ROOT / link[1]).exists()} == set()
