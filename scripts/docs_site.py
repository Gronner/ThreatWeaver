#!/usr/bin/env python3
"""Pack and assemble the documentation site (ADR-0034, chapter 7.2).

    python scripts/docs_site.py archive <html> <docs-VERSION.zip>
    python scripts/docs_site.py assemble <html> <directory of archives> <site>

`archive` packs the built documentation of a release into the file that is
attached to the GitHub release. The same input gives the same bytes.

`assemble` writes the whole site from the documentation of `main` and the
archives of the releases (`docs-<version>.zip`):

- `latest/` is the documentation of `main`;
- `<version>/` is the one of each release;
- `stable/` is a copy of the newest final release, without one of the newest
  pre-release, and without any release of `latest/`;
- `versions.json` lists the versions for the switcher of the theme. Released
  documentation reads this file, too, so its format must stay compatible;
- `index.html` leads to `stable/`.

Needs only the standard library.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import zipfile
from collections.abc import Sequence
from pathlib import Path

import check_dist
from prepare_release import sort_key

# The path of the site on its host. The switcher needs links that work from
# every page.
SITE_PATH = "/ThreatWeaver/"
# The earliest time a zip archive can hold.
ARCHIVE_TIME = (1980, 1, 1, 0, 0, 0)

ROOT_PAGE = """\
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <title>ThreatWeaver documentation</title>
    <meta http-equiv="refresh" content="0; url=stable/">
  </head>
  <body><p>Go to the <a href="stable/">documentation</a>.</p></body>
</html>
"""


class SiteError(Exception):
    """The site can't be packed or assembled."""


def version_of(archive: Path) -> str:
    """The version in the name `docs-<version>.zip`."""
    version = archive.name.removeprefix("docs-").removesuffix(".zip")
    if (
        archive.name != f"docs-{version}.zip"
        or check_dist.TAG_PATTERN.fullmatch(version) is None
    ):
        raise SiteError(f"'{archive.name}' is not named docs-<version>.zip")
    return version


def pack(html: Path, archive: Path) -> None:
    if not (html / "index.html").is_file():
        raise SiteError(f"{html} has no index.html")
    archive.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as file:
        for path in sorted(html.rglob("*")):
            name = path.relative_to(html)
            # Sphinx only needs its hidden files to build again.
            if path.is_file() and not any(part.startswith(".") for part in name.parts):
                info = zipfile.ZipInfo(name.as_posix(), ARCHIVE_TIME)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                file.writestr(info, path.read_bytes())


def is_final(version: str) -> bool:
    return "-" not in version


def stable_version(versions: Sequence[str]) -> str | None:
    """The version that `stable/` shows, or None if there is no release."""
    final = [version for version in versions if is_final(version)]
    return max(final or versions, key=sort_key, default=None)


def switcher_entries(versions: Sequence[str]) -> list[dict[str, str | bool]]:
    """The content of `versions.json`: `main` first, then the newest release."""
    stable = stable_version(versions)
    entries: list[dict[str, str | bool]] = [
        {"name": "latest (main)", "version": "latest", "url": f"{SITE_PATH}latest/"}
    ]
    for version in sorted(versions, key=sort_key, reverse=True):
        entry: dict[str, str | bool] = {
            "name": version,
            "version": version,
            "url": f"{SITE_PATH}{version}/",
        }
        # The theme shows a banner that leads to the preferred version on all
        # others. A pre-release is no version to lead users to.
        if version == stable and is_final(version):
            entry |= {
                "name": f"{version} (stable)",
                "url": f"{SITE_PATH}stable/",
                "preferred": True,
            }
        entries.append(entry)
    return entries


def assemble(latest: Path, archives: Path, site: Path) -> list[str]:
    """Write the site and return the versions of the releases in it."""
    if not (latest / "index.html").is_file():
        raise SiteError(f"{latest} has no index.html")
    releases = {version_of(path): path for path in archives.glob("*.zip")}
    if site.exists():
        shutil.rmtree(site)
    shutil.copytree(latest, site / "latest")
    for version, path in releases.items():
        with zipfile.ZipFile(path) as file:
            file.extractall(site / version)
        if not (site / version / "index.html").is_file():
            raise SiteError(f"{path.name} has no index.html")
    versions = sorted(releases, key=sort_key)
    shutil.copytree(site / (stable_version(versions) or "latest"), site / "stable")
    (site / "versions.json").write_text(
        json.dumps(switcher_entries(versions), indent=2) + "\n", encoding="utf-8"
    )
    (site / "index.html").write_text(ROOT_PAGE, encoding="utf-8")
    return versions


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pack and assemble the docs.")
    commands = parser.add_subparsers(dest="command", required=True)
    archive = commands.add_parser("archive", help="pack the docs of a release")
    archive.add_argument("html", type=Path)
    archive.add_argument("archive", type=Path)
    whole = commands.add_parser("assemble", help="write the site with all versions")
    whole.add_argument("latest", type=Path)
    whole.add_argument("archives", type=Path)
    whole.add_argument("site", type=Path)
    options = parser.parse_args(arguments)
    try:
        if options.command == "archive":
            pack(options.html, options.archive)
            print(f"wrote {options.archive}")
        else:
            versions = assemble(options.latest, options.archives, options.site)
            print(f"stable: {stable_version(versions) or 'latest'}")
            print(f"releases: {', '.join(versions) or 'none'}")
    except (SiteError, zipfile.BadZipFile) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
