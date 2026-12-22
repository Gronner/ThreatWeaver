#!/usr/bin/env python3
"""Add the bundled components that aren't Rust crates to a CycloneDX SBOM.

    scripts/merge_sbom.py sbom.json

cargo-cyclonedx lists the Rust crates only. `resources/sbom-components.json`
lists what else the wheel bundles (diagraph and what is inside its WebAssembly
module, the fonts). This script appends those components to the SBOM in place
and makes them dependencies of the root component, so Dependency-Track shows
them as parts of ThreatWeaver.

Before it merges, it checks the list against the repository, and fails if a
version or checksum doesn't match the files, or a bundled font isn't listed:

- an `x-files` entry (a path and a SHA-256) must match the file on disk,
- every font file in `resources/fonts/` must be in some `x-files`,
- the diagraph version must be the one in its `typst.toml`, its archive
  checksum and the versions of what is inside it must be in its `SOURCE.md`
  (as whole versions: `2.7` doesn't match `2.7.5`),
- the version of a component must be the same in its bom-ref, purl and CPE,
- every font version must appear in `resources/fonts/FONTS.md`.

Python 3.11 or newer, no other dependencies.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
COMPONENTS = ROOT / "resources" / "sbom-components.json"
FONT_DIRECTORY = ROOT / "resources" / "fonts"
DIAGRAPH_DIRECTORY = ROOT / "resources" / "packages" / "diagraph-0.3.8"

Component = dict[str, Any]


def walk(components: list[Component]):
    for component in components:
        yield component
        yield from walk(component.get("components", []))


def whole_version(before: str, version: str) -> re.Pattern[str]:
    """`before` and then `version`, and nothing that continues the version.

    `2.7` isn't in `2.7.5`, `2.7.5` isn't in `2.7.5-rc1` or `2.7.55`, but a
    full stop at the end of a sentence is fine.
    """
    return re.compile(re.escape(before) + re.escape(version) + r"(?!\.?[\w-])")


def mentions(text: str, name: str, version: str) -> bool:
    """Does the text say `name version`, as a whole version (not a prefix)?"""
    pattern = whole_version(f"{name} ", version)
    return re.search(rf"\b{pattern.pattern}", text, re.IGNORECASE) is not None


def cpe_version(cpe: str) -> str | None:
    """The version field of a CPE 2.3 string, or None if it isn't one."""
    parts = cpe.split(":")
    if len(parts) < 6 or parts[:2] != ["cpe", "2.3"]:
        return None
    return parts[5]


def identifier_problems(component: Component) -> list[str]:
    """The version must be the same in the bom-ref, the purl and the CPE.

    Dependency-Track matches on the purl and the CPE, so an entry where only
    one of them was updated would be matched against the wrong version.
    """
    version = component.get("version")
    if not version:
        return []
    name = component.get("name", "<no name>")
    problems: list[str] = []
    for field in ("bom-ref", "purl"):
        value = component.get(field)
        if value is None:
            continue
        if field == "purl":
            # Without the qualifiers (`?`) and the subpath (`#`), which can
            # have an `@` of their own, the purl ends with `@version`.
            value = value.split("?")[0].split("#")[0]
        if not value.endswith(f"@{version}"):
            problems.append(f"{name}: {field} doesn't have the version {version}")
    cpe = component.get("cpe")
    if cpe is not None and cpe_version(cpe) != version:
        problems.append(f"{name}: cpe doesn't have the version {version}")
    return problems


def problems_of(components: list[Component]) -> list[str]:
    problems: list[str] = []
    seen: set[str] = set()
    covered: set[Path] = set()
    for component in walk(components):
        name = component.get("name", "<no name>")
        problems.extend(identifier_problems(component))
        for key in ("type", "bom-ref", "name", "licenses", "purl"):
            if key not in component:
                problems.append(f"{name}: missing '{key}'")
        reference = component.get("bom-ref")
        if reference in seen:
            problems.append(f"{name}: duplicate bom-ref '{reference}'")
        seen.add(str(reference))
        for entry in component.get("x-files", []):
            path = ROOT / entry["path"]
            covered.add(path)
            if not path.is_file():
                problems.append(f"{name}: {entry['path']} doesn't exist")
            elif hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
                problems.append(f"{name}: SHA-256 of {entry['path']} has changed")

    for path in sorted(FONT_DIRECTORY.glob("*.[ot]tf")):
        if path not in covered:
            problems.append(f"{path.relative_to(ROOT)} isn't in {COMPONENTS.name}")

    by_name = {component.get("name"): component for component in components}
    diagraph = by_name.get("diagraph")
    if diagraph is None:
        problems.append("diagraph isn't listed")
    else:
        manifest = tomllib.loads(
            (DIAGRAPH_DIRECTORY / "typst.toml").read_text(encoding="utf-8")
        )
        if manifest["package"]["version"] != diagraph.get("version"):
            problems.append(
                f"diagraph is {diagraph.get('version')} in the list, "
                f"{manifest['package']['version']} in its typst.toml"
            )
        source = (DIAGRAPH_DIRECTORY / "SOURCE.md").read_text(encoding="utf-8")
        for entry in diagraph.get("hashes", []):
            if entry["content"] not in source:
                problems.append("the checksum of diagraph isn't in its SOURCE.md")
        for nested in diagraph.get("components", []):
            version = nested.get("version")
            if version and not mentions(source, nested["name"], version):
                problems.append(f"{nested['name']} {version} isn't in SOURCE.md")
    fonts_text = (FONT_DIRECTORY / "FONTS.md").read_text(encoding="utf-8")
    for name in ("Libertinus Serif", "Source Sans 3", "DejaVu Sans Mono"):
        font = by_name.get(name)
        if font is None:
            problems.append(f"{name} isn't listed")
        elif not re.search(
            rf"\| {re.escape(name)} \| {re.escape(font['version'])} \|", fonts_text
        ):
            problems.append(f"{name} {font['version']} isn't in FONTS.md")
    return problems


def prepared(component: Component) -> Component:
    """The component as it goes into the SBOM: x-files become properties."""
    result = {key: value for key, value in component.items() if key != "x-files"}
    if "x-files" in component:
        result["properties"] = [
            {
                "name": "threatweaver:file",
                "value": f"{entry['sha256']}  {entry['path']}",
            }
            for entry in component["x-files"]
        ]
    if "components" in component:
        result["components"] = [prepared(nested) for nested in component["components"]]
    return result


def merge(sbom: dict[str, Any], components: list[Component]) -> None:
    existing = {component["bom-ref"] for component in walk(sbom["components"])}
    for component in walk(components):
        if component["bom-ref"] in existing:
            sys.exit(f"{component['bom-ref']} is in the SBOM already")
    root = sbom["metadata"]["component"]["bom-ref"]
    sbom["components"].extend(prepared(component) for component in components)
    dependencies = sbom.setdefault("dependencies", [])
    for entry in dependencies:
        if entry["ref"] == root:
            entry["dependsOn"] = entry.get("dependsOn", []) + [
                component["bom-ref"] for component in components
            ]
            break
    else:
        sys.exit(f"the SBOM has no dependencies entry for {root}")
    for component in walk(components):
        dependencies.append(
            {
                "ref": component["bom-ref"],
                "dependsOn": [
                    nested["bom-ref"] for nested in component.get("components", [])
                ],
            }
        )


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    path = Path(sys.argv[1])
    components: list[Component] = json.loads(COMPONENTS.read_text(encoding="utf-8"))[
        "components"
    ]
    problems = problems_of(components)
    if problems:
        sys.exit("\n".join(f"{COMPONENTS.name}: {problem}" for problem in problems))
    sbom = json.loads(path.read_text(encoding="utf-8"))
    merge(sbom, components)
    path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    count = sum(1 for _ in walk(components))
    print(f"added {count} components to {path}")


if __name__ == "__main__":
    main()
