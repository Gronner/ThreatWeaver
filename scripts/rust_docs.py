#!/usr/bin/env python3
"""Build the documentation of the Rust core for the site (ADR-0034, chapter 7.2).

    python scripts/rust_docs.py build
    python scripts/rust_docs.py add <html>

`build` runs `cargo doc` with private items. It fails for everything that rustdoc
warns of, such as a broken link, and for a type or function without documentation that
is reachable from outside the crate. The lint `missing_docs` doesn't see the others,
e.g. a `pub` function in a private module. It can't leave out fields and variants,
whose names often say enough, so its warnings about them are dropped here.

`add` copies the result into the internal API of the built site, and checks that the
links of that section to it lead somewhere. Sphinx can't check them.

Needs only the standard library.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
# Of its own, so that nothing else that `cargo doc` wrote gets into the site.
OUTPUT = ROOT / "target" / "docs" / "rust"

# With the article that rustc puts in front.
WITHOUT_DOCS = (
    "missing documentation for a struct field",
    "missing documentation for a variant",
)


def problems(lines: Iterable[str]) -> list[str]:
    """What rustdoc reports, from the JSON messages of cargo."""
    found: list[str] = []
    for line in lines:
        entry: dict[str, Any] = json.loads(line)
        if entry["reason"] != "compiler-message":
            continue
        message = entry["message"]
        if message["message"] not in WITHOUT_DOCS:
            found.append(message["rendered"])
    return found


def build() -> int:
    if OUTPUT.exists():
        shutil.rmtree(OUTPUT)
    result = subprocess.run(
        [
            *("cargo", "doc", "--locked", "--no-deps", "--document-private-items"),
            *("--message-format", "json"),
        ],
        cwd=ROOT,
        env={
            **os.environ,
            "RUSTDOCFLAGS": "-W missing_docs",
            "CARGO_TARGET_DIR": str(OUTPUT),
            # What other builds have compiled is used again.
            "CARGO_BUILD_BUILD_DIR": str(ROOT / "target"),
        },
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        check=False,
    )
    found = problems(result.stdout.splitlines())
    for problem in found:
        print(problem, file=sys.stderr)
    return 1 if found or result.returncode != 0 else 0


def broken_links(section: Path) -> list[str]:
    """The links of the pages of a section into `rust/` that lead nowhere."""
    found: list[str] = []
    for page in sorted(section.glob("*.html")):
        text = page.read_text(encoding="utf-8")
        for link in sorted(set(re.findall(r'href="(rust/[^"]*)"', text))):
            path, _, anchor = link.partition("#")
            target = section / path
            if not target.is_file() or (
                anchor and f'id="{anchor}"' not in target.read_text(encoding="utf-8")
            ):
                found.append(f"{page.name}: {link} leads nowhere")
    return found


def add(html: Path) -> int:
    section = html / "internal"
    shutil.copytree(OUTPUT / "doc", section / "rust")
    found = broken_links(section)
    for problem in found:
        print(problem, file=sys.stderr)
    return 1 if found else 0


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Document the Rust core.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("build", help="run cargo doc and check it")
    adding = commands.add_parser("add", help="copy the result into the built site")
    adding.add_argument("html", type=Path)
    options = parser.parse_args(arguments)
    return build() if options.command == "build" else add(options.html)


if __name__ == "__main__":
    sys.exit(main())
