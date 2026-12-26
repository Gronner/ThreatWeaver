"""The checks of the documentation of the Rust core (`scripts/rust_docs.py`), on
made-up messages and pages. `just docs` runs them on the real ones."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from helpers import load_script

rust_docs = load_script("rust_docs")


def line(message: str, reason: str = "compiler-message") -> str:
    content = {"message": message, "rendered": f"warning: {message}\n --> src/ir.rs"}
    return json.dumps({"reason": reason, "message": content})


@pytest.mark.parametrize(
    "message",
    [
        "missing documentation for a struct",
        "missing documentation for a method",
        "missing documentation for an associated function",
        "unresolved link to `Nothing`",
    ],
)
def test_what_rustdoc_reports_is_a_problem(message: str) -> None:
    assert rust_docs.problems([line(message)]) == [
        f"warning: {message}\n --> src/ir.rs"
    ]


def test_fields_and_variants_need_no_documentation() -> None:
    lines = [
        line("missing documentation for a struct field"),
        line("missing documentation for a variant"),
        json.dumps({"reason": "compiler-artifact"}),
        json.dumps({"reason": "build-finished", "success": True}),
    ]
    assert rust_docs.problems(lines) == []


def section(tmp_path: Path, *links: str) -> Path:
    """The internal API of a made-up site, with one page of rustdoc."""
    (tmp_path / "rust" / "_core").mkdir(parents=True)
    page = '<a id="method.run">run</a>'
    (tmp_path / "rust" / "_core" / "index.html").write_text(page, encoding="utf-8")
    text = "".join(f'<a href="{link}">link</a>' for link in links)
    (tmp_path / "core.html").write_text(text, encoding="utf-8")
    return tmp_path


def test_a_link_to_a_page_or_an_anchor_of_rustdoc_is_fine(tmp_path: Path) -> None:
    html = section(
        tmp_path,
        "rust/_core/index.html",
        "rust/_core/index.html#method.run",
        "../index.html",
    )
    assert rust_docs.broken_links(html) == []


@pytest.mark.parametrize(
    "link", ["rust/_core/old/index.html", "rust/_core/index.html#method.old"]
)
def test_a_link_that_leads_nowhere_is_reported(tmp_path: Path, link: str) -> None:
    assert rust_docs.broken_links(section(tmp_path, link)) == [
        f"core.html: {link} leads nowhere"
    ]
