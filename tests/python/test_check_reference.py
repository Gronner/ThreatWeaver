"""The check that the reference is complete (`scripts/check_reference.py`), on made-up
pages. `just docs` runs it on the real ones."""

from __future__ import annotations

import zlib
from pathlib import Path

import pytest

import threatweaver
from helpers import load_script
from test_public_names import PUBLIC

check_reference = load_script("check_reference")

NAMES: set[str] = check_reference.expected(threatweaver)


def problems(tmp_path: Path, names: set[str], *lines: str, page: str = "") -> list[str]:
    """What the check says about pages with these names."""
    entries = [f"{name} py:attribute 1 page.html#$ -" for name in sorted(names)]
    text = "\n".join([*entries, *lines, ""])
    header = b"# Sphinx inventory version 2\n# Project: P\n# Version: 1\n# zlib\n"
    (tmp_path / "objects.inv").write_bytes(header + zlib.compress(text.encode()))
    (tmp_path / "page.html").write_text(page, encoding="utf-8")
    return check_reference.problems(tmp_path, threatweaver)


def test_a_complete_reference_has_no_problem(tmp_path: Path) -> None:
    assert problems(tmp_path, NAMES) == []


def test_every_public_name_is_expected_once() -> None:
    top = set(PUBLIC["threatweaver"].split())
    names = {f"threatweaver.{name}" for name in top}
    for module, exported in PUBLIC.items():
        names |= {f"{module}.{name}" for name in set(exported.split()) - top}
    assert names <= NAMES
    # The rest are members of these.
    assert {name.rpartition(".")[0] for name in NAMES - names} <= names


@pytest.mark.parametrize(
    "name",
    [
        "threatweaver.analyze",
        "threatweaver.rating.matrix",
        "threatweaver.Rule.target",  # set by the constructor
        "threatweaver.Asset.component",  # of a base class that isn't public
        "threatweaver.Flow.pair_with",
        "threatweaver.Status.RATED",
        "threatweaver.Threat.id",
        "threatweaver.Expr.__and__",
    ],
)
def test_a_missing_name_is_reported(tmp_path: Path, name: str) -> None:
    assert problems(tmp_path, NAMES - {name}) == [
        f"{name} is public, but not in the reference"
    ]


@pytest.mark.parametrize(
    "name",
    [
        "threatweaver.model.element_schema",
        "threatweaver.Assessment.entries",
        "threatweaver.Expr.node",
        "threatweaver.rating.RatingScheme.kind",
    ],
)
def test_an_internal_name_is_reported(tmp_path: Path, name: str) -> None:
    assert problems(tmp_path, NAMES | {name}) == [
        f"{name} is in the reference, but not public"
    ]


def test_modules_and_second_names_are_no_problem(tmp_path: Path) -> None:
    lines = [
        "threatweaver.profiles.generic py:module 0 page.html#$ -",
        "threatweaver.model.Flow py:class -1 page.html#$ -",
        "reference/index std:doc -1 page.html A page with a title",
    ]
    assert problems(tmp_path, NAMES, *lines) == []


INTERNAL_MODULES: set[str] = check_reference.internal_modules(threatweaver)


def internal_problems(
    tmp_path: Path, modules: set[str], *names: str, release: bool = False
) -> list[str]:
    """What the check says about an internal API with these modules and names."""
    lines = [
        *(f"{name} py:module 0 internal/page.html#$ -" for name in sorted(modules)),
        *(f"{name} py:class 1 internal/page.html#$ -" for name in names),
    ]
    assert problems(tmp_path, NAMES, *lines) == []
    (tmp_path / "internal").mkdir()
    (tmp_path / "internal" / "index.html").write_text("", encoding="utf-8")
    if not release:
        (tmp_path / "internal" / "page.html").write_text("", encoding="utf-8")
    return check_reference.internal_problems(tmp_path, threatweaver, release=release)


def test_internal_names_have_pages_of_their_own(tmp_path: Path) -> None:
    assert "threatweaver._lower.state" in INTERNAL_MODULES
    assert "threatweaver._core" in INTERNAL_MODULES
    names = ["threatweaver._expr.Node", "threatweaver.model.AssetBase"]
    assert internal_problems(tmp_path, INTERNAL_MODULES, *names) == []


def test_an_internal_module_without_a_page_is_reported(tmp_path: Path) -> None:
    modules = INTERNAL_MODULES - {"threatweaver._fields"}
    assert internal_problems(tmp_path, modules) == [
        "threatweaver._fields is internal, but has no page"
    ]


@pytest.mark.parametrize(
    "name", ["threatweaver._expr.Expr", "threatweaver._fields.prop"]
)
def test_a_public_name_among_the_internal_ones_is_reported(
    tmp_path: Path, name: str
) -> None:
    assert internal_problems(tmp_path, INTERNAL_MODULES, name) == [
        f"{name} is public, but documented as internal"
    ]


def test_a_public_name_that_is_only_among_the_internal_ones_is_missing(
    tmp_path: Path,
) -> None:
    line = "threatweaver.Flow py:class 1 internal/page.html#$ -"
    assert problems(tmp_path, NAMES - {"threatweaver.Flow"}, line) == [
        "threatweaver.Flow is public, but not in the reference"
    ]


def test_a_release_has_no_internal_api(tmp_path: Path) -> None:
    assert internal_problems(tmp_path, set(), release=True) == []
    (tmp_path / "internal" / "rust").mkdir()
    assert check_reference.internal_problems(tmp_path, threatweaver, release=True) == [
        "internal/rust is in the documentation of a release"
    ]


def test_a_link_from_the_reference_to_the_internal_api_is_reported(
    tmp_path: Path,
) -> None:
    link = '<a href="../internal/fields.html#threatweaver._fields.Rel">Rel</a>'
    (tmp_path / "reference").mkdir()
    page = tmp_path / "reference" / "model.html"
    # The navigation of every page has a link to it.
    page.write_text(f"<nav>{link}</nav><article></article>", encoding="utf-8")
    assert problems(tmp_path, NAMES) == []
    page.write_text(f"<article>{link}</article>", encoding="utf-8")
    assert problems(tmp_path, NAMES) == [
        "reference/model.html links to ../internal/fields.html#threatweaver._fields.Rel"
    ]


def test_a_constructor_that_is_not_public_is_reported(tmp_path: Path) -> None:
    page = (
        '<dt class="sig sig-object py" id="threatweaver.Rule">'
        '<span class="sig-paren">(</span></dt>\n'
        '<dt class="sig sig-object py" id="threatweaver.Orphan"></dt>\n'
        '<dt class="sig sig-object py" id="threatweaver.Threat">\n'
        '<span class="sig-paren">(</span></dt>'
    )
    assert problems(tmp_path, NAMES, page=page) == [
        "threatweaver.Threat is shown with a constructor, which isn't public"
    ]


def test_a_type_without_its_type_variables_is_reported(tmp_path: Path) -> None:
    complete = (
        '<dt class="sig sig-object py" id="threatweaver.prop">prop(<dl><dd>'
        "<em>default</em></dd></dl>) &#x2192; <a>Prop</a><span>[</span>T<span>]</span>"
        "</dt>\n<dd></dd>"
    )
    assert problems(tmp_path, NAMES, page=complete) == []
    page = complete.replace("<span>[</span>T<span>]</span>", "")
    assert problems(tmp_path, NAMES, page=page) == [
        "threatweaver.prop is shown without the type Prop[T]"
    ]


def test_the_types_of_functions_aliases_and_attributes_are_expected() -> None:
    types = check_reference.expected_types(threatweaver)
    assert types["threatweaver.rating.composed_scheme"] >= {"RatingScheme[R, X]"}
    assert types["threatweaver.rating.Factor"] == {"Rated[S]"}
    assert types["threatweaver.rating.MatrixRating.impact"] == {"Factor[I]"}
    # From an overload.
    assert types["threatweaver.Assessment.threat"] == {"Rule[E]"}


class Example:
    def __init__(self) -> None:
        self.shown = 1
        self._hidden = 2

    def change(self) -> None:
        self.later = 3


def test_an_attribute_without_a_declaration_is_expected() -> None:
    assert check_reference.members(Example, __name__, set()) == {
        "shown",
        "later",
        "change",
    }
