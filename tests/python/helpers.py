"""What several test files need: the problems of a call, the text of a PDF, golden
files and the scripts as modules."""

from __future__ import annotations

import importlib.util
import io
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from pypdf import PdfReader

from threatweaver import Assessment, Model, ModelError, analyze
from threatweaver._lower import lower

ROOT = Path(__file__).resolve().parents[2]


# -- problems ------------------------------------------------------------------


def problems_of(call: Callable[[], object]) -> list[str]:
    """The problems of the `ModelError` that a call raises."""
    with pytest.raises(ModelError) as raised:
        call()
    return raised.value.problems


def lowering_problems(
    model: Model[Any], assessment: Assessment[Any] | None = None
) -> list[str]:
    """The problems that the front end finds. The core isn't called."""
    return problems_of(lambda: lower(model, assessment))


def analysis_problems(
    model: Model[Any], assessment: Assessment[Any] | None = None
) -> list[str]:
    """The problems that a user sees: those of the front end, or else the core's."""
    return problems_of(lambda: analyze(model, assessment))


def duplicate_id(kind: str, identifier: str) -> str:
    """The problem of two objects with one ID."""
    return (
        f"duplicate {kind} ID '{identifier}': two objects have it. Give them different"
        " IDs, or create the object once and reuse it"
    )


TWIN = " (it has another object with this ID, use the same object in both places)"
"""The end of a problem of an object that has a twin in the model."""


# -- reports -------------------------------------------------------------------


def read_pdf(pdf: bytes) -> PdfReader:
    return PdfReader(io.BytesIO(pdf))


def text_of(pdf: bytes) -> str:
    """The text of the pages, with white space collapsed."""
    pages = read_pdf(pdf).pages
    return " ".join(" ".join(page.extract_text().split()) for page in pages)


def pages_of(pdf: bytes) -> str:
    """The text of every page, with a marker line before each."""
    return "".join(
        f"=== page {number} ===\n{page.extract_text()}\n"
        for number, page in enumerate(read_pdf(pdf).pages, start=1)
    )


def write_template(directory: Path, main: str, **files: str) -> Path:
    directory.mkdir()
    (directory / "main.typ").write_text(main, encoding="utf-8")
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8")
    return directory


# -- scripts -------------------------------------------------------------------


def run_python(directory: Path, *arguments: str, expected_exit: int = 0) -> str:
    """The standard output of the Python of the tests, started in `directory`."""
    environment = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    # The installed package must be found without help from the caller.
    environment.pop("PYTHONPATH", None)
    result = subprocess.run(
        [sys.executable, *arguments],
        cwd=directory,
        env=environment,
        capture_output=True,
        encoding="utf-8",
    )
    assert result.returncode == expected_exit, result.stderr
    return result.stdout


# -- files ---------------------------------------------------------------------


def check_golden(path: Path, text: str) -> None:
    """Compare a text with a golden file, or write it if `UPDATE_GOLDEN` is set."""
    if os.environ.get("UPDATE_GOLDEN"):
        path.parent.mkdir(exist_ok=True)
        path.write_text(text, encoding="utf-8")
    assert text == path.read_text(encoding="utf-8")


def load_script(name: str) -> ModuleType:
    """A script of `scripts/` as a module."""
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # Registered first: dataclasses look their module up by name, and
    # `prepare_release` imports its sibling `check_dist` by name.
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module
