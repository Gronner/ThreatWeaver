"""The text of whole reports against golden files (v1 work package 2, change 6).

A report is a PDF, and the other report tests look for single phrases in it.
These compare the complete text, page by page, so a change in the template shows
up as a diff: a model without the features of work package 2 (pairs, kinds,
evidence, named or carried assets, owned controls) must read as before. The
example report is rewritten on purpose when the report changes, and the diff is
reviewed: `UPDATE_GOLDEN=1 pytest tests/python/test_report_golden.py`.
"""

from __future__ import annotations

import datetime
import io
import os
from pathlib import Path

import pytest
from pypdf import PdfReader

import three_rules
import webshop
from threatweaver import (
    Analysis,
    ExternalEntity,
    Flow,
    Model,
    Process,
    analyze,
)

DATA = Path(__file__).parent.parent / "data" / "report"
DATE = datetime.date(2027, 1, 15)


def pages_of(pdf: bytes) -> str:
    """The text of every page, with a marker line before each."""
    reader = PdfReader(io.BytesIO(pdf))
    return "".join(
        f"=== page {number} ===\n{page.extract_text()}\n"
        for number, page in enumerate(reader.pages, start=1)
    )


def check_golden(name: str, analysis: Analysis) -> None:
    text = pages_of(analysis.report(creation_date=DATE))
    path = DATA / f"{name}.txt"
    if os.environ.get("UPDATE_GOLDEN"):
        path.parent.mkdir(exist_ok=True)
        path.write_text(text, encoding="utf-8")
    assert text == path.read_text(encoding="utf-8")


def plain_model() -> Model:
    """Two elements and one unpaired flow: none of the new features."""
    user = ExternalEntity("user", "User")
    app = Process("app", "App")
    return Model(
        "plain",
        "Plain",
        profile=three_rules.cvss_profile,
        flows=[Flow("f-use", "Use", user, app)],
    )


def test_a_model_without_the_new_features_reads_as_before() -> None:
    check_golden("plain", analyze(plain_model()))


@pytest.mark.parametrize("assessed", [False, True])
def test_the_example_report(assessed: bool) -> None:
    analysis = (
        analyze(webshop.model, webshop.assessment)
        if assessed
        else analyze(webshop.model)
    )
    check_golden("webshop-assessed" if assessed else "webshop", analysis)
