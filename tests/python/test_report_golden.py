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

import m0_web_shop
from threatweaver import (
    Analysis,
    ExternalEntity,
    Flow,
    Model,
    Process,
    analyze,
)
from threatweaver.profiles import generic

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
        path.write_text(text)
    assert text == path.read_text()


def plain_model() -> Model:
    """Two elements and one unpaired flow: none of the new features."""
    user = ExternalEntity("user", "User")
    app = Process("app", "App")
    return Model(
        "plain",
        "Plain",
        profile=generic.profile,
        flows=[Flow("f-use", "Use", user, app)],
    )


def test_a_model_without_the_new_features_reads_as_before() -> None:
    check_golden("plain", analyze(plain_model()))


@pytest.mark.parametrize("assessed", [False, True])
def test_the_example_report(assessed: bool) -> None:
    analysis = (
        analyze(m0_web_shop.model, m0_web_shop.assessment)
        if assessed
        else analyze(m0_web_shop.model)
    )
    check_golden("m0-assessed" if assessed else "m0", analysis)
