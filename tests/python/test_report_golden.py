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

import pytest

import three_rules
import webshop
from helpers import ROOT, check_golden, pages_of
from threatweaver import (
    Analysis,
    ExternalEntity,
    Flow,
    Model,
    Process,
    analyze,
)

DATA = ROOT / "tests" / "data" / "report"
DATE = datetime.date(2027, 1, 15)


def check_report(name: str, analysis: Analysis) -> None:
    check_golden(DATA / f"{name}.txt", pages_of(analysis.report(creation_date=DATE)))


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
    check_report("plain", analyze(plain_model()))


@pytest.mark.parametrize("assessed", [False, True])
def test_the_example_report(assessed: bool) -> None:
    analysis = (
        analyze(webshop.model, webshop.assessment)
        if assessed
        else analyze(webshop.model)
    )
    check_report("webshop-assessed" if assessed else "webshop", analysis)
