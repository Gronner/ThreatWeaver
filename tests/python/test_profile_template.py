"""The template of a profile (docs/milestones/v1/profiles.md, variations 23 to 26).

Variation 24 (the default report stays byte for byte) is held by the report
goldens in `test_report_golden.py`, which build models without a template.
"""

from __future__ import annotations

import datetime
import io
from pathlib import Path
from typing import Any

import pytest
from pypdf import PdfReader

from threatweaver import ExternalEntity, Model, ReportError, analyze
from threatweaver._lower import lower_with_scales
from threatweaver.profiles import Profile, generic

DATE = datetime.date(2027, 1, 15)


def write_template(directory: Path, marker: str) -> Path:
    directory.mkdir()
    (directory / "main.typ").write_text(
        f'#set document(title: "T")\n{marker}\n', encoding="utf-8"
    )
    return directory


def write_dumping_template(directory: Path) -> Path:
    """A template that prints the whole report data (`repr` of `data.json`)."""
    directory.mkdir()
    (directory / "main.typ").write_text(
        '#set document(title: "T")\n#let data = json("data.json")\n#repr(data)\n',
        encoding="utf-8",
    )
    return directory


def text_of(pdf: bytes) -> str:
    reader = PdfReader(io.BytesIO(pdf))
    return " ".join(" ".join(page.extract_text().split()) for page in reader.pages)


def model_with(profile: Profile[Any] | None) -> Model[Any]:
    return Model(
        "m",
        "M",
        elements=[ExternalEntity("customer", "Customer")],
        profile=profile,
    )


def test_the_template_of_the_profile_is_used(tmp_path: Path) -> None:
    template = write_template(tmp_path / "mine", "Marker of the profile.")
    other = write_template(tmp_path / "other", "Marker of the call.")
    profile = generic.profile.derive("with-template", template=template)
    analysis = analyze(model_with(profile))
    assert "Marker of the profile." in text_of(analysis.report(creation_date=DATE))
    called = analysis.report(template=other, creation_date=DATE)
    assert "Marker of the call." in text_of(called)
    assert "Marker of the profile." not in text_of(called)
    cleared = profile.derive("cleared", template=None)
    default = text_of(analyze(model_with(cleared)).report(creation_date=DATE))
    assert "Marker of the profile." not in default
    assert "Threat details" in default


def test_without_a_profile_or_a_template_the_report_is_the_default() -> None:
    for profile in (None, generic.profile):
        pdf = analyze(model_with(profile)).report(creation_date=DATE)
        assert "Threat details" in text_of(pdf)


def test_a_missing_template_of_the_profile_is_a_report_error(tmp_path: Path) -> None:
    missing = tmp_path / "missing"
    profile = generic.profile.derive("broken", template=missing)
    analysis = analyze(model_with(profile))  # analyze works
    with pytest.raises(ReportError) as from_profile:
        analysis.report(creation_date=DATE)
    with pytest.raises(ReportError) as from_call:
        analysis.report(template=missing, creation_date=DATE)
    assert from_profile.value.problems
    assert from_profile.value.problems == from_call.value.problems


def test_a_profile_template_changes_neither_the_ir_nor_a_report_of_a_call(
    tmp_path: Path,
) -> None:
    template = write_template(tmp_path / "mine", "Marker of the profile.")
    other = write_dumping_template(tmp_path / "other")
    with_template = generic.profile.derive("same", template=template)
    without = generic.profile.derive("same")
    ir_with, _ = lower_with_scales(model_with(with_template))
    ir_without, _ = lower_with_scales(model_with(without))
    assert ir_with == ir_without
    reports = [
        analyze(model_with(profile)).report(template=other, creation_date=DATE)
        for profile in (with_template, without)
    ]
    # The template prints all of the report data (its `format` included), so
    # equal PDFs mean equal report data.
    assert reports[0] == reports[1]
    assert "format" in text_of(reports[0])


def test_a_relative_template_is_resolved_when_the_report_is_made(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    write_template(tmp_path / "t", "Marker of the relative template.")
    monkeypatch.chdir(tmp_path)
    analysis = analyze(model_with(generic.profile.derive("rel", template="t")))
    monkeypatch.chdir(elsewhere)  # analyze ran in another directory
    with pytest.raises(ReportError):
        analysis.report(creation_date=DATE)
    monkeypatch.chdir(tmp_path)
    assert "Marker of the relative template." in text_of(
        analysis.report(creation_date=DATE)
    )
