"""The report through the public entry point `Analysis.report`."""

from __future__ import annotations

import datetime
import io
import threading
import time
from pathlib import Path

import pytest
from pypdf import PdfReader

from m0_web_shop import assessment as web_shop_assessment
from m0_web_shop import model as web_shop
from threatweaver import (
    Analysis,
    Boundary,
    DataStore,
    ExternalEntity,
    Flow,
    Model,
    Process,
    ReportError,
    Rule,
    Stride,
    analyze,
)
from threatweaver.profiles import generic

DATE = datetime.date(2027, 1, 15)


@pytest.fixture(scope="module")
def analysis() -> Analysis:
    return analyze(web_shop, web_shop_assessment)


def read(pdf: bytes) -> PdfReader:
    return PdfReader(io.BytesIO(pdf))


def text_of(pdf: bytes) -> str:
    """The text of the pages, with white space collapsed."""
    reader = read(pdf)
    return " ".join(" ".join(page.extract_text().split()) for page in reader.pages)


def test_the_m0_report_is_a_pdf(analysis: Analysis) -> None:
    pdf = analysis.report(creation_date=DATE)
    assert pdf.startswith(b"%PDF-")
    reader = read(pdf)
    assert reader.metadata is not None
    assert reader.metadata.title == "Web shop \u2013 threat model report"
    assert len(reader.pages) == 9
    text = text_of(pdf)
    for expected in [
        "Scope",
        "Orders API",
        "STRIDE.T.flow-tampering@f-order",
        "HIGH → LOW",
        "Signed orders",
        "2027-01-15",
    ]:
        assert expected in text


def test_the_diagram_text_is_in_the_pdf(analysis: Analysis) -> None:
    # The names in the diagram are text, not outlines.
    text = text_of(analysis.report(creation_date=DATE))
    for label in ["Orders database", "Place order", "Confirm order", "Internet"]:
        assert text.count(label) >= 2, label


def test_the_pdf_is_tagged_and_has_a_language(analysis: Analysis) -> None:
    reader = read(analysis.report(creation_date=DATE, language="de"))
    root = reader.trailer["/Root"]
    assert root["/Lang"] == "de"  # pyright: ignore[reportIndexIssue]
    assert root["/MarkInfo"]["/Marked"]  # pyright: ignore[reportIndexIssue]


def test_with_a_path_the_report_is_written_as_well(
    analysis: Analysis, tmp_path: Path
) -> None:
    path = tmp_path / "report.pdf"
    pdf = analysis.report(path, creation_date=DATE)
    assert path.read_bytes() == pdf
    # A str works as well.
    other = tmp_path / "other.pdf"
    analysis.report(str(other), creation_date=DATE)
    assert other.read_bytes() == pdf


def test_the_same_input_gives_the_same_bytes(analysis: Analysis) -> None:
    first = analysis.report(creation_date=DATE)
    assert analysis.report(creation_date=DATE) == first
    # Another analysis of the same model.
    again = analyze(web_shop, web_shop_assessment)
    assert again.report(creation_date=DATE) == first
    assert analysis.report(creation_date=datetime.date(2027, 1, 16)) != first


def test_the_creation_date_defaults_to_today(analysis: Analysis) -> None:
    today = datetime.date.today()
    assert analysis.report() == analysis.report(creation_date=today)
    assert today.isoformat() in text_of(analysis.report())


def test_a_datetime_gives_its_date(analysis: Analysis) -> None:
    moment = datetime.datetime(2027, 1, 15, 23, 59, tzinfo=datetime.UTC)
    assert analysis.report(creation_date=moment) == analysis.report(creation_date=DATE)


def test_reports_in_parallel_threads_are_the_same(analysis: Analysis) -> None:
    results: list[bytes] = []

    def work() -> None:
        results.append(analysis.report(creation_date=DATE))

    threads = [threading.Thread(target=work) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(results) == 4
    assert all(result == results[0] for result in results)


def test_the_interpreter_lock_is_released(analysis: Analysis) -> None:
    done = threading.Event()
    worker = threading.Thread(
        target=lambda: (analysis.report(creation_date=DATE), done.set())
    )
    ticks = 0
    worker.start()
    while not done.is_set():
        ticks += 1
        time.sleep(0.001)
    worker.join()
    # With the lock held for the whole report, the loop would only tick when
    # the worker lets go, i.e. a handful of times.
    assert ticks > 30


# -- hostile text -------------------------------------------------------------

HOSTILE = ["a*b_c #x $", '#panic("injected")', '$#panic("x")$']


def hostile_model(text: str) -> Model:
    rule = Rule(
        id="X.hostile",
        category=Stride.SPOOFING,
        target=ExternalEntity,
        title=f"R {text} {{{{ target.name }}}}",
    )
    customer = ExternalEntity("customer", f"E {text}")
    api = Process("api", f"P {text}")
    store = DataStore("db", f"S {text}")
    request = Flow("f-request", f"F {text}", customer, api)
    save = Flow("f-save", f"G {text}", api, store)
    return Model(
        "hostile",
        f"M {text}",
        profile=generic.profile.extended("hostile", rule),
        flows=[request, save],
        boundaries=[
            Boundary("internet", f"B1 {text}", [customer]),
            Boundary("cloud", f"B2 {text}", [api, store]),
        ],
    )


@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_names_appear_verbatim_in_the_pdf(text: str) -> None:
    pdf = analyze(hostile_model(text)).report(creation_date=DATE)
    pdf_text = text_of(pdf)
    for prefix in ["M", "E", "P", "S", "F", "G", "B1", "B2", "R"]:
        assert f"{prefix} {text}" in pdf_text, prefix
    # The diagram has them, too: elements, flows and boundaries, next to the
    # tables.
    for prefix in ["E", "P", "S", "F", "G", "B1", "B2"]:
        assert pdf_text.count(f"{prefix} {text}") >= 2, prefix


# -- size limit -----------------------------------------------------------------


def crowded_model(elements: int) -> Model:
    nodes = [ExternalEntity(f"n-{index}", f"Node {index}") for index in range(elements)]
    flows = [
        Flow(f"f-{index}", f"Flow {index}", nodes[index], nodes[(index + 1) % elements])
        for index in range(elements)
    ]
    return Model("crowded", "Crowded", flows=flows)


def test_a_model_above_the_limit_has_a_notice_instead_of_the_diagram() -> None:
    text = text_of(analyze(crowded_model(101)).report(creation_date=DATE))
    assert "The model has 101 elements and 101 flows" in text
    assert "up to 100 elements and 200 flows" in text


def test_a_model_at_the_limit_has_the_diagram() -> None:
    text = text_of(analyze(crowded_model(100)).report(creation_date=DATE))
    assert "The diagram is left out" not in text
    assert "Node 99" in text


# -- templates, fonts, options --------------------------------------------------


def write_template(directory: Path, main: str, **files: str) -> Path:
    directory.mkdir()
    (directory / "main.typ").write_text(main)
    for name, text in files.items():
        (directory / name).write_text(text)
    return directory


def test_a_custom_template(analysis: Analysis, tmp_path: Path) -> None:
    template = write_template(
        tmp_path / "template",
        '#set document(title: "Mine")\n'
        '#import "@threatweaver/default-report:0.1.0": rules-section\n'
        '#let data = json("data.json")\n'
        "= #data.model.name\n"
        "#rules-section(data)\n"
        '#include "part.typ"\n',
        **{"part.typ": "From the part.\n"},
    )
    pdf = analysis.report(template=template, creation_date=DATE)
    text = text_of(pdf)
    assert "Web shop" in text and "Rules used" in text and "From the part." in text
    assert "Threat details" not in text
    assert analysis.report(template=str(template), creation_date=DATE) == pdf


def test_template_errors_come_back_as_one_exception(
    analysis: Analysis, tmp_path: Path
) -> None:
    template = write_template(
        tmp_path / "broken",
        "= Title\n#let a = )\n#let b = ]\n",
    )
    with pytest.raises(ReportError) as caught:
        analysis.report(template=template, creation_date=DATE)
    problems = caught.value.problems
    assert any(problem.startswith("main.typ:2:") for problem in problems)
    assert any(problem.startswith("main.typ:3:") for problem in problems)
    assert str(len(problems)) in str(caught.value)


def test_a_template_that_panics_does_not_crash_the_interpreter(
    analysis: Analysis, tmp_path: Path
) -> None:
    template = write_template(tmp_path / "panic", '#panic("stop here")\n')
    with pytest.raises(ReportError, match="stop here"):
        analysis.report(template=template, creation_date=DATE)


def test_a_template_without_a_main_file(analysis: Analysis, tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    with pytest.raises(ReportError, match=r"has no 'main\.typ'"):
        analysis.report(template=tmp_path / "empty", creation_date=DATE)
    with pytest.raises(ReportError, match="is not a directory"):
        analysis.report(template=tmp_path / "missing", creation_date=DATE)


def test_the_accessibility_check_can_be_switched_off(
    analysis: Analysis, tmp_path: Path
) -> None:
    template = write_template(tmp_path / "plain", "= No title\n")
    with pytest.raises(ReportError, match=r"PDF/UA-1.*title"):
        analysis.report(template=template, creation_date=DATE)
    pdf = analysis.report(template=template, creation_date=DATE, pdf_ua=False)
    assert pdf.startswith(b"%PDF-")


def test_fonts_are_checked(analysis: Analysis, tmp_path: Path) -> None:
    bundled = Path(__file__).parents[2] / "resources" / "fonts"
    one = analysis.report(fonts=bundled / "SourceSans3-Bold.otf", creation_date=DATE)
    two = analysis.report(fonts=[str(bundled)], creation_date=DATE)
    assert one.startswith(b"%PDF-") and two.startswith(b"%PDF-")
    (tmp_path / "not-a-font.ttf").write_text("no")
    with pytest.raises(ReportError, match="contains no font"):
        analysis.report(fonts=[tmp_path / "not-a-font.ttf"], creation_date=DATE)


def test_bad_options_are_reported_together(analysis: Analysis) -> None:
    with pytest.raises(ReportError) as caught:
        analysis.report(
            language="English", fonts=["/nonexistent.ttf"], creation_date=DATE
        )
    assert len(caught.value.problems) == 2
    assert "language 'English'" in caught.value.problems[0]
