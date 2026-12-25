"""The report through the public entry point `Analysis.report`."""

from __future__ import annotations

import datetime
import importlib.util
import threading
import time
from enum import Enum
from pathlib import Path
from types import ModuleType
from typing import Any, cast

import pytest

import three_rules
import webshop
from helpers import read_pdf, text_of, write_template
from test_rating_schemes import AcmeLevel, acme_risk
from threatweaver import (
    Accept,
    Analysis,
    Assessment,
    Asset,
    Assumption,
    AssumptionStatus,
    Boundary,
    Control,
    ControlKind,
    DataStore,
    Element,
    Eliminate,
    ExternalEntity,
    Flow,
    FlowProps,
    Lint,
    LintConfig,
    LintError,
    LintLevel,
    ManualThreat,
    Mitigate,
    Model,
    Process,
    ProcessProps,
    Profile,
    Prop,
    Props,
    ReportError,
    RiskLevel,
    Rule,
    SimpleRating,
    Stride,
    Transfer,
    Verification,
    analyze,
    prop,
)
from threatweaver.profiles import generic
from threatweaver.rating import (
    Factor,
    Lookup,
    Rating,
    Residual,
    Scale,
    composed_scheme,
)
from webshop import assessment as web_shop_assessment
from webshop import model as web_shop

DATE = datetime.date(2027, 1, 15)


@pytest.fixture(scope="module")
def analysis() -> Analysis:
    return analyze(web_shop, web_shop_assessment)


def fresh_web_shop() -> ModuleType:
    """A fresh copy of the example module, so a test may change it."""
    # Schema annotations are resolved through `sys.modules["webshop"]`, so
    # the module imported at the top of this file must stay imported.
    spec = importlib.util.spec_from_file_location("webshop", webshop.__file__)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_web_shop_report_is_a_pdf(analysis: Analysis) -> None:
    pdf = analysis.report(creation_date=DATE)
    assert pdf.startswith(b"%PDF-")
    reader = read_pdf(pdf)
    assert reader.metadata is not None
    assert reader.metadata.title == "Web shop \u2013 threat model report"
    assert len(reader.pages) == 10
    text = text_of(pdf)
    for expected in [
        "Scope",
        "Lint summary",
        "Orders API",
        "STRIDE.T.flow-tampering@f-order",
        "HIGH → LOW",
        "Signed orders",
        "2027-01-15",
    ]:
        assert expected in text


def test_the_status_section_counts_complete_closed_and_open_threats(
    analysis: Analysis,
) -> None:
    # Web shop: one verified and one triaged (not applicable) threat, two without a
    # decision. The triaged one is settled, but not complete.
    text = text_of(analysis.report(creation_date=DATE))
    assert "2 of 4 threats (50 %) are settled. 1 is complete:" in text
    assert "1 is closed by triage: not applicable or duplicate. 2 are open." in text


def alternative_texts(pdf: bytes) -> list[str]:
    """The text alternatives in the structure tree of the PDF."""
    found: list[str] = []

    def visit(item: Any) -> None:
        node = item.get_object()
        if isinstance(node, list):
            for child in cast("list[Any]", node):
                visit(child)
        elif isinstance(node, dict):
            element = cast("dict[str, Any]", node)
            if "/Alt" in element:
                found.append(str(element["/Alt"]))
            if "/K" in element:
                visit(element["/K"])

    visit(read_pdf(pdf).root_object["/StructTreeRoot"])
    return found


def test_the_progress_bar_has_a_text_alternative_with_the_numbers(
    analysis: Analysis,
) -> None:
    texts = alternative_texts(analysis.report(creation_date=DATE))
    expected = "Progress: of 4 threats, 1 complete, 1 closed by triage, 2 open."
    assert expected in texts


def test_the_text_alternatives_count_one_in_the_singular() -> None:
    user = ExternalEntity("user", "User")
    threat = ManualThreat("odd", "Odd", element=user)
    model = Model(
        "one",
        "One",
        boundaries=[Boundary("home", "Home", [user])],
        threats=[threat],
    )
    texts = alternative_texts(analyze(model).report(creation_date=DATE))
    assert "Progress: of 1 threat, 0 complete, 0 closed by triage, 1 open." in texts, (
        texts
    )
    assert any(
        "One: 1 element and 0 flows, in 1 trust boundary." in text for text in texts
    ), texts


def test_only_the_section_says_that_tables_follow_the_diagram(
    analysis: Analysis, tmp_path: Path
) -> None:
    # The block can be anywhere, also in a report without the tables.
    sentence = "The sections that follow list the same content as tables."
    for name, expected in (("diagram-section", True), ("overview-diagram", False)):
        template = write_template(
            tmp_path / name,
            '#import "@threatweaver/default-report:1.0.0": *\n'
            '#let data = json("data.json")\n'
            "#show: report-style.with(data)\n"
            f"= Overview\n#{name}(data)\n",
        )
        (text,) = alternative_texts(
            analysis.report(template=template, creation_date=DATE)
        )
        assert text.startswith("Data flow diagram of Web shop: 3 elements"), text
        assert (sentence in text) is expected, text


def test_a_duplicate_is_settled_while_the_threat_it_duplicates_is_open() -> None:
    shop = fresh_web_shop()
    shop.assessment.threat("STRIDE.R.no-audit-logging@orders/api").duplicate_of(
        "STRIDE.I.unencrypted-confidential-flow@f-order", "The same gap."
    )
    text = text_of(analyze(shop.model, shop.assessment).report(creation_date=DATE))
    assert "3 of 4 threats (75 %) are settled. 1 is complete:" in text
    assert "2 are closed by triage: not applicable or duplicate. 1 is open." in text


def test_without_an_assessment_every_threat_is_open() -> None:
    text = text_of(analyze(web_shop).report(creation_date=DATE))
    assert "0 of 4 threats (0 %) are settled. 0 are complete:" in text
    assert "0 are closed by triage: not applicable or duplicate. 4 are open." in text


DIAGRAM_ONLY = (
    '#import "@threatweaver/default-report:1.0.0": diagram-section, report-style\n'
    '#let data = json("data.json")\n'
    "#show: report-style.with(data)\n"
    "#diagram-section(data)\n"
)


def diagram_text(analysis: Analysis, directory: Path) -> str:
    """The text of a report that has the diagram section and nothing else.

    The tables of the default report repeat every name, so only a report
    without them shows whether the diagram has the names.
    """
    template = write_template(directory, DIAGRAM_ONLY)
    return text_of(analysis.report(template=template, creation_date=DATE))


def test_the_diagram_text_is_in_the_pdf(analysis: Analysis, tmp_path: Path) -> None:
    # The names in the diagram are text, not outlines: elements, flows and
    # boundaries.
    text = diagram_text(analysis, tmp_path / "diagram")
    for label in [
        "Customer",
        "Orders API",
        "Orders database",
        "Place order",
        "Confirm order",
        "Store order",
        "Internet",
        "Cloud",
    ]:
        assert label in text, label


@pytest.mark.parametrize("colored", [False, True])
def test_only_duplicate_nodes_get_ids_in_the_diagram(
    tmp_path: Path, colored: bool
) -> None:
    east, west = Process("east", "Gateway"), Process("west", "Gateway")
    client = ExternalEntity("client", "Customer")
    model = Model(
        "sync",
        "Sync",
        flows=[
            Flow("push", "Customer", client, east),
            Flow("copy", "Copy", east, west),
        ],
        threats=[ManualThreat("spoof", "Spoofing", element=east)],
    )
    assessment = Assessment(model)
    assessment.threat("spoof@east").rate(SimpleRating(level=RiskLevel.HIGH))
    pdf = analyze(model, assessment).report(
        template=write_template(tmp_path / "diagram", DIAGRAM_ONLY),
        creation_date=DATE,
        diagram_risk_colors=colored,
    )
    text = text_of(pdf)
    assert "east" in text and "west" in text
    assert "client" not in text and "push" not in text
    assert ("HIGH" in text) == colored


def test_the_pdf_is_tagged_and_has_a_language(analysis: Analysis) -> None:
    reader = read_pdf(analysis.report(creation_date=DATE, language="de"))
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
    # The day may change while the report is generated: it has to be the day
    # before or the day after the call.
    before = datetime.date.today()
    pdf = analysis.report()
    after = datetime.date.today()
    assert pdf in (
        analysis.report(creation_date=before),
        analysis.report(creation_date=after),
    )
    assert before.isoformat() in text_of(pdf) or after.isoformat() in text_of(pdf)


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
    # The main thread notes the time as often as it can while the worker writes
    # the report. With the lock held for the whole native call, the main thread
    # can't run during it, so its longest pause would be about as long as the
    # report. Counting sleeps instead depends on the timer resolution, which is
    # coarse on the macOS runners.
    done = threading.Event()
    worker = threading.Thread(
        target=lambda: (analysis.report(creation_date=DATE), done.set())
    )
    start = previous = time.perf_counter()
    longest_pause = 0.0
    worker.start()
    while not done.is_set():
        now = time.perf_counter()
        longest_pause = max(longest_pause, now - previous)
        previous = now
    worker.join()
    end = time.perf_counter()
    longest_pause = max(longest_pause, end - previous)
    assert longest_pause < (end - start) / 2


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
        profile=three_rules.profile.derive("hostile", add=[rule]),
        flows=[request, save],
        boundaries=[
            Boundary("internet", f"B1 {text}", [customer]),
            Boundary("cloud", f"B2 {text}", [api, store]),
        ],
    )


@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_names_appear_verbatim_in_the_pdf(text: str, tmp_path: Path) -> None:
    analysis = analyze(hostile_model(text))
    pdf_text = text_of(analysis.report(creation_date=DATE))
    for prefix in ["M", "E", "P", "S", "F", "G", "B1", "B2", "R"]:
        assert f"{prefix} {text}" in pdf_text, prefix
    # The diagram has them, too: elements, flows and boundaries.
    in_diagram = diagram_text(analysis, tmp_path / "diagram")
    for prefix in ["E", "P", "S", "F", "G", "B1", "B2"]:
        assert f"{prefix} {text}" in in_diagram, prefix


@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_text_in_descriptions_and_the_assessment(text: str) -> None:
    # Names aren't the only user text: descriptions, controls and every free
    # text of an assessment entry reach the template as well.
    shop = fresh_web_shop()
    shop.model.description = f"MD {text}"
    shop.order_signing.name = f"CN {text}"
    shop.order_signing.description = f"CD {text}"
    shop.customer.description = f"ED {text}"
    tampering = shop.assessment.entries[0]
    tampering.treatments[0] = Mitigate(
        f"RA {text}",
        controls=[shop.order_signing],
        references=[f"RF {text}"],
        residual=SimpleRating.residual(level=RiskLevel.LOW.because(f"RR {text}")),
    )
    tampering.verifications[0] = Verification(evidence=[f"EV {text}"], by=f"BY {text}")
    pdf_text = text_of(analyze(shop.model, shop.assessment).report(creation_date=DATE))
    for prefix in ["MD", "CN", "CD", "ED", "RA", "RF", "RR", "EV", "BY"]:
        assert f"{prefix} {text}" in pdf_text, prefix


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


def test_a_model_at_the_limit_has_the_diagram(tmp_path: Path) -> None:
    # Only the diagram section: the elements table has "Node 99" as well.
    text = diagram_text(analyze(crowded_model(100)), tmp_path / "diagram")
    assert "The diagram is left out" not in text
    assert "Node 99" in text and "Flow 99" in text


# -- templates, fonts, options --------------------------------------------------


def test_a_custom_template(analysis: Analysis, tmp_path: Path) -> None:
    template = write_template(
        tmp_path / "template",
        '#set document(title: "Mine")\n'
        '#import "@threatweaver/default-report:1.0.0": rules-section\n'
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


def test_a_symlink_does_not_lead_out_of_the_template_directory(
    analysis: Analysis, tmp_path: Path
) -> None:
    # Chapter 8.9: "A template can only read inside its directory." `..` is
    # rejected, and so is a symlink that leads out of the directory.
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("outside", encoding="utf-8")
    template = write_template(
        tmp_path / "template", '#set document(title: "x")\n#read("link.txt")\n'
    )
    (template / "link.txt").symlink_to(outside / "secret.txt")
    with pytest.raises(ReportError, match=r"main\.typ:2:.*access denied"):
        analysis.report(template=template, creation_date=DATE)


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
    (tmp_path / "not-a-font.ttf").write_text("no", encoding="utf-8")
    with pytest.raises(ReportError, match="contains no font"):
        analysis.report(fonts=[tmp_path / "not-a-font.ttf"], creation_date=DATE)


def test_bad_options_are_reported_together(analysis: Analysis) -> None:
    with pytest.raises(ReportError) as caught:
        analysis.report(
            language="English", fonts=["/nonexistent.ttf"], creation_date=DATE
        )
    assert len(caught.value.problems) == 2
    assert "language 'English'" in caught.value.problems[0]


def test_no_file_is_written_when_the_report_fails(
    analysis: Analysis, tmp_path: Path
) -> None:
    path = tmp_path / "report.pdf"
    template = write_template(tmp_path / "broken", "#let a = )\n")
    with pytest.raises(ReportError):
        analysis.report(path, template=template, creation_date=DATE)
    assert not path.exists()


# -- the branches of the default template -------------------------------------
#
# Typst only finds an error in a branch that runs. The web shop leaves most
# of them out: no transfer, acceptance, duplicate or elimination, no planned
# control, no undecided threat, every rule has a category, and the model has a
# profile and a rating scheme.


class Device(Element[Props]):
    """An element type that derives from none of the built-in ones."""


def test_the_assessment_branches_of_the_default_template() -> None:
    shop = fresh_web_shop()
    tampering, disclosure, _, _ = shop.assessment.entries
    tampering.verifications.clear()  # its control is only planned
    disclosure.treat(Transfer("Insurer covers card fraud.", references=["INS-2"]))
    shop.assessment.threat("STRIDE.R.no-audit-logging@orders/api").rate(
        SimpleRating(level=RiskLevel.MEDIUM)
    ).treat(Accept("The risk is small.", references=["RISK-3"]))
    shop.assessment.threat("STRIDE.I.unencrypted-confidential-flow@f-debug-port").treat(
        Eliminate("Removed the debug port.", change_reference="ADR-13")
    )
    # Without a value, tampering with the confirmation is undecided.
    shop.f_confirm.props.__dict__.pop("encrypted")
    shop.assessment.threat(three_rules.flow_tampering, shop.f_confirm).duplicate_of(
        three_rules.flow_tampering, shop.f_order, "The same signing key."
    )
    analysis = analyze(shop.model, shop.assessment)
    assert len(analysis.eliminated) == 1
    assert analysis.threat("STRIDE.T.flow-tampering@f-confirm").undecided

    text = text_of(analysis.report(creation_date=DATE))
    for expected in [
        "Transfer: Insurer covers card fraud.",
        "INS-2",
        "Accept: The risk is small.",
        "RISK-3",
        "Signed orders (planned)",
        "Duplicate of STRIDE.T.flow-tampering@f-order",
        "(undecided)",
        "Removed the debug port.",
        "ADR-13",
    ]:
        assert expected in text, expected


def test_a_rule_without_a_category_on_an_element_of_another_type() -> None:
    unmanaged = Rule(
        id="X.unmanaged-device", target=Device, title="{{ target.name }} is unmanaged"
    )
    gadget = Device("gadget", "Gadget")
    user = ExternalEntity("user", "User")
    model = Model(
        "devices",
        "Devices",
        profile=three_rules.profile.derive("devices", add=[unmanaged]),
        flows=[Flow("f-use", "Use", user, gadget)],
    )
    text = text_of(analyze(model).report(creation_date=DATE))
    assert "Gadget is unmanaged" in text
    assert "X.unmanaged-device" in text


class Überwachung(Enum):
    ÜBERWACHUNG = 1


class Übel(Scale):
    ÄRGER = 1
    ÖDE = 2


class ÜbelRating(Rating):
    übel: Factor[Übel]


class ÜbelResidual(Residual[ÜbelRating]):
    übel: Factor[Übel] | None = None


@pytest.mark.parametrize("place", ["category", "kind", "factor"])
def test_enum_names_can_start_with_a_non_ascii_letter(place: str) -> None:
    category = Überwachung.ÜBERWACHUNG if place == "category" else None
    kinds = [Überwachung.ÜBERWACHUNG] if place == "kind" else []
    scheme = composed_scheme(
        "übel",
        rating=ÜbelRating,
        residual=ÜbelResidual,
        levels=RiskLevel,
        level=Lookup("übel", {Übel.ÄRGER: RiskLevel.LOW, Übel.ÖDE: RiskLevel.HIGH}),
    )
    rule = Rule(id="r", target=Flow, title="T", category=category)
    flow = Flow(
        "f",
        "F",
        Process("a", "A"),
        Process("b", "B"),
        controls=[Control("c", "C", kinds=kinds)],
    )
    # Every report with the scheme names its factor, so the others leave it out.
    profile: Profile[Any] = (
        Profile("p", rules=[rule], rating_scheme=scheme)
        if place == "factor"
        else Profile("p", rules=[rule])
    )
    model = Model("m", "M", profile=profile, flows=[flow])
    assessment = Assessment(model)
    if place == "factor":
        assessment.threat(rule, flow).rate(ÜbelRating(übel=Übel.ÖDE))
    text = text_of(analyze(model, assessment).report(creation_date=DATE))
    assert {
        "category": "Category: Überwachung",
        "kind": "Kinds: Überwachung",
        "factor": "Übel: ÖDE",
    }[place] in text


def test_a_model_without_a_profile() -> None:
    user = ExternalEntity("user", "User")
    model = Model(
        "bare", "Bare", flows=[Flow("f-use", "Use", user, Process("app", "App"))]
    )
    text = text_of(analyze(model).report(creation_date=DATE))
    assert "Rating scheme: threatweaver.rating.simple" in text
    assert "The model has no rules." in text
    assert "No threats were identified." in text


class OwnedProps(ProcessProps):
    owner: Prop[str] = prop(required=True)


class OwnedProcess(Process[OwnedProps]):
    """A process whose owner must be named."""


def lint_summary(pdf: bytes) -> str:
    """The text of the lint summary, without white space (IDs are wrapped)."""
    text = text_of(pdf)
    start = text.index("Lint summary")
    return text[start : text.index("Eliminated threats", start)]


def test_the_lint_summary_of_the_shop() -> None:
    analysis = analyze(web_shop, web_shop_assessment)
    summary = lint_summary(analysis.report(creation_date=DATE))
    assert "2 findings: 0 at level deny, 2 at level warn." in summary
    squeezed = summary.replace(" ", "")
    assert "orphaned-assessment" in squeezed
    assert "STRIDE.T.flow-tampering@orders/f-store" in squeezed
    assert "STRIDE.R.no-audit-logging@orders/api" in squeezed


def test_the_lint_summary_without_findings() -> None:
    config = LintConfig({lint: LintLevel.ALLOW for lint in Lint})
    summary = lint_summary(analyze(web_shop, lints=config).report(creation_date=DATE))
    assert "No lint finding." in summary
    assert summary.count("not evaluated") == len(Lint)


@pytest.mark.parametrize(
    ("lints", "expected"),
    [
        # The threshold of the profile is on another scale than the scheme.
        (None, "not evaluated"),
        (LintConfig(untreated_risk_above=AcmeLevel.HIGH), "0"),
    ],
)
def test_the_lint_table_tells_no_findings_from_not_evaluated(
    lints: LintConfig | None, expected: str
) -> None:
    model = Model(
        "shop",
        "Web shop",
        profile=generic.profile,
        rating_scheme=acme_risk,
        flows=web_shop.flows,
        boundaries=web_shop.boundaries,
        lints=lints,
    )
    summary = " ".join(lint_summary(analyze(model).report(creation_date=DATE)).split())
    assert f"untreated-risk-above warn {expected} unvalidated-assumption" in summary


def test_the_lint_summary_has_findings_of_every_level() -> None:
    # A denied finding (a missing required property), warnings (the flow has
    # no data, the element no flow) and a lint that is off. The rule is for
    # external entities and matches nothing.
    model = Model(
        "m",
        "M",
        profile=Profile("p", rules=[three_rules.spoofing]),
        flows=[
            Flow(
                "f",
                "Flow",
                OwnedProcess("svc", "Service", OwnedProps()),
                Process("db", "DB"),
            )
        ],
        elements=[Process("lonely", "Lonely")],
    )
    with pytest.raises(LintError) as raised:
        analyze(model)
    pdf = raised.value.analysis.report(creation_date=DATE)
    summary = lint_summary(pdf)
    assert "3 findings: 1 at level deny, 2 at level warn." in summary
    squeezed = summary.replace(" ", "")
    for expected in [
        "missing-required-property",
        "disconnected-element",
        "flow-without-data",
    ]:
        assert expected in squeezed
    assert "'owner'" in summary
    # Findings at level deny come first.
    findings = summary[summary.index("Concerns") :]
    assert findings.index("deny") < findings.index("warn")
    assert pdf == analyze(model, raise_on_deny=False).report(creation_date=DATE)


def test_the_lint_summary_counts_one_finding_in_the_singular() -> None:
    config = LintConfig({Lint.ORPHANED_ASSESSMENT: LintLevel.ALLOW})
    summary = lint_summary(
        analyze(web_shop, web_shop_assessment, lints=config).report(creation_date=DATE)
    )
    assert "1 finding: 0 at level deny, 1 at level warn." in summary


# -- assumptions -------------------------------------------------------------------


def scope(pdf: bytes) -> str:
    """The text of the scope section, without white space (IDs are wrapped)."""
    text = text_of(pdf)
    return text[: text.index("System overview")].replace(" ", "")


def shop_with_assumptions() -> Analysis:
    shop = fresh_web_shop()
    vpn = Assumption(
        "vpn-only",
        "Orders only come through the VPN",
        status=AssumptionStatus.INVALID,
        relates_to=[shop.f_order, shop.internet],
        evidence=["NET-12"],
    )
    pki = Assumption(
        "pki-managed",
        "The PKI is managed",
        status=AssumptionStatus.VALIDATED,
        relates_to=[shop.order_signing],
    )
    shop.model.assumptions.extend([vpn, pki])
    tampering = shop.assessment.entries[0]
    (mitigation,) = tampering.treatments
    tampering.treatments[0] = Mitigate(
        mitigation.rationale,
        controls=[shop.order_signing],
        residual=SimpleRating.residual(level=RiskLevel.LOW),
        assumptions=[vpn, pki],
    )
    return analyze(shop.model, shop.assessment, raise_on_deny=False)


def test_a_report_without_assumptions_says_so(analysis: Analysis) -> None:
    assert "Assumptions:none" in scope(analysis.report(creation_date=DATE))


def test_the_report_lists_the_assumptions_and_what_relies_on_them() -> None:
    analysis = shop_with_assumptions()
    pdf = analysis.report(creation_date=DATE)  # PDF/UA is checked by default
    text = scope(pdf)
    assert "Assumptions:2assumptions:0unvalidated,1validated,1invalid" in text
    for expected in [
        "OrdersonlycomethroughtheVPN",
        "Evidence:NET-12",
        "vpn-only",
        "pki-managed",
        "order-signing",
        "STRIDE.T.flow-tampering@f-order",
    ]:
        assert expected in text, expected
    details = text_of(pdf).replace(" ", "")
    assert (
        "Relieson:ThePKIismanaged(validated),OrdersonlycomethroughtheVPN(invalid)"
        in (details)
    )
    assert "(reliesonaninvalidassumption)" in details
    assert "treatment-relies-on-invalid-assumption" in lint_summary(pdf).replace(
        " ", ""
    )


def test_a_report_with_assumptions_is_tagged_and_the_same_for_the_same_input() -> None:
    analysis = shop_with_assumptions()
    first = analysis.report(creation_date=DATE, pdf_ua=True)
    assert first == analysis.report(creation_date=DATE, pdf_ua=True)
    assert first == shop_with_assumptions().report(creation_date=DATE, pdf_ua=True)
    root = read_pdf(first).trailer["/Root"]
    assert root["/MarkInfo"]["/Marked"]  # pyright: ignore[reportIndexIssue]


def test_a_report_without_assumptions_has_no_relies_on_lines(
    analysis: Analysis,
) -> None:
    text = text_of(analysis.report(creation_date=DATE))
    assert "Relies on" not in text
    assert "reliesonaninvalidassumption" not in text.replace(" ", "")


def test_an_assumption_without_relations_or_threats_gets_dashes() -> None:
    shop = fresh_web_shop()
    shop.model.assumptions.append(Assumption("lonely", "Lonely"))
    analysis = analyze(shop.model, shop.assessment, raise_on_deny=False)
    text = text_of(analysis.report(creation_date=DATE))
    scope_text = text[: text.index("System overview")]
    assert "Assumptions: 1 assumption: 1 unvalidated, 0 validated, 0 invalid" in (
        scope_text
    )
    # ID, name, status, then a dash for the relations and one for the threats.
    assert "lonely Lonely unvalidated \u2013 \u2013" in scope_text


def test_a_manual_threat_is_in_the_report_and_the_model_still_passes_pdf_ua() -> None:
    fresh = fresh_web_shop()
    supply_chain = ManualThreat(
        "supply-chain",
        "Compromised {{ dependency }}",
        element=fresh.model.flows[0],
        description="A malicious update of the build.",
        category=Stride.TAMPERING,
        references=["CAPEC-538"],
    )
    fresh.model.threats.append(supply_chain)
    assessment = fresh.assessment
    assessment.threat(supply_chain).rate(SimpleRating(level=RiskLevel.MEDIUM))
    with_threat = analyze(fresh.model, assessment, raise_on_deny=False)
    pdf = with_threat.report(creation_date=DATE)
    assert pdf == with_threat.report(creation_date=DATE)
    compact = text_of(pdf).replace(" ", "")
    for expected in [
        "supply-chain@",
        "Compromised{{dependency}}",
        "Addedmanually",
        "CAPEC-538",
        "addedmanually",
    ]:
        assert expected in compact, expected
    plain = analyze(web_shop, web_shop_assessment).report(creation_date=DATE)
    assert "manual" not in text_of(plain)


# -- pairs, assets and controls in the tables ------------------------------------


def between(text: str, start: str, end: str) -> str:
    begin = text.index(start)
    return text[begin : text.index(end, begin)]


def detailed_shop(*, with_pair: bool = True) -> Model[Any]:
    """Flows `f-confirm` and `f-order` (a pair) with `f-debug` between them in
    the order of the IDs, a customer that names a safety asset, and controls
    with kinds and evidence."""
    signing = Control(
        "signing",
        "Signing",
        kinds=[ControlKind.INTEGRITY],
        evidence=["DOC-31", "AUDIT-2"],
    )
    tls = Control("tls", "TLS", kinds=[ControlKind.CONFIDENTIALITY])
    note = Control("note", "Design note")
    card = Asset("card", "Card data")
    injury = Asset("injury", "Injury to a person")
    customer = ExternalEntity("customer", "Customer", assets=[injury])
    api = Process("api", "API")
    order = Flow(
        "f-order",
        "Place order",
        customer,
        api,
        data=[card],
        controls=[signing, tls, note],
    )
    confirm = Flow(
        "f-confirm",
        "Confirm order",
        api,
        customer,
        pair=order if with_pair else None,
        controls=[tls],
    )
    debug = Flow("f-debug", "Debug port", customer, api)
    tamper = Rule(
        id="T.flow",
        target=Flow,
        category=Stride.TAMPERING,
        title="Tampering with {{ target.name }}",
    )
    spoof = Rule(
        id="S.entity",
        target=ExternalEntity,
        category=Stride.SPOOFING,
        title="Spoofing of {{ target.name }}",
    )
    return Model(
        "shop",
        "Shop",
        profile=Profile("p", rules=[tamper, spoof]),
        flows=[order, confirm, debug],
    )


def report_text(model: Model[Any]) -> str:
    return text_of(analyze(model).report(creation_date=DATE))


# -- boundaries, flows and references ------------------------------------------


class BusProps(FlowProps):
    replay_window: Prop[int] = prop(default=15)


class Bus(Flow[BusProps]):
    """A flow with a default replay window in minutes."""


def test_flow_details_include_defaults_but_not_unset_properties() -> None:
    source, destination = Process("a", "Sender"), Process("b", "Receiver")
    send = Bus(
        "send",
        "Send",
        source,
        destination,
        description="Over the private bus.",
        props=BusProps(encrypted=False, protocol="AMQP"),
    )
    reply = Flow("reply", "Reply", destination, source, pair=send)
    flows = between(
        report_text(Model("m", "M", flows=[send, reply])), "Data flows", "Assets"
    )
    assert flows.count("Properties:") == 1
    assert "Over the private bus." in flows
    assert "encrypted: no" in flows and "protocol: AMQP" in flows
    assert "replay_window: 15" in flows and "authenticated:" not in flows


def test_boundary_descriptions_appear_with_their_names() -> None:
    app = Process("app", "App")
    site = Boundary("site", "Office", [app], description="Private network.")
    text = report_text(Model("m", "M", elements=[app], boundaries=[site]))
    assert "Office Private network." in between(text, "Trust boundaries", "Data flows")


def test_table_references_distinguish_objects_with_the_same_name() -> None:
    east, west = Process("east", "Gateway"), Process("west", "Gateway")
    orders, logs = Asset("orders", "Data"), Asset("logs", "Data")
    send = Flow(
        "send", "Sync", east, west, data=[orders], controls=[Control("c", "TLS")]
    )
    reply = Flow("reply", "Sync", west, east, data=[logs], pair=send)
    model = Model(
        "sync",
        "Replication",
        flows=[send, reply, Flow("audit", "Client", east, Process("app", "Client"))],
        assets=[orders, logs],
        boundaries=[Boundary("a", "Site", [east]), Boundary("b", "Site", [west])],
    )
    text = report_text(model)
    flows = between(text, "Data flows", "Assets")
    assert "Gateway (east) Gateway (west)" in flows
    assert "Gateway (west) Gateway (east)" in flows
    assert "Client (app)" not in flows
    assert "Data (orders); Paired with: Sync (reply)" in flows
    assert "Data (logs); Paired with: Sync (send)" in flows
    assert "Site (a)" in text and "Site (b)" in text
    assert "Sync (send)" in between(text, "Controls ID", "Lint summary")
    assert "Sync (reply)" in between(text, "Carried or held by", "Mitigation status")


def test_the_threats_distinguish_controls_and_assumptions_with_the_same_name() -> None:
    edge, core = Control("edge", "TLS"), Control("core", "TLS")
    berlin, paris = Assumption("berlin", "VPN only"), Assumption("paris", "VPN only")
    api = Process("api", "API", controls=[edge, core, Control("waf", "Firewall")])
    model = Model(
        "m",
        "M",
        elements=[api],
        assumptions=[berlin, paris],
        threats=[ManualThreat("spoofing", "Spoofing", element=api)],
    )
    assessment = Assessment(model)
    low = SimpleRating(level=RiskLevel.LOW)
    assessment.threat("spoofing@api").rate(low).treat(
        Mitigate(
            "TLS.",
            controls=[edge],
            assumptions=[paris],
            residual=SimpleRating.residual(level=RiskLevel.LOW),
        )
    )
    assessment.threat("tampering@api").treat(
        Eliminate("Gone.", change_reference="ADR-1", assumptions=[berlin])
    )
    text = text_of(analyze(model, assessment).report(creation_date=DATE))
    details = between(text, "Threat details", "Controls ID")
    assert "Controls: TLS (edge) (planned)" in details
    assert "TLS (core) (implemented)" in details
    assert "Firewall (implemented)" in details
    assert "Relies on: VPN only (paris) (unvalidated)" in details
    assert "Relies on: VPN only (berlin) (unvalidated)" in text


def test_the_flows_of_a_pair_follow_each_other_and_name_the_counterpart() -> None:
    text = report_text(detailed_shop())
    flows = between(text, "Data flows", "Assets")
    # By ID the pair is split by `f-debug`.
    ids = ("f-confirm", "f-order", "f-debug")
    positions = [flows.index(flow_id) for flow_id in ids]
    assert positions == sorted(positions)
    assert "Paired with" in flows
    assert "Place order" in flows[flows.index("f-confirm") : flows.index("f-order")]
    assert "Confirm order" in flows[flows.index("f-order") : flows.index("f-debug")]


def test_without_a_pair_the_flows_omit_the_counterpart_and_keep_their_order() -> None:
    text = report_text(detailed_shop(with_pair=False))
    flows = between(text, "Data flows", "Assets")
    assert "Paired with" not in flows
    ids = ("f-confirm", "f-debug", "f-order")
    positions = [flows.index(flow_id) for flow_id in ids]
    assert positions == sorted(positions)


def test_an_unpaired_flow_has_a_dash_for_its_counterpart() -> None:
    text = report_text(detailed_shop())
    flows = between(text, "Data flows", "Assets")
    after_debug = flows[flows.index("f-debug") :]
    assert "Paired with" in flows
    assert "Paired with: \N{EN DASH}" in after_debug


# -- named assets --------------------------------------------------------------


def test_a_named_asset_is_an_affected_asset_of_the_threat() -> None:
    text = report_text(detailed_shop())
    details = between(text, "6 Threat details", "7 Controls")
    spoofing = details[details.index("Spoofing of Customer") :]
    spoofing = spoofing[: spoofing.index("Tampering with Confirm order")]
    assert "Affected assets: Injury to a person" in spoofing


def test_the_asset_table_says_when_an_element_names_an_asset() -> None:
    text = report_text(detailed_shop())
    assets = between(text, "Assets", "Mitigation status")
    assert "Carried, held or named by" in assets
    assert "Injury to a person" in assets


def test_without_named_assets_the_table_only_speaks_of_carrying_and_holding() -> None:
    plain = Model(
        "p",
        "P",
        flows=[
            Flow(
                "f",
                "F",
                ExternalEntity("x", "X"),
                Process("y", "Y"),
                data=[Asset("card", "Card data")],
            )
        ],
    )
    text = report_text(plain)
    assert "Carried or held by" in text
    assert "Carried, held or named by" not in text


# -- kinds and evidence of controls --------------------------------------------


def test_relevant_controls_come_before_the_others() -> None:
    text = report_text(detailed_shop())
    details = between(text, "6 Threat details", "7 Controls")
    order = details[details.index("Tampering with Place order") :]
    assert "Relevant controls: Signing (implemented)" in order
    others = (
        "Other controls on the element: Design note (implemented), TLS (implemented)"
    )
    assert others in order
    assert order.index("Relevant controls") < order.index("Other controls")


def test_without_a_relevant_control_all_are_the_controls_on_the_element() -> None:
    text = report_text(detailed_shop())
    details = between(text, "6 Threat details", "7 Controls")
    confirm = details[details.index("Tampering with Confirm order") :]
    confirm = confirm[: confirm.index("Tampering with Place order")]
    assert "Controls on the element: TLS (implemented)" in confirm
    assert "Relevant controls" not in confirm
    assert "Other controls" not in confirm


def test_the_controls_table_has_kinds_and_evidence() -> None:
    text = report_text(detailed_shop())
    controls = between(text, "Controls ID", "Lint summary")
    assert "Kinds" in controls
    assert "Evidence" in controls
    assert "Integrity" in controls
    assert "Confidentiality" in controls
    assert "DOC-31, AUDIT-2" in controls


def test_without_kinds_and_evidence_the_controls_omit_both_labels() -> None:
    plain = Model(
        "p",
        "P",
        flows=[
            Flow(
                "f",
                "F",
                ExternalEntity("x", "X"),
                Process("y", "Y"),
                controls=[Control("c", "Control")],
            )
        ],
    )
    text = report_text(plain)
    controls = between(text, "Controls ID", "Lint summary")
    assert "Kinds" not in controls
    assert "Evidence" not in controls


def test_the_detailed_report_is_the_same_twice_and_conforms_to_pdf_ua() -> None:
    analysis = analyze(detailed_shop())
    first = analysis.report(creation_date=DATE)
    assert first == analysis.report(creation_date=DATE)
    # `pdf_ua` is on by default: a report that doesn't conform raises.
    assert first.startswith(b"%PDF-")


# -- risk colors in the diagram ------------------------------------------------


def test_the_diagram_is_colored_by_risk_on_request(analysis: Analysis) -> None:
    plain = analysis.report(creation_date=DATE)
    assert analysis.report(creation_date=DATE, diagram_risk_colors=False) == plain
    assert "not rated, not safe" not in text_of(plain)
    colored = analysis.report(creation_date=DATE, diagram_risk_colors=True)
    text = text_of(colored)
    assert "This means not rated, not safe." in text
    assert "Place order HIGH" in text
    assert any(
        text.startswith("Data flow diagram of Web shop")
        and text.endswith("The labels name the highest risk level after treatment.")
        for text in alternative_texts(colored)
    )


def test_a_custom_template_gets_the_option_for_the_diagram(
    analysis: Analysis, tmp_path: Path
) -> None:
    template = write_template(
        tmp_path / "template",
        """#import "@threatweaver/default-report:1.0.0": *
#let data = json("data.json")
#show: report-style.with(data)
#diagram-section(data)
""",
    )
    for option in (True, False):
        pdf = analysis.report(
            template=template, creation_date=DATE, diagram_risk_colors=option
        )
        assert ("not rated, not safe" in text_of(pdf)) is option
