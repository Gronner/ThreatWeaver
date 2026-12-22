"""Python operations called from the embedded interpreter."""

import json
import sys
from collections import Counter
from datetime import date
from io import BytesIO
from pathlib import Path

import workload

from threatweaver import Analysis, Assessment, Model, RiskLevel, SimpleRating, analyze
from threatweaver._lower import IR, lower_with_scales
from threatweaver.rating import Scale

type Inputs = tuple[Model[SimpleRating], Assessment[SimpleRating]]


# Nodes, flows, elements, rules, compatible pairs, threats, entries, findings.
ROWS = {
    25: (100, 150, 250, 500, 40000, 225, 57, 168),
    50: (200, 300, 500, 500, 80000, 450, 113, 337),
    100: (400, 600, 1000, 500, 160000, 900, 225, 675),
    200: (800, 1200, 2000, 500, 320000, 1800, 450, 1350),
    400: (1600, 2400, 4000, 500, 640000, 3600, 900, 2700),
}


class Case:
    def __init__(self, size: int, *, report: bool = False):
        self.size = size
        self.report = report
        self.inputs = self.construct()
        self.ir, _ = lower_with_scales(*self.inputs)

    def construct(self) -> Inputs:
        return workload.build(self.size, report=self.report)

    def lower(self) -> tuple[IR, dict[str, type[Scale]]]:
        return lower_with_scales(*self.inputs)

    def encode(self) -> str:
        return json.dumps(self.ir, allow_nan=False)

    def consume(self) -> tuple[Analysis, Inputs, object, object]:
        inputs = self.construct()
        result = analyze(*inputs)
        return result, inputs, result.threats, result.lints

    def public(self) -> Analysis:
        return analyze(*self.inputs)

    def verify(self, result: Analysis, expected: tuple[int, ...]) -> None:
        elements = self.ir["elements"]
        rules = self.ir["rules"]
        targets = Counter(rule["target"] for rule in rules)
        pairs = sum(targets[name] for item in elements for name in item["types"])
        flows = sum("flow" in item for item in elements)
        counts = (
            len(elements) - flows,
            flows,
            len(elements),
            len(rules),
            pairs,
            len(result.threats),
            len(self.ir["assessment"]),
            len(result.lints),
        )
        if counts != expected:
            raise ValueError(f"{self.size} services: counts {counts} != {expected}")
        if result.orphans or any(t.undecided for t in result.threats):
            raise ValueError("orphans or undecided threats")
        rated = [t.rating.level for t in result.threats if t.rating]
        if rated != [RiskLevel.MEDIUM] * len(self.ir["assessment"]):
            raise ValueError("unexpected ratings")
        if any(f.lint != "unassessed-threat" for f in result.lints) or sorted(
            f.threats for f in result.lints
        ) != sorted((t.id,) for t in result.threats if not t.rating):
            raise ValueError("unexpected findings")

    def prepare(self, view: str) -> Analysis:
        result = (
            analyze(*self.inputs, raise_on_deny=False)
            if view == "lints"
            else self.public()
        )
        if vars(result)["_" + view] is not None:
            raise ValueError(f"already cached: {view}")
        return result


REPORT_DATE = date(2026, 12, 21)
REPORT_ROWS = {
    25: (100, 150, 250, 3, 225, 100, 25, 75),
    500: (2000, 3000, 5000, 3, 4500, 2000, 500, 1500),
}


def diagram_status(nodes: int, flows: int) -> str:
    # Check the documented limits independently of the Rust diagram builder.
    return "too_large" if nodes > 100 or flows > 200 else "drawn"


def prepare_report(size: int, output: str, packages: str) -> tuple[Analysis, str, str]:
    check_paths(Path(packages))
    case = Case(size, report=True)
    result = case.public()
    row = REPORT_ROWS[size]
    case.verify(result, row)
    record_counts(Path(output), f"report-{size}", row)
    nodes, flows = row[:2]
    return result, case.encode(), diagram_status(nodes, flows)


def inspect_report(result: Analysis, size: int, output: str, status: str) -> bytes:
    pdf = render(result)
    metrics: dict[str, int | str] = {"diagram": status, "bytes": len(pdf)}
    if sys.platform == "linux":
        import resource

        metrics["peak_rss_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    metrics["pages"] = inspect_pdf(pdf, size, status)
    print(size, metrics, flush=True)
    (Path(output) / f"report-{size}.json").write_text(
        json.dumps(metrics), encoding="utf-8"
    )
    return pdf


def render(result: Analysis) -> bytes:
    return result.report(creation_date=REPORT_DATE, language="en", pdf_ua=True)


def inspect_pdf(pdf: bytes, size: int, status: str) -> int:
    from pypdf import PdfReader

    pages = PdfReader(BytesIO(pdf)).pages
    text = "".join("".join(page.extract_text().split()) for page in pages)
    check_content(text, size, status)
    return len(pages)


def check_content(text: str, size: int, status: str) -> None:
    overview = text.partition("Systemoverview")[2]
    notice = "Thediagramisleftout."
    diagram, legend, _ = overview.partition("Boxesareexternalentities")
    if status == "drawn":
        if (
            not legend
            or notice in overview
            or not all(name in diagram for name in ("Client0", "Worker", "Readorder"))
        ):
            raise ValueError("missing or incorrect diagram")
    elif (
        legend
        or f"{notice}Themodelhas{size * 4}elementsand{size * 6}flows" not in overview
    ):
        raise ValueError("missing or incorrect omission notice")
    if f"logging@service-{size - 1}/gateway" not in overview:
        raise ValueError("last service missing from report")


def cached(result: Analysis, view: str, value: object) -> None:
    if getattr(result, view) is not value:
        raise ValueError(f"not cached: {view}")


def check_paths(packages: Path) -> None:
    for name in ("threatweaver", "threatweaver._core"):
        path = Path(str(sys.modules[name].__file__)).resolve()
        if path.parent != packages.resolve() / "threatweaver":
            raise RuntimeError(f"wrong import: {name} from {path}")
        print(f"{name}: {path}", flush=True)


def compare(directory: Path, size: int, threats: str, findings: str) -> None:
    path = directory / f"{size}.json"
    snapshot = json.dumps([threats, findings])
    if path.exists():
        if path.read_text(encoding="utf-8") != snapshot:
            raise ValueError("different threats or findings across threads")
        print("Matched threats and findings across threads", flush=True)
    else:
        path.write_text(snapshot, encoding="utf-8")


def prepare(size: int, output: str, packages: str) -> tuple[Case, str, str, str]:
    check_paths(Path(packages))
    case = Case(size)
    result = case.public()
    if vars(result)["_lints"] is None or vars(result)["_threats"] is not None:
        raise ValueError("unexpected default analyze boundary")
    case.verify(result, ROWS[size])
    handle = vars(result)["_handle"]
    threats, findings = handle.threats_json(), handle.lints_json()
    compare(Path(output), size, threats, findings)
    record_counts(Path(output), str(size), ROWS[size])
    return case, case.encode(), threats, findings


def record_counts(output: Path, name: str, row: tuple[int, ...]) -> None:
    counts = dict(
        zip(
            (
                "nodes",
                "flows",
                "elements",
                "rules",
                "pairs",
                "threats",
                "entries",
                "findings",
            ),
            row,
            strict=True,
        )
    )
    print(name, counts, flush=True)
    (output / f"counts-{name}.json").write_text(json.dumps(counts), encoding="utf-8")
