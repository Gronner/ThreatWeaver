"""The requirement trace names tests and files that exist, and it is complete.

The trace writes a test as `<path from the root>::<name>`. A reference in any other
form is a problem and isn't skipped, so that a row can't lose its evidence quietly.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from helpers import ROOT

REQUIREMENTS = ROOT / "docs" / "requirements" / "stakeholder-requirements.md"
SCENARIOS = ROOT / "docs" / "design" / "10_quality_requirements.md"
TRACE = ROOT / "docs" / "requirements" / "requirement-trace.md"
TYPING = "tests/python/test_typing.py"

# The first cell of a row, if it is the ID of a requirement or of a scenario.
ROW_ID = re.compile(r"^\| (SR-[A-Z]+-\d+(?:\.\d+)?|[A-Z]\d+) \|", re.MULTILINE)
CODE_SPAN = re.compile(r"`([^`]*)`")
TEST = re.compile(r"((?:tests|src)/[\w/]+\.(?:py|rs))::(\w+)")
FILE = re.compile(r"[\w./-]+\.(?:py|rs|typ|yaml)")
# What looks like a test, a file or a part of a reference. A code span with this in
# it that is neither a `TEST` nor a `FILE` is malformed.
STRAY = re.compile(r"\b(?:test|check)_\w+|::\w*|[\w./-]+\.(?:py|rs|typ|yaml)\b")


def text_of(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def is_test(path: str, name: str) -> bool:
    """Whether the file has a test function of this name.

    pytest runs `test_...` in the files `test_*.py`. The typing checks are called
    `check_...`. pyright runs them, and they are only in `test_typing.py`.
    """
    if not (ROOT / path).is_file():
        return False
    if path.endswith(".rs"):
        pattern = rf"#\[test\]\s+(?:#\[[^\n]*\]\s+)*fn {name}\("
    elif re.fullmatch(r"tests/python/test_\w+\.py", path) and (
        name.startswith("test_") or (path == TYPING and name.startswith("check_"))
    ):
        pattern = rf"^def {name}\("
    else:
        return False
    return re.search(pattern, text_of(ROOT / path), re.MULTILINE) is not None


def problems_of_row(row: str) -> list[str]:
    """What is wrong with the tests and files that one row of the trace names."""
    problems: list[str] = []
    for span in CODE_SPAN.findall(row):
        if reference := TEST.fullmatch(span):
            if not is_test(reference[1], reference[2]):
                problems.append(f"no such test: {span}")
        elif FILE.fullmatch(span):
            if not (ROOT / span).is_file():
                problems.append(f"no such file: {span}")
        elif STRAY.search(span):
            problems.append(f"not <path>::<name>: {span}")
    outside = CODE_SPAN.sub("", row)
    problems += [f"not in backticks: {stray}" for stray in STRAY.findall(outside)]
    if "`" in outside:
        problems.append("a backtick without its counterpart")
    _, _, status, evidence, *_ = row.split("|")
    if (
        status.strip() == "done"
        and not any(TEST.fullmatch(span) for span in CODE_SPAN.findall(evidence))
        and not re.search(r"\bNo test:\s+\S", evidence)
    ):
        problems.append("no test or reason")
    return problems


def rows_of(text: str) -> dict[str, str]:
    rows = [line for line in text.splitlines() if ROW_ID.match(line)]
    return {ROW_ID.findall(row)[0]: row for row in rows}


def test_every_test_and_file_in_the_trace_exists() -> None:
    rows = rows_of(text_of(TRACE))
    problems = {id: problems_of_row(row) for id, row in rows.items()}
    assert {id: found for id, found in problems.items() if found} == {}


def test_every_requirement_and_scenario_has_one_row() -> None:
    expected = ROW_ID.findall(text_of(REQUIREMENTS)) + ROW_ID.findall(
        text_of(SCENARIOS)
    )
    assert ROW_ID.findall(text_of(TRACE)) == expected


def test_done_needs_a_test_or_a_reason_why_there_is_none() -> None:
    assert problems_of_row("| X1 | done | `Flow` | |") == ["no test or reason"]
    assert problems_of_row("| X1 | done | No test: | |") == ["no test or reason"]
    assert not problems_of_row("| X1 | done | No test: checked by hand. | |")
    assert not problems_of_row("| X1 | after v1 | | |")


GOOD_RUST = "tests/integration/webshop.rs::id_syntax_is_checked"


@pytest.mark.parametrize(
    ("row", "problem"),
    [
        ("`tests/integration/webshop.rs::renamed`", "no such test"),
        ("`tests/integration/rules.rs::id_syntax_is_checked`", "no such test"),
        ("`tests/python/helpers.py::problems_of`", "no such test"),
        ("`tests/python/helpers.py::check_golden`", "no such test"),
        ("`tests/python/test_lowering.py::check_misuse_is_rejected`", "no such test"),
        ("`benchmarks/measure.py::test_it`", "not <path>::<name>"),
        ("`tests/python/test_gone.py::test_it`", "no such test"),
        ("`tests/python/test_gone.py`", "no such file"),
        ("`test_lowering.py`", "no such file"),
        ("`webshop.rs::id_syntax_is_checked`", "not <path>::<name>"),
        (f"`{GOOD_RUST}`, `::boundary_cycles_are_reported_once`", "not <path>::<name>"),
        (f"`{GOOD_RUST}[case]`", "not <path>::<name>"),
        ("`tests/integration/webshop.rs:id_syntax_is_checked`", "not <path>::<name>"),
        ("`tests/integration/webshop.rs::`", "not <path>::<name>"),
        ("`tests/integration/webshop::id_syntax_is_checked`", "not <path>::<name>"),
        ("`tests/python/test_lowering.py test_it`", "not <path>::<name>"),
        ("`test_values_of_the_wrong_type_are_reported`", "not <path>::<name>"),
        (GOOD_RUST, "not in backticks"),
        ("tests/integration/webshop.rs:id_syntax_is_checked", "not in backticks"),
        (f"`{GOOD_RUST}", "not in backticks"),
    ],
)
def test_a_reference_that_is_wrong_or_unreadable_is_a_problem(
    row: str, problem: str
) -> None:
    assert problems_of_row(f"| X1 | done | {row} | |")[0].startswith(problem)
    assert problems_of_row(f"| X1 | done | `{GOOD_RUST}` | |") == []
