"""Run the guide as a reader copying the blocks into an empty directory."""

from __future__ import annotations

import re
import shutil
from pathlib import Path

from helpers import ROOT, read_pdf, run_python, text_of

GUIDE = ROOT / "docs/site/guide"


def blocks(page: Path) -> list[tuple[str, str]]:
    source = page.read_text(encoding="utf-8")
    examples: list[tuple[str, str]] = re.findall(
        r"^```([^\n]+)\n(.*?)^```$", source, re.M | re.S
    )
    assert source.count("```") == 2 * len(examples), page
    return examples


def test_quickstart_matches_the_guide(tmp_path: Path) -> None:
    program = ""
    output = ""
    for name in ("model", "analyze", "manual", "assess"):
        page = blocks(GUIDE / f"{name}.md")
        assert page and page[0][0] == "python"
        for language, code in page:
            if language == "python":
                program += code + "\n"
            else:
                assert language == "text"
                output += code
        script = tmp_path / "quickstart.py"
        script.write_text(program, encoding="utf-8")
        assert run_python(tmp_path, script.name) == output, name

    example = ROOT / "examples/quickstart.py"
    assert program.rstrip() == example.read_text(encoding="utf-8").rstrip()
    assert run_python(tmp_path, str(example)) == output


def listing(page: str, *languages: str) -> list[str]:
    examples = blocks(GUIDE / f"{page}.md")
    assert tuple(language for language, _ in examples) == languages
    return [code for _, code in examples]


def test_ci_rejects_the_untreated_risk(tmp_path: Path) -> None:
    shutil.copy(ROOT / "examples/quickstart.py", tmp_path)
    check, output, treatment, override = listing(
        "lints", "python", "text", "python", "python"
    )
    script = tmp_path / "check.py"
    script.write_text(check, encoding="utf-8")
    assert run_python(tmp_path, script.name, expected_exit=1) == output
    assert check.count("policy =") == 1
    script.write_text(
        check.replace("policy =", treatment + "\npolicy ="), encoding="utf-8"
    )
    assert run_python(tmp_path, script.name) == ""
    assert run_python(tmp_path, "-c", override) == ""


def test_the_guide_reports(tmp_path: Path) -> None:
    shutil.copy(ROOT / "examples/quickstart.py", tmp_path)
    (report,) = listing("report", "python")
    assert run_python(tmp_path, "-c", report) == ""
    overview = text_of((tmp_path / "locker.pdf").read_bytes())
    assert "Parcel locker" in overview and "Check code" in overview
    template, render = listing("template", "typst", "python")
    directory = tmp_path / "status"
    directory.mkdir()
    (directory / "main.typ").write_text(template, encoding="utf-8")
    assert run_python(tmp_path, "-c", render) == ""
    status = text_of((tmp_path / "status.pdf").read_bytes())
    assert "Status of Parcel locker" in status
    assert "HIGH 2 1" in status and "LOW 0 1" in status
    unassessed = render.replace("result", "initial")
    assert run_python(tmp_path, "-c", unassessed) == ""
    assert "HIGH 0 0" in text_of((tmp_path / "status.pdf").read_bytes())

    # A local package with a transitive import needs no package registry.
    vendor = directory / "vendor"
    (vendor / "plot").mkdir(parents=True)
    (vendor / "title.typ").write_text('#let title = "Local chart"', encoding="utf-8")
    (vendor / "plot/lib.typ").write_text(
        '#import "/vendor/title.typ": title\n#let chart = [#title]', encoding="utf-8"
    )
    (directory / "main.typ").write_text(
        template + '\n#import "/vendor/plot/lib.typ": chart\n#chart', encoding="utf-8"
    )
    assert run_python(tmp_path, "-c", render) == ""
    assert "Local chart" in text_of((tmp_path / "status.pdf").read_bytes())


def test_the_guide_names_every_block() -> None:
    package = ROOT / "resources/packages/threatweaver-default-report-1.0.0"
    library = (package / "lib.typ").read_text(encoding="utf-8")
    (exported,) = re.findall(r'^#import "blocks\.typ": (.*)$', library, re.M)
    page = (GUIDE / "template.md").read_text(encoding="utf-8")
    rows = [line for line in page.splitlines() if line.startswith("|")]
    named = re.findall(r"`([a-z-]+)`", "\n".join(rows))
    assert sorted(named) == sorted(exported.split(", "))
    assert "lints-section" in library


def test_extensions_build_on_the_locker(tmp_path: Path) -> None:
    shutil.copy(ROOT / "examples/quickstart.py", tmp_path)
    script = tmp_path / "extend.py"
    (program,) = listing("properties", "python")
    script.write_text(program, encoding="utf-8")
    assert run_python(tmp_path, script.name) == ""
    expected = ""
    for name in ("rules", "rating"):
        code, output = listing(name, "python", "text")
        program += "\n\n" + code
        expected += output
        script.write_text(program, encoding="utf-8")
        assert run_python(tmp_path, script.name) == expected


def test_element_types_of_a_module(tmp_path: Path) -> None:
    types, use, threats, mistakes, problems, extended, cloud, found = listing(
        "element-types",
        *("python", "python", "text", "python", "text", "python", "python", "text"),
    )
    module = tmp_path / "locker_types.py"
    module.write_text(types, encoding="utf-8")
    script = tmp_path / "vault.py"
    script.write_text(use, encoding="utf-8")
    assert run_python(tmp_path, script.name) == threats
    # What the page says about other lifetimes of the key.
    old_key = (
        "\nprint([t.undecided for t in check(keys) if t.rule_id == 'locker.old-key'])\n"
    )
    assert use.count(", lifetime_days=90") == 1
    for lifetime, undecided in (
        (", lifetime_days=365", "[]"),
        (", lifetime_days=366", "[False]"),
        ("", "[True]"),
    ):
        changed = use.replace(", lifetime_days=90", lifetime) + old_key
        script.write_text(changed, encoding="utf-8")
        output = run_python(tmp_path, script.name)
        assert output.splitlines()[-1] == undecided, lifetime
    script.write_text(use + mistakes, encoding="utf-8")
    assert run_python(tmp_path, script.name) == threats + problems
    # The reader replaces the class `KeyStore`, and the rest still works.
    closed = re.findall(r"^class KeyStore\(.*?\n\n\n", types, re.M | re.S)
    assert len(closed) == 1
    module.write_text(types.replace(closed[0], extended + "\n\n"), encoding="utf-8")
    script.write_text(use + mistakes + cloud, encoding="utf-8")
    assert run_python(tmp_path, script.name) == threats + problems + found


def test_surprising_results(tmp_path: Path) -> None:
    examples = listing("results", *(["python"] * 9), "typst", "python", "python")
    for index, code in enumerate(examples):
        if index == 9:
            directory = tmp_path / "landscape"
            directory.mkdir()
            (directory / "main.typ").write_text(code, encoding="utf-8")
        else:
            script = tmp_path / f"case_{index}.py"
            script.write_text(code, encoding="utf-8")
            assert run_python(tmp_path, script.name) == "", index
    page = read_pdf((tmp_path / "landscape.pdf").read_bytes()).pages[0]
    assert page.mediabox.width > page.mediabox.height


def test_no_guide_example_is_left_out() -> None:
    pages = {
        "model",
        "analyze",
        "manual",
        "assess",
        "lints",
        "report",
        "template",
        "properties",
        "rules",
        "rating",
        "element-types",
        "results",
    }
    for page in GUIDE.glob("*.md"):
        if page.stem not in pages:
            assert all(language == "{toctree}" for language, _ in blocks(page)), page
