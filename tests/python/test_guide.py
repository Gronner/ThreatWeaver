"""Run the guide as a reader copying the blocks into an empty directory."""

from __future__ import annotations

import re
from pathlib import Path

from helpers import ROOT, run_python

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
