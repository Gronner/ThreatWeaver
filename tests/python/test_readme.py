"""The example of the README: it runs, and prints what the README says."""

from __future__ import annotations

import re
from pathlib import Path

from helpers import ROOT, read_pdf, run_python


def block(section: str, language: str) -> str:
    """The code block of a language in a section, of which there is one."""
    (text,) = re.findall(rf"^```{language}\n(.*?)^```$", section, re.DOTALL | re.M)
    return text


def test_the_example_of_the_readme_prints_its_output(tmp_path: Path) -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    section = readme.split("\n## Example\n")[1].split("\n## ")[0]
    script = tmp_path / "web_shop.py"
    script.write_text(block(section, "python"), encoding="utf-8")

    output = run_python(tmp_path, script.name)

    assert output == block(section, "text")
    assert read_pdf((tmp_path / "web-shop.pdf").read_bytes()).pages
