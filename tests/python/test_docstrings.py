"""The examples in the docstrings of the public names: they run, and give the output
that they show."""

from __future__ import annotations

import doctest
import importlib
import inspect
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any, cast

import pytest

import threatweaver
from test_public_names import PUBLIC


def docstrings() -> Iterator[tuple[str, str]]:
    """The docstrings of the public classes and functions and of their members."""
    found: dict[int, str] = {}
    for module_name, names in PUBLIC.items():
        module = importlib.import_module(module_name)
        yield module_name, module.__doc__ or ""
        for name in names.split():
            value = getattr(module, name)
            if not (inspect.isclass(value) or inspect.isfunction(value)):
                continue
            if id(value) in found:
                continue
            found[id(value)] = name
            yield f"{module_name}.{name}", value.__doc__ or ""
            if inspect.isclass(value):
                for member_name, member in vars(cast("type[Any]", value)).items():
                    if inspect.isroutine(member) or isinstance(member, property):
                        text = inspect.getdoc(member) or ""
                        yield f"{module_name}.{name}.{member_name}", text


def examples() -> dict[str, list[doctest.Example]]:
    parser = doctest.DocTestParser()
    parsed = {name: parser.get_examples(text) for name, text in docstrings()}
    return {name: found for name, found in parsed.items() if found}


EXAMPLES = examples()


@pytest.mark.parametrize("name", EXAMPLES)
def test_an_example_in_a_docstring_gives_its_output(
    name: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The classes of an example look up the names of their annotations in a module.
    module = ModuleType("example")
    monkeypatch.setitem(sys.modules, module.__name__, module)
    test = doctest.DocTest(EXAMPLES[name], vars(module), name, None, None, None)
    runner = doctest.DocTestRunner()
    runner.run(test, clear_globs=False)
    assert runner.summarize(verbose=False).failed == 0, capsys.readouterr().out


def test_no_example_is_left_out() -> None:
    # Python doesn't keep the docstrings of attributes and constants, for example.
    package = Path(threatweaver.__file__).parent
    lines = [
        line
        for path in package.rglob("*.py")
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip().startswith(">>>")
    ]
    assert len(lines) == sum(len(found) for found in EXAMPLES.values()) > 0
