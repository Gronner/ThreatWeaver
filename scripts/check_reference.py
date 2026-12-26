"""Check that the reference of the Python API is complete, for `just docs`.

    python scripts/check_reference.py target/docs/html

It compares the built pages with the installed package. The public names are those in
the `__all__` of the modules without an underscore in their path (chapter 8.14).
Everything public has to be in the reference, and nothing else. The signatures have to
show the arguments of generic types.

The internal API has pages of its own in `internal/`. They don't count as reference, and
a public name must not be there. The documentation of `main` has every internal module,
that of a release none. The guide and the reference don't link to these pages.

HIDDEN and NO_CONSTRUCTOR are lists of their own next to those of the site, so that
nothing gets hidden or shown by a mistake in one place.
"""

from __future__ import annotations

import ast
import functools
import importlib
import inspect
import pkgutil
import re
import sys
import textwrap
import typing
import zlib
from enum import Enum
from html import unescape
from pathlib import Path
from types import ModuleType
from typing import Any, cast

ROOT = Path(__file__).resolve().parent.parent

# The directory of the internal API in the site.
INTERNAL = "internal/"

# Members without an underscore that aren't public.
HIDDEN = {
    "Assessment": "entries",
    "Component": "all_elements",
    "Entry": "threat ratings treatments verifications triages",
    "Expr": "node",
    "LintConfig": "on_scale over",
    "ListExpr": "node",
    "PairExpr": "node",
    "Prop": "default required name owner has_default",
    "RatingScheme": "kind problems",
}

# The operators of rule expressions are public.
SPECIAL = {
    "Expr": "__eq__ __ne__ __lt__ __le__ __gt__ __ge__ __and__ __or__ __invert__"
}

NO_CONSTRUCTOR = """
    Analysis AssumptionView ControlView EliminatedThreat FactorView LintFinding Orphan
    RatingView Threat TreatmentView TriageView VerificationView
    Entry Treatment Expr ListExpr PairExpr Prop RequestResponse RatingScheme
    LintError ModelError ReportError
"""


def public_modules(package: ModuleType) -> list[ModuleType]:
    names = [
        module.name
        for module in pkgutil.walk_packages(package.__path__, f"{package.__name__}.")
        if not any(part.startswith("_") for part in module.name.split("."))
    ]
    return [package, *map(importlib.import_module, names)]


@functools.cache
def set_on_self(cls: type[Any]) -> set[str]:
    """The attributes that the methods of a class set, which autodoc doesn't see."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(cls)))
    return {
        node.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and isinstance(node.ctx, ast.Store)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
    }


def members(cls: type[Any], package: str, public: set[int]) -> set[str]:
    """The public members of a class, without those that a public base shows."""
    found: set[str] = set()
    for base in cls.__mro__:
        if base.__module__.partition(".")[0] != package:
            continue
        if base is not cls and id(base) in public:
            continue
        found |= set(vars(base)) | set(inspect.get_annotations(base))
        found |= set_on_self(base)
    if issubclass(cls, Enum):
        found |= set(cls.__members__)
    inherited = {
        name
        for base in cls.__mro__[1:]
        if id(base) in public
        for name in members(base, package, public)
    }
    # A class can document an inherited attribute again if it changes it.
    found -= inherited - set(vars(cls)) - set(inspect.get_annotations(cls))
    found = {name for name in found if not name.startswith("_")}
    found |= set(SPECIAL.get(cls.__name__, "").split())
    return found - set(HIDDEN.get(cls.__name__, "").split())


def expected(package: ModuleType) -> set[str]:
    """The full names that the reference has to have."""
    modules = public_modules(package)
    exported = {module.__name__: list(module.__all__) for module in modules}
    values = [
        (module.__name__, name, getattr(module, name))
        for module in modules
        for name in exported[module.__name__]
    ]
    public = {id(value) for _, _, value in values if inspect.isclass(value)}
    found: set[str] = set()
    for module_name, name, value in values:
        # A name that the package exports is documented there.
        if getattr(package, name, None) is value and name in exported[package.__name__]:
            module_name = package.__name__
        found.add(f"{module_name}.{name}")
        if inspect.isclass(value):
            cls = cast("type[Any]", value)
            found |= {
                f"{module_name}.{name}.{member}"
                for member in members(cls, package.__name__, public)
            }
    return found


def documented(
    inventory: bytes, *, internal: bool = False, modules: bool = False
) -> set[str]:
    """The Python names in an `objects.inv`, or the modules, without second names.

    Those of the internal API or all others.
    """
    *_, packed = inventory.split(b"\n", 4)
    found: set[str] = set()
    for line in zlib.decompress(packed).decode().splitlines():
        name, kind, priority, page, *_ = line.split(" ")
        # `threatweaver.model.Flow` leads to `threatweaver.Flow` with priority -1.
        if (
            kind.startswith("py:")
            and (kind == "py:module") == modules
            and priority != "-1"
            and page.startswith(INTERNAL) == internal
        ):
            found.add(name)
    return found


def internal_modules(package: ModuleType) -> set[str]:
    return {
        module.name
        for module in pkgutil.walk_packages(package.__path__, f"{package.__name__}.")
        if any(part.startswith("_") for part in module.name.split("."))
    }


def is_public(name: str, package: ModuleType) -> bool:
    """Whether a full name stands for a public class or function, also under a path
    that isn't public."""
    value: object = package
    for part in name.split(".")[1:]:
        value = getattr(value, part, None)
    public = {
        id(getattr(module, exported))
        for module in public_modules(package)
        for exported in module.__all__
    }
    return callable(value) and id(value) in public


def internal_problems(html: Path, package: ModuleType, *, release: bool) -> list[str]:
    """What is wrong with the pages of the internal API."""
    inventory = (html / "objects.inv").read_bytes()
    if release:
        pages = {page.name for page in (html / INTERNAL).iterdir()}
        return [
            f"{INTERNAL}{page} is in the documentation of a release"
            for page in pages - {"index.html"}
        ]
    wanted = internal_modules(package)
    modules = documented(inventory, internal=True, modules=True)
    return [
        *(f"{name} is internal, but has no page" for name in wanted - modules),
        *(
            f"{name} is public, but documented as internal"
            for name in documented(inventory, internal=True)
            if is_public(name, package)
        ),
    ]


def links_to_internal(html: Path) -> list[str]:
    """The links in the text of the guide and the reference to the internal API."""
    found: list[str] = []
    for section in ("guide", "reference"):
        for page in sorted((html / section).rglob("*.html")):
            text = page.read_text(encoding="utf-8")
            article = text.partition("<article")[2].partition("</article>")[0]
            for link in re.findall(r'href="(\.\./internal/[^"]*)"', article):
                found.append(f"{section}/{page.name} links to {link}")
    return found


def shown_constructors(pages: str) -> set[str]:
    """The classes without a public constructor whose arguments are shown."""
    found: set[str] = set()
    for name, signature in re.findall(
        r'<dt class="[^"]*" id="([\w.]+)">(.*?)</dt>', pages, re.DOTALL
    ):
        if (
            name.rpartition(".")[2] in NO_CONSTRUCTOR.split()
            and "sig-paren" in signature
        ):
            found.add(name)
    return found


def annotations(value: object) -> list[str]:
    """The annotations of a function, a type alias or an attribute, as in the source."""
    if isinstance(value, typing.TypeAliasType):
        return [str(value.__value__)]
    if isinstance(value, property):
        value = value.fget
    value = getattr(value, "__func__", value)
    if not inspect.isfunction(value):
        return []
    # The reference shows the overloads instead of the function itself.
    functions = typing.get_overloads(value) or [value]
    return [
        str(annotation)
        for function in functions
        for annotation in inspect.get_annotations(function).values()
    ]


def generic_types(annotation: str) -> set[str]:
    """The types whose arguments are all type variables, e.g. `Prop[T]`.

    Sphinx drops these arguments unless the extension of the site prevents it.
    """
    return set(re.findall(r"\w+\[[A-Z](?:, [A-Z])*\]", annotation))


def expected_types(package: ModuleType) -> dict[str, set[str]]:
    """The generic types that the signature of each name has to show."""
    found: dict[str, set[str]] = {}
    for name in expected(package):
        path, value = name.removeprefix(f"{package.__name__}.").split("."), package
        owner: Any = None
        for part in path:
            owner, value = value, inspect.getattr_static(value, part, None)
        shown = annotations(value)
        if inspect.isclass(owner):
            shown.append(str(inspect.get_annotations(owner).get(path[-1], "")))
        if inspect.isclass(value):
            shown = annotations(vars(value).get("__init__"))
            if value.__name__ in NO_CONSTRUCTOR.split():
                shown = []
        if types := set[str]().union(*map(generic_types, shown)):
            found[name] = types
    return found


def signatures(pages: str) -> dict[str, str]:
    """The text of the signature of each name, with all of its overloads."""
    return {
        name: " ".join(unescape(re.sub(r"<[^>]+>", "", text)).split())
        for name, text in re.findall(
            r'<dt class="[^"]*" id="([\w.]+)">(.*?)</dt>\s*<dd>', pages, re.DOTALL
        )
    }


def problems(html: Path, package: ModuleType) -> list[str]:
    names = documented((html / "objects.inv").read_bytes())
    wanted = expected(package)
    pages = "".join(
        page.read_text(encoding="utf-8")
        for page in sorted(html.rglob("*.html"))
        if not page.relative_to(html).as_posix().startswith(INTERNAL)
    )
    shown = signatures(pages)
    return [
        *(f"{name} is public, but not in the reference" for name in wanted - names),
        *(f"{name} is in the reference, but not public" for name in names - wanted),
        *links_to_internal(html),
        *(
            f"{name} is shown with a constructor, which isn't public"
            for name in shown_constructors(pages)
        ),
        *(
            f"{name} is shown without the type {generic}"
            for name, types in expected_types(package).items()
            for generic in types
            if name in shown and generic not in shown[name]
        ),
    ]


def main(arguments: list[str]) -> int:
    html, package = Path(arguments[0]), importlib.import_module("threatweaver")
    # As in the configuration of the site: a release is built from its wheel.
    release = not Path(str(package.__file__)).is_relative_to(ROOT / "python")
    found = [
        *problems(html, package),
        *internal_problems(html, package, release=release),
    ]
    for problem in sorted(found):
        print(problem, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
