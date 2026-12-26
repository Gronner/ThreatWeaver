"""What the Python pages need besides autodoc.

- It leaves out constructors that users don't call.
- It corrects defaults and types that autodoc shows as they are inside.
- It keeps type variables as the arguments of a type, e.g. `Prop[T]`.
- It links names across modules, and names of the standard library.
- It warns of single backticks whose text Sphinx would change.

`:exclude-members:` in the pages leaves out other members.
"""

from __future__ import annotations

import logging
import re
from enum import Enum
from importlib import import_module
from typing import Any, Generic, get_origin

# The type checker runs in an environment without docutils.
nodes: Any = import_module("docutils.nodes")

# `just docs` turns the warnings of this logger into errors.
LOGGER = logging.getLogger("sphinx.python_reference")

# The library or another function creates these objects.
NO_CONSTRUCTOR = """
    Analysis AssumptionView ControlView EliminatedThreat FactorView LintFinding Orphan
    RatingView Threat TreatmentView TriageView VerificationView
    Entry Treatment Expr ListExpr PairExpr Prop RequestResponse RatingScheme
    LintError ModelError ReportError
"""

DEFAULTS = {"_MISSING": "...", "<factory>": "{}"}

# Aliases that aren't public, by what they stand for.
ALIASES = {
    "threatweaver._fields.StrPath": "str | os.PathLike[str]",
    "threatweaver.model.Related": "Element | Component | Boundary | Asset | Control",
    "threatweaver.rating.Result": "int | Scale",
}

# Where a name is looked up that its own module doesn't have.
MODULES = ("threatweaver", "threatweaver.rating", "threatweaver.profiles")

# The pages of the names that the reference links to. A table of our own, so that the
# build needs no network and no copy of the inventory of the Python documentation.
PYTHON = {
    "builtins/constants.html": "None True",
    "builtins/exceptions.html": """
        AttributeError Exception KeyError OSError TypeError
    """,
    "builtins/functions.html": "bool int object type",
    "builtins/stdtypes.html": "bytes dict list str tuple",
    "library/collections.abc.html": """
        collections.abc.Container collections.abc.Iterable collections.abc.Iterator
        collections.abc.Mapping collections.abc.Sequence
    """,
    "library/datetime.html": "datetime.date",
    "library/decimal.html": "decimal.Decimal",
    "library/enum.html": "enum.Enum enum.Flag enum.IntEnum enum.StrEnum",
    "library/os.html": "os.PathLike",
    "library/pathlib.html": "pathlib.Path",
    "library/typing.html": """
        typing.Any typing.ClassVar typing.Final typing.Literal typing.NamedTuple
        typing.Self
    """,
}
PYTHON_LINKS = {
    key: f"https://docs.python.org/3/{page}#{name}"
    for page, names in PYTHON.items()
    for name in names.split()
    for key in (name, name.rpartition(".")[2])
}


def signature(
    app: object,
    what: str,
    name: str,
    value: Any,
    options: object,
    arguments: str | None,
    returned: str | None,
) -> tuple[str | None, str | None] | None:
    # An internal class can have the same name, e.g. `threatweaver._core.Analysis`.
    if what in ("class", "exception") and (
        issubclass(value, Enum)
        or ("._" not in name and value.__name__ in NO_CONSTRUCTOR.split())
    ):
        return "", None
    if arguments is None:
        return None
    for inside, shown in DEFAULTS.items():
        arguments = arguments.replace(inside, shown)
    return arguments, returned


def check_backticks(
    app: object, what: str, name: str, value: object, options: object, lines: list[str]
) -> None:
    """Warn of single backticks that don't show their text.

    They are a role that links to names. It reads `a <b>` as the title `a` for the
    name `b`, and drops a `~` or `!` at the start.
    """
    text = re.sub(r"``.*?``", "", "\n".join(lines), flags=re.DOTALL)
    for quoted in re.findall(r"`([^`]+)`", text):
        if re.search(r"^[~!]|<[^<>]*>$", quoted):
            LOGGER.warning("%s: `%s` needs double backticks", name, quoted)


def drop_generic(
    app: object, name: str, value: object, options: object, bases: list[Any]
) -> None:
    bases[:] = [base for base in bases if get_origin(base) is not Generic]


def correct_attribute(app: object, domain: str, kind: str, content: Any) -> None:
    """Correct what is behind the name of an attribute.

    The value of a property on its class is an expression, which says nothing.
    `:annotation:` puts a space in front of the colon.
    """
    if kind != "attribute":
        return
    for node in list(content.parent.findall(nodes.Element)):
        if node.tagname != "desc_annotation":
            continue
        text: str = node.astext()
        if re.match(r"\s*=\s*(Expr|ListExpr|PairExpr)\(", text):
            node.parent.remove(node)
        elif text.startswith(" : "):
            node[:] = [nodes.Text(text.removeprefix(" "))]


def link(app: Any, env: Any, node: Any, content: Any) -> Any:
    """Resolve a name that Sphinx doesn't find."""
    if node.get("refdomain") != "py":
        return None
    target: str = node["reftarget"]
    if target in ALIASES:
        return nodes.inline("", ALIASES[target])
    domain = env.domains["py"]
    for module in MODULES:
        found = domain.objects.get(f"{module}.{target}")
        if found is not None:
            address = app.builder.get_relative_uri(node["refdoc"], found.docname)
            address += f"#{found.node_id}"
            return nodes.reference("", "", content, internal=True, refuri=address)
    if target in PYTHON_LINKS:
        return nodes.reference(
            "", "", content, internal=False, refuri=PYTHON_LINKS[target]
        )
    return None


def keep_type_variables() -> None:
    """Show `Prop[T]` and not only `Prop`.

    Sphinx drops the arguments of a type if all of them are type variables of the
    module `typing`. That is meant for `Dict[KT, VT]`, but the type variables of
    `def prop[T]` belong to that module, too. There is no option or event for it.
    `scripts/check_reference.py` notices if this stops working.
    """
    typing_of_sphinx: Any = import_module("sphinx.util.typing")

    def is_system_type_variable(type_: object) -> bool:
        return False

    typing_of_sphinx.is_system_TypeVar = is_system_type_variable


def setup(app: Any) -> dict[str, bool]:
    keep_type_variables()
    app.setup_extension("sphinx.ext.autodoc")
    app.connect("autodoc-process-signature", signature)
    app.connect("autodoc-process-docstring", check_backticks)
    app.connect("autodoc-process-bases", drop_generic)
    app.connect("object-description-transform", correct_attribute)
    app.connect("missing-reference", link)
    return {"parallel_read_safe": True, "parallel_write_safe": True}
