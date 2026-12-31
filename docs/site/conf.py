"""Sphinx configuration of the documentation site (`just docs`, ADR-0034)."""

import sys
from importlib.metadata import distribution
from pathlib import Path
from typing import Any

import threatweaver

SITE = Path(__file__).resolve().parent
ROOT = SITE.parent.parent
sys.path.insert(0, str(SITE / "extensions"))

# The documentation of a release is built from its wheel, `/latest/` from the
# source tree. The name of the version is also its directory on the site.
from_source = Path(threatweaver.__file__).is_relative_to(ROOT / "python")
version_name = "latest" if from_source else threatweaver.__version__

project = "ThreatWeaver"
author = "Gronner"
project_copyright = "Gronner"
# The banner of the theme calls a version with "dev" in it unstable.
version = release = "dev" if from_source else threatweaver.__version__

extensions = ["myst_parser", "sphinx.ext.autodoc", "python_reference"]
exclude_patterns = ["licenses/*", "extensions/*"]

# The internal API is only in `/latest/`. A release has a page that leads there.
if not from_source:
    exclude_patterns += [
        f"internal/{page.name}"
        for page in Path(__file__).parent.glob("internal/*.md")
        if page.name != "index.md"
    ]
INTERNAL_PAGE_OF_A_RELEASE = """\
# Internal API

The internal API is for people who work on ThreatWeaver itself. It is only in the
[documentation of the current development version](latest:internal/index.html).
"""
# Autodoc shows the native module from its stubs (`_core.pyi`), which have the types,
# but only if it isn't imported yet.
sys.modules.pop("threatweaver._core")

# Single backticks in docstrings are code, and links if they name a documented
# object.
default_role = "py:obj"

# Every public member is shown, also one without a docstring.
autodoc_default_options = {"members": True, "undoc-members": True}
autodoc_member_order = "bysource"
# Defaults as they are in the source, e.g. `RiskLevel` and not `<enum 'RiskLevel'>`.
autodoc_preserve_defaults = True
# A longer signature has each parameter on a line of its own.
python_maximum_signature_line_length = 80

# A name that leads nowhere is an error. Backticks also have parameters, IDs and code
# in them, so only what looks like a class, its member or a full name counts there.
# Type variables have no entry of their own.
nitpicky = True
nitpick_ignore_regex = [
    ("py:obj", r"(?!([A-Z][a-z]\w*|threatweaver)(\.\w+)*$).*"),
    ("py:.*", r"(threatweaver\.\w+\.)?([A-Z]|\w+T)"),
]

# `[text](repo:path)` links to a file of the repository at the same version.
myst_url_schemes: dict[str, Any] = {
    "https": None,
    "repo": "https://github.com/Gronner/ThreatWeaver/blob/"
    + ("main" if from_source else version_name)
    + "/{{path}}",
    # From a page in `internal/` to a page of rustdoc, which `just docs` adds later.
    # `scripts/rust_docs.py` checks these links.
    "rust": "rust/_core/{{path}}",
    # From a page in `internal/` of a release to the documentation of `main`.
    "latest": "../../latest/{{path}}",
}

html_theme = "pydata_sphinx_theme"
html_title = f"{project} {version_name}"
html_copy_source = False
html_static_path = ["static"]
html_css_files = ["reference.css"]
html_favicon = "static/favicon.ico"
# The page stands alone, so its navigation would be empty.
html_sidebars: dict[str, list[str]] = {"licenses": []}
html_theme_options = {
    # The README shows the same file, from its place on `main`.
    "logo": {
        "text": project,
        "image_light": "_static/logo.svg",
        "image_dark": "_static/logo.svg",
    },
    "github_url": "https://github.com/Gronner/ThreatWeaver",
    "navbar_end": ["version-switcher", "theme-switcher", "navbar-icon-links"],
    # scripts/docs_site.py writes the file next to the versions. It isn't there
    # in a local build, and the build must not need the network to check it.
    "switcher": {"json_url": "../versions.json", "version_match": version_name},
    "check_switcher": False,
    "show_version_warning_banner": True,
}

# Projects whose files are copied into every built site. The packages bring
# their license text. The theme doesn't bring those of the libraries inside its
# scripts and styles, so they are in `licenses/`.
PACKAGES = [
    "Sphinx",
    "pydata-sphinx-theme",
    "Pygments",
    "accessible-pygments",
    "snowballstemmer",
]
LIBRARIES = {
    "Bootstrap": "bootstrap.txt",
    "Popper": "popper.txt",
    "compare-versions": "compare-versions.txt",
    "Font Awesome Free": "font-awesome.txt",
}
# The documentation of the Rust core (`scripts/rust_docs.py build`).
RUSTDOC = ROOT / "target" / "docs" / "rust" / "doc"


def package_license(name: str) -> str:
    """The license text in the metadata of an installed package."""
    texts = [
        file.read_text(encoding="utf-8")
        for file in distribution(name).files or []
        if ".dist-info" in str(file.parent)
        and file.name.upper().startswith(("LICENSE", "COPYING"))
    ]
    if not texts:
        raise FileNotFoundError(f"{name} has no license file")
    return "\n".join(texts)


def replace_internal_page(app: object, page: str, source: list[str]) -> None:
    if page == "internal/index" and not from_source:
        source[0] = INTERNAL_PAGE_OF_A_RELEASE


def add_license_texts(app: object, page: str, source: list[str]) -> None:
    """Append the texts to the page `licenses`."""
    if page != "licenses":
        return
    texts = {name: package_license(name) for name in PACKAGES}
    for name, file in LIBRARIES.items():
        texts[name] = (SITE / "licenses" / file).read_text(encoding="utf-8")
    if from_source:
        # Its license files are next to its fonts and scripts, with other names.
        (notice,) = RUSTDOC.glob("static.files/COPYRIGHT-*.txt")
        texts["rustdoc"] = notice.read_text(encoding="utf-8")
    for name, text in texts.items():
        source[0] += f"\n### {name}\n\n``````text\n{text.strip()}\n``````\n"
    if from_source:
        source[0] += "\nThe files it names are in `internal/rust/static.files/`.\n"


def setup(app: Any) -> None:
    app.connect("source-read", add_license_texts)
    app.connect("source-read", replace_internal_page)
