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
}

html_theme = "pydata_sphinx_theme"
html_title = f"{project} {version_name}"
html_copy_source = False
html_static_path = ["static"]
html_css_files = ["reference.css"]
# The page stands alone, so its navigation would be empty.
html_sidebars: dict[str, list[str]] = {"licenses": []}
html_theme_options = {
    "logo": {"text": project},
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


def add_license_texts(app: object, page: str, source: list[str]) -> None:
    """Append the texts to the page `licenses`."""
    if page != "licenses":
        return
    texts = {name: package_license(name) for name in PACKAGES}
    for name, file in LIBRARIES.items():
        texts[name] = (SITE / "licenses" / file).read_text(encoding="utf-8")
    for name, text in texts.items():
        source[0] += f"\n### {name}\n\n``````text\n{text.strip()}\n``````\n"


def setup(app: Any) -> None:
    app.connect("source-read", add_license_texts)
