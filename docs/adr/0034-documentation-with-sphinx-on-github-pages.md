# 34. Documentation with Sphinx on GitHub Pages

Date: 2026-12-26

## Status

Accepted

## Context

Version 1.0 needs a user guide and a reference of the public Python API
(SR-USE-02, SR-USE-03), and contributors need the internal one. The guide is
written in Markdown (chapter 2). The reference comes from the docstrings, so
that it can't differ from the code.

The docstrings follow Markdown conventions: names are in single backticks. They
have almost no other markup. Sphinx's autodoc reads reStructuredText, where
single backticks have no fixed meaning.

Users of an older version need its documentation, and not only that of `main`.
The documentation should be built in our own CI, with pinned tools, and the
workflow should not write to the repository.

Tried with the real package on 2026-12-26, with Sphinx 9.2.0:

- MkDocs 1.x has had no release since 2024, Material for MkDocs reaches its end
  of life in May 2027, and Zensical is still at 0.1.x.
- `sphinx-autodoc2` reads Markdown docstrings. Its last release is from 2023,
  and it doesn't support Sphinx 8 and newer.
- `click_extra.sphinx.myst_docstrings` converts Markdown docstrings for autodoc,
  but belongs to a command line library under the GPL.
- Autodoc with `default_role = "py:obj"` shows single backticks as code, and
  links the ones that name a documented object.
- The theme Furo has no version switcher. pydata-sphinx-theme has one, and a
  banner on old versions. Its pages are larger: 3.5 MB instead of 1 MB for
  nearly the whole API.

## Decision

We will build one site with Sphinx: the guide, the Python reference and the
internal API.

- MyST reads the pages, which are Markdown. Their sources are in `docs/site/`.
  The architecture documentation, the ADRs and the requirements stay outside the
  site.
- Plain autodoc reads the docstrings, with `default_role = "py:obj"`. The
  docstrings stay as they are.
- A small Sphinx extension of our own (`docs/site/extensions/`) corrects what
  autodoc shows as it is inside, and leaves out constructors that users don't
  call. It links to the names of Python's standard library with a table of the
  names we use. So the build needs no network and no copy of the inventory of
  the Python documentation, which has a license of its own.
- The theme is pydata-sphinx-theme, since we don't want to maintain JavaScript
  of our own for a version switcher.
- The internal API is only in `/latest/`, since only contributors need it, and
  they work on `main`. It has pages for the internal Python modules, and the
  output of `cargo doc` with private items for the Rust core. The documentation
  of a release has a page that links to `/latest/` instead. So its build needs
  no Rust toolchain, and its archive stays small.
- `just docs` builds the site with warnings as errors, locally as in CI. It uses
  an environment of its own with a fixed Python version, since Sphinx needs a
  newer one than the library. The tools are a dependency group of their own.

GitHub Pages will host the site:

- `/latest/` is built from `main`. Each release has a directory of its own.
  `/stable/` is a copy of the newest final release. As long as there is none, it
  is a copy of the newest pre-release with documentation, and without one of
  `/latest/`.
- Each release attaches its built documentation to the GitHub release, as
  `docs-<version>.zip`, built from the tested wheel. It has a checksum and an
  attestation like the other files.
- A workflow puts the whole site together from these files and `main`. It runs
  for each push to `main` and for each published release. It never writes to the
  repository.
- Pull requests build the site and publish nothing.

## Consequences

- The documentation of a release is built once and never again. A mistake in it
  can only be fixed with a new version.
- Released documentation keeps its switcher and reads the `versions.json` of the
  whole site. So the format of that file and its place have to stay compatible.
- Autodoc joins the lines of an indented example without a warning. Examples
  with `>>>` keep their lines, and they run as tests. The built pages still have
  to be read.
- Sphinx's nitpicky mode finds unknown names, but also reports every parameter
  and ID in backticks. So it only counts what looks like a class, its member or
  a full name. A misspelled parameter gives no warning.
- Sphinx only links a name in a docstring if it is documented in the same module
  as the docstring. The extension also looks it up in `threatweaver`,
  `threatweaver.rating` and `threatweaver.profiles`.
- The extension uses events of autodoc and the document tree of Sphinx, so an
  update of Sphinx can break it.
- The site contains files of Sphinx, the theme and the libraries inside it. It
  has a page with their licenses.
- GitHub Pages allows 1 GB, which is enough for a few hundred versions. The Rust
  documentation has about 21 MB, but is there only once. As long as no release
  has documentation, `/stable/` has a copy of it, too.
- The Rust documentation has a design and a search of its own. Sphinx doesn't
  know its pages, so a script of our own checks the links to them.
- The search in `/latest/` finds internal names next to the public ones.
- Nobody sees a preview of a pull request. Reviewers build the site themselves.
- Read the Docs stays the alternative. It has versions and previews without any
  work, but shows ads and builds outside our CI.
