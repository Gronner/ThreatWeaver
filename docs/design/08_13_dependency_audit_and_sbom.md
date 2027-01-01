# 8.13 Dependency Audit and SBOM

Third-party code is checked and inventoried in CI. The checks run on every pull
request, so a broken audit or SBOM build shows up before merging.

- `cargo deny` checks the Rust dependencies for known vulnerabilities
  (RustSec), unmaintained or yanked crates, licenses, and unknown registries or
  git sources. The license allow list in `deny.toml` contains permissive
  licenses only, since bundled third-party code must be Apache-2.0-compatible
  ([ADR-0016](../adr/0016-apache-2-0-license.md)).
- `pip-audit` checks the pinned Python development dependencies in `uv.lock`,
  with those of the documentation build, so it needs no build of the native
  module. The only Python runtime dependency is `typing_extensions` (PSF-2.0,
  permissive and compatible with Apache-2.0).
- A single CycloneDX 1.7 SBOM (`cargo cyclonedx --spec-version 1.7`, which needs
  version 0.5.10 or newer) lists the Rust dependencies that end up in the
  wheel. Development tools aren't part of it. The Python runtime dependency
  (`typing_extensions`) isn't in it either: it isn't bundled in the wheel, but
  installed next to it by the package installer.
- The wheel has an SBOM of its own (`sboms/` in its `.dist-info` directory,
  7.2), which maturin adds ([PEP 770](https://peps.python.org/pep-0770/)).
  Scanners of an installation can find the Rust crates with it, but it lists
  only those.
  The complete SBOM, with the bundled resources below, is the one that
  `just sbom` writes and the GitHub release has.
- There are no scheduled audits. The SBOM is uploaded to a Dependency-Track
  server, which watches for newly published vulnerabilities. It tracks two
  things: `main` (one version per commit) and releases (one version per tag
  under a parent project). `sbom.yaml` uploads only on pushes to `main` and
  manual runs on `main`. `release.yaml` generates the release SBOM, attaches it
  to the GitHub release and uploads it after the PyPI upload (7.2).
- Typst's dependency tree has advisories without a fix in the pinned Typst
  version. They are accepted and ignored in `deny.toml`, each with its reason,
  and are expected to go away with a Typst upgrade (risk R10):
  - unmaintained crates: `yaml-rust`, `bincode` and `unsafe-libyaml` (syntax
    highlighting and bibliography data), `paste` (a proc macro, build time
    only), `ttf-parser` and `rustybuzz` (font parsing and shaping);
  - two denial-of-service advisories in `quick-xml` 0.38 (RUSTSEC-2026-0194,
    RUSTSEC-2026-0195): quadratic run time and unbounded allocation on
    crafted XML. Typst uses this version only to parse CSL citation styles,
    i.e. when a template passes its own style file or bytes to
    `bibliography` or `cite`. The built-in styles don't reach it, the default
    template has no bibliography, and the report data never goes through an
    XML parser. A custom template that loads a crafted CSL file can make
    report generation hang or run out of memory. Templates are code, so only
    templates from trusted sources should be used.
- The expat 2.7.5 in the WebAssembly module of diagraph has 21 known CVEs (as of
  January 2027), all fixed in expat 2.10.0. They are accepted until diagraph
  updates it (risk R13). `just audit` can't see them, since expat is no crate.
  Only Dependency-Track reports them, through the CPE in the SBOM. expat runs
  for every diagram, because diagraph gives each label an HTML-like placeholder.
  But only the width and the height in it vary, and the DOT of the core has only
  quoted labels, so no text of the model reaches expat:
  - 3 CVEs are in the command-line tool `xmlwf`, which isn't in the module;
  - 11 need calls or XML features that Graphviz doesn't use or allow in a label,
    e.g. parser calls from handlers, external entities or a DTD;
  - 7 need crafted markup. Only a custom template that passes its own HTML-like
    labels to diagraph can supply it. An update doesn't remove one of them,
    CVE-2026-41080 (hash flooding), although scanners then report it as fixed:
    the module has no source of random numbers, so the hash salt stays
    predictable.
- The native module embeds the default template and its package alongside
  third-party resources: the fonts and the diagraph Typst package with its
  WebAssembly module (Graphviz, expat and emscripten's runtime). Only the
  third-party resources are listed in the complete SBOM and license notices:
  - `resources/packages/diagraph-0.3.8/SOURCE.md` has the source URL and the
    checksums of the archive and the WebAssembly module (the published build,
    unmodified), `resources/fonts/FONTS.md` the version and SHA-256 of every
    font file.
  - `resources/sbom-components.json` lists diagraph (with Graphviz, expat and
    emscripten as parts of it) and the three font families as CycloneDX
    components. `just sbom` runs `cargo cyclonedx` and then
    `scripts/merge_sbom.py`, which appends them to the SBOM and makes them
    dependencies of the root component. Before it merges, it checks the list
    against the repository: the SHA-256 of the files it names, that every font
    file is listed, the diagraph version against its `typst.toml`, the versions
    of what is inside the module against `SOURCE.md` (as whole versions, `2.7`
    doesn't match `2.7.5`), and the font versions against `FONTS.md`. The
    version of a component must also be the same in its `bom-ref`, `purl` and
    CPE, since Dependency-Track matches on those. Upgrading a font or diagraph
    without updating the list fails `just sbom`, which CI runs on every pull
    request.
  - The WebAssembly module records no versions but Graphviz's. The expat version
    (2.7.5) comes from the diagraph build recipe, as noted in its `SOURCE.md`.
    The emscripten version (3.1.46) is the one the README of diagraph names. The
    wasm was rebuilt after that README was written, so it is an assumption, and
    the component says so.
  - `THIRD-PARTY-NOTICES.md` says what is bundled, with its license.
    `THIRD-PARTY-LICENSES.md` has the license texts: those of the Rust crates,
    rendered by cargo-about (`about.toml`, `about.hbs`), followed by every file
    in `licenses/`. `scripts/notices.py` generates it (`just notices`). The CI
    job `notices` runs `just notices-check`, which fails if the file is stale or
    if the licenses accepted by `about.toml` and allowed by `deny.toml` differ.
    The wheel ships both files and `licenses/`.
  - Some crates ship no license file (the Typst crates, wasmi and a few others).
    cargo-about then uses the canonical text of their license, which has no
    copyright line. Each of them was reviewed by hand and is recorded in
    `REVIEWED` in `scripts/notices.py`, by name. The review holds for every
    version, so an update doesn't put the crate back on the list. Most of their
    upstream repositories use the default texts without a copyright line, and
    the default text is what the generated file has. For wasmi, the license
    files of the upstream repository (MIT with its copyright line, and
    Apache-2.0) are in `licenses/wasmi-*.txt`. The Typst crates are covered by
    the Apache-2.0 text and `licenses/typst-NOTICE.txt`. The script warns about
    every crate without a license file that isn't reviewed (never an error, and
    an annotation in GitHub Actions), and that list is for a human to review.
    Crates that offer a license without an attribution requirement (`0BSD OR
    CC0-1.0`, the Unlicense) aren't listed, and the file doesn't reproduce those
    texts.
- The documentation site contains scripts, styles and fonts of Sphinx, its theme
  and the libraries inside the theme. They aren't in the wheel, so they aren't
  in the SBOM or in the files above. The page "Licenses" of the site has their
  license texts and links to the notices of the wheel. `docs/site/conf.py` takes
  the texts from the installed packages. Those of the libraries inside the theme
  are in `docs/site/licenses/` and are checked by hand when the theme is
  updated.
