# 7. Deployment View

<!-- arc42: The technical infrastructure used to execute the system and the mapping of building blocks to it. -->

## 7.1 Infrastructure Level 1

ThreatWeaver is a library. It runs in the user's Python interpreter on a
developer machine or a CI runner. There are no servers or services.

```text
┌───────────── CI (build) ─────────────┐        ┌──────── package index ─────────┐
│ maturin build matrix (abi3, cp312)   │ wheels │ threatweaverlib-<ver>-cp312-   │
│ Linux x86_64, aarch64:               │───────▶│   abi3-<platform>.whl          │
│   manylinux_2_28, musllinux_1_2      │        │ threatweaverlib-<ver>.tar.gz   │
│ macOS arm64, x86_64                  │        └────────────────────────────────┘
│ Windows x86_64, arm64                │
│ source distribution                  │
└──────────────────────────────────────┘
                                                                 │ pip / uv install
                                                                 ▼
                                        ┌──────── developer machine or CI runner ────────┐
                                        │ Python ≥ 3.12 interpreter                      │
                                        │  ├─ threatweaver (Python front end)            │
                                        │  └─ threatweaver._core (native, incl. Typst,   │
                                        │     diagraph WASM, fonts, default template)    │
                                        │ user repository: model.py, assessment, rules   │
                                        │ output: report.pdf                             │
                                        └────────────────────────────────────────────────┘
```

| Node | Mapped building blocks | Notes |
|------|------------------------|-------|
| CI build | The whole code base | Builds and tests abi3 wheels and a source distribution for the platform matrix below. CI runs on GitHub Actions (see 7.2). |
| Package index | Wheels, source distribution | PyPI, uploaded with trusted publishing ([ADR-0027](../adr/0027-releases-on-pypi-with-trusted-publishing.md)). TestPyPI for trial runs. |
| User environment | Python front end, native core, bundled resources | Works offline. Needs no system dependencies. |

### Platform matrix

([ADR-0025](../adr/0025-wheel-platform-matrix.md))

| Platform | Architecture | Wheel tag | Priority |
|----------|--------------|-----------|----------|
| Linux (glibc 2.28+, e.g. RHEL 8+, Debian 10+, Ubuntu 20.04+) | x86_64, aarch64 | `manylinux_2_28` | Must |
| Linux (musl, e.g. Alpine) | x86_64, aarch64 | `musllinux_1_2` | Must |
| macOS | arm64 | `macosx_15_0_arm64` (minimum: the oldest macOS release that still receives security updates from Apple when the version is released, macOS 15 in December 2026) | Must |
| Windows | x86_64 | `win_amd64` | Must |
| Windows | arm64 | `win_arm64` | Should |
| macOS | x86_64 | `macosx_15_0_x86_64` (same minimum as arm64) | Could |
| Any other | — | source distribution (needs a Rust toolchain) | Should |

All wheels are abi3 wheels (`cp312-abi3`), so the matrix varies by platform
only. All eight wheels are built for every release, the Should and Could
platforms included, since native runners make them cheap (7.2). Pull requests
build the Linux x86_64 wheel only. Free-threaded CPython builds would
need separate wheels (see the [roadmap](../roadmap.md)).

## 7.2 Infrastructure Level 2

### Wheel layout

A wheel holds the Python package, one native module and the license texts.
Everything the report needs is compiled into the native module with
`include_bytes!`, so there are no package data files to find at run time and
nothing to install next to the wheel:

```text
threatweaver/
  __init__.py, ...           the Python front end
  _core.abi3.so              native module (`_core.pyd` on Windows): Rust core,
                             Typst, and as data:
                               fonts                  resources/fonts/
                               diagraph 0.3.8         resources/packages/diagraph-0.3.8/
                               default template       resources/templates/default/
                                                      resources/packages/threatweaver-default-report-1.0.0/
  _core.pyi, py.typed
threatweaverlib-<version>.dist-info/
  METADATA, WHEEL, RECORD
  licenses/LICENSE           Apache-2.0
  licenses/THIRD-PARTY-NOTICES.md
  licenses/THIRD-PARTY-LICENSES.md
  licenses/licenses/*        the files of licenses/ (third-party license texts)
  sboms/threatweaver-core.cyclonedx.json
                             the Cargo SBOM that maturin adds
```

- The fonts (Libertinus Serif, Source Sans 3 and DejaVu Sans Mono) and the
  vendored diagraph package, with its WebAssembly module, add about 4 MB to the
  native module. `THIRD-PARTY-NOTICES.md` at the root of the repository lists
  every bundled component.
- Measured on Linux x86_64 with the release profile of `Cargo.toml` (fat LTO,
  `opt-level = "s"`, `3` for the WebAssembly interpreter) and Rust 1.100.1: the
  `manylinux_2_28` wheel is 15.8 MB, the `musllinux_1_2` wheel 15.7 MB (1.4 MB
  without Typst), the native module 35.0 MB. Almost all of the growth is Typst's
  own code. `scripts/check_dist.py` rejects a wheel above 25 MB, which would
  most likely bundle something by accident.
- A directory with a custom template and extra fonts is the only data the user
  supplies at run time (8.9).
- The Typst packages are virtual: Typst finds them under `@preview/diagraph`
  and `@threatweaver/default-report` without a package cache or network access.
- The source distribution contains what a build needs and nothing else: `src/`,
  `resources/`, `licenses/`, `python/threatweaver/`, `Cargo.toml`, `Cargo.lock`,
  `pyproject.toml`, `README.md` and the license files. The `include` list in
  `Cargo.toml` keeps out the docs, the tests, the workflows and untracked files.
- `scripts/check_dist.py` (`just check-dist`) checks every wheel and source
  distribution against this layout: the tags, the metadata, `RECORD`, every
  module and license text with the bytes of the repository, the SBOM, no other
  file, and the size.

### CI pipeline

CI runs on GitHub Actions. The workflows share `just` recipes with contributors.
`just ci` runs `lint`, `test`, `audit`, `sbom`, `notices-check` and `docs`.
Wheel builds and tests have separate recipes. The workflows pin every action to
a commit SHA.

| Workflow | Trigger | Content |
|----------|---------|---------|
| `ci.yaml` | Pull request, push to `main`, manual | `lint` (including the workflows, with actionlint and zizmor), `test` (Python 3.12 and 3.15, to exercise the abi3 build), `audit` and `notices` jobs, and `docs`, which builds the documentation site |
| `sbom.yaml` | Pull request, push to `main`, manual | Generates the CycloneDX SBOM. Pushes to `main` and manual runs on `main` also upload it to Dependency-Track (see 8.13). |
| `wheels.yaml` | Pull request or push to `main` matching the workflow's `build-paths` filter, manual, called by `release.yaml` | Checks the source distribution and runs the linters, then builds, checks and tests the Linux x86_64 wheel, or in a release all eight wheels and a wheel from the source distribution (see "Wheel builds") |
| `build-wheel.yaml` | Called by `wheels.yaml` | Builds, checks and tests the wheel of one platform |
| `release.yaml` | Push of a version-shaped tag (`X.Y.Z` or `X.Y.Z-…`), manual (dry run or TestPyPI) | Checks the tag against the version when it runs on a tag, runs `wheels.yaml` and prepares the release files. Only tag pushes trigger attestations, the draft GitHub release and uploads to PyPI and Dependency-Track (see "Release process"). |
| `pages.yaml` | Push to `main`, published GitHub release, manual | Assembles the documentation site and deploys it to GitHub Pages (see "Documentation site") |

On a pull request with a warm cache, `wheels.yaml` should take at most 10
minutes and `ci.yaml` at most 4. In the first five such runs after the pipelines
were made faster (December 2026), the median was 3.2 and 2.2 minutes. Runs that
change `Cargo.lock` don't count, since they only find a part of the cache.

Setup time is kept low with caches:

- Rust dependencies and build output (`setup-rust-toolchain`, keyed on the
  lock file and the compiler version), and the uv cache and downloaded Python
  builds (`setup-uv`, keyed on `uv.lock`). The notices check caches only the
  downloaded crates, whose license files cargo-about reads.
- `cargo-deny`, `cargo-about` and `cargo-cyclonedx` are compiled once per tool
  version (`cache-cargo-install-action`) and restored from the cache after
  that, also in `release.yaml`: they are build tools, not shipped files. Pull
  requests and releases can read the caches written by `main`. The key
  contains the glibc version, so the jobs that use a tool run on
  `ubuntu-latest` in every workflow.
- The `docs` job of `ci.yaml` reads the Rust cache of the `test` job, which has
  the same dev build, and writes none.
- The lint and audit jobs skip the native build. pyright reads the stubs in
  `python/`, and `pip-audit` reads `uv.lock`, in an environment of its own.
- The editable install of the dev environment (`just setup`) is built with the
  dev profile (`editable-profile` in `pyproject.toml`), and `maturin develop`
  in `just test` reuses that build. Dependencies are built with
  `opt-level = 1` in dev builds, so the debug tests don't run unoptimized
  Typst code.
- The wheel builds of pull requests and of `main` restore the dependencies
  that `main` compiled (one cache per wheel, written on `main` only) and build
  with the `release-quick` profile, so only the core itself is compiled.
- A release restores no Rust or uv cache: the shipped wheels and the source
  distribution are built from scratch with the release profile. No build
  output of another run reaches a shipped file. Only the cargo tools above
  come from a cache, and one of them, `cargo-cyclonedx`, writes the SBOM that
  is attached to the release. `pages.yaml` restores no cache either.

Merge queues need a repository that belongs to an organization, and larger
runners a paid plan, so neither is used.

Every workflow starts with no permissions (`permissions: {}`) and gives each
job only what it needs. Checkouts don't keep the token
(`persist-credentials: false`). `just lint-workflows` runs actionlint and zizmor
(configured in `.github/zizmor.yml`).

The repository allows only the actions listed below (setting "Allow Gronner,
and select non-Gronner, actions and reusable workflows"). The allow list takes
every version (`@*`), so updates need no change. It also applies to the actions
that composite actions call, which are listed with the action that calls them.
An action that isn't listed fails the run at startup, before any job runs, and
such a run doesn't show up in the checks of a pull request. A change that adds
an action, or an update whose composite action calls a new one, therefore needs
the allow list extended before it is merged.

| Allowed action | Used by |
|----------------|---------|
| `actions/checkout@*` | All workflows |
| `actions/upload-artifact@*` | `sbom.yaml`, `build-wheel.yaml`, `wheels.yaml`, `release.yaml`. Called by `upload-pages-artifact` |
| `actions/download-artifact@*` | `wheels.yaml`, `release.yaml` |
| `actions/upload-pages-artifact@*` | `pages.yaml` |
| `actions/deploy-pages@*` | `pages.yaml` |
| `actions/attest@*` | `release.yaml` (build provenance) |
| `actions-rust-lang/setup-rust-toolchain@*` | All workflows that build Rust code |
| `Swatinem/rust-cache@*` | Called by `setup-rust-toolchain` |
| `astral-sh/setup-uv@*` | All workflows that run uv |
| `extractions/setup-just@*` | All workflows |
| `extractions/setup-crate@*` | Called by `setup-just` |
| `taiki-e/cache-cargo-install-action@*` | `ci.yaml`, `sbom.yaml`, `release.yaml` (cargo tools) |
| `actions/cache@*` | Called by `cache-cargo-install-action` |
| `pypa/gh-action-pypi-publish@*` | `release.yaml` (PyPI, TestPyPI) |
| `actions/setup-python@*` | Called by `gh-action-pypi-publish` |
| `DependencyTrack/gh-upload-sbom@*` | `sbom.yaml`, `release.yaml` |

`gh-action-pypi-publish` also generates a local action at run time that starts
its container. Local actions need no entry. Our reusable workflows
(`./.github/workflows/...`) are covered by the "Gronner" part of the setting.

A ruleset protects `main`. A pull request needs the checks of `ci.yaml` and
`sbom.yaml`, an up-to-date branch, signed commits and the approval of a code
owner. The checks of `wheels.yaml` can't be required, since its path filter
skips some pull requests. Nobody can approve their own pull request, so the
maintainer, as the only code owner, merges his own with the bypass.

### Wheel builds

([ADR-0026](../adr/0026-wheel-builds-from-just-recipes.md))

Each platform wheel is built on a native runner with `just wheel`
(`maturin build --profile <profile> --locked`). The Linux wheels are linked
with zig (`maturin[zig]`, locked in `uv.lock`), which targets glibc 2.28 and
musl from the runner. macOS wheels get `MACOSX_DEPLOYMENT_TARGET` from the
`justfile`. The Rust toolchain of the wheel builds is pinned in the workflows
(1.100.1).

`wheels.yaml` runs in one of two modes:

| Run | Wheels | Profile | Rust cache |
|-----|--------|---------|------------|
| Pull request, push to `main`, manual | `manylinux_2_28_x86_64` | `release-quick` (no LTO, 16 codegen units instead of 1) | Dependencies restored, written on `main` only |
| Release (`release.yaml`, tag or manual run) | All eight below | `release` (fat LTO) | None |

With the dependencies cached, the quick wheel takes seconds to build instead
of minutes, and it is 17.2 MB instead of 15.8 MB. It is checked and tested
like a release wheel. A failure on another platform, or with the release
profile only, shows up in the next release run, so the release process does a
dry run before the tag.

| Wheel | Runner | Tests (Python 3.12 and 3.15) |
|-------|--------|------------------------------|
| `manylinux_2_28_x86_64` | `ubuntu-24.04` | manylinux_2_28 image (glibc 2.28) |
| `musllinux_1_2_x86_64` | `ubuntu-24.04` | `python:*-alpine` images (bare Alpine) |
| `manylinux_2_28_aarch64` | `ubuntu-24.04-arm` | manylinux_2_28 image (glibc 2.28) |
| `musllinux_1_2_aarch64` | `ubuntu-24.04-arm` | `python:*-alpine` images (bare Alpine) |
| `macosx_15_0_arm64` | `macos-15` | runner |
| `macosx_15_0_x86_64` | `macos-15-intel` | runner |
| `win_amd64` | `windows-2025` | runner |
| `win_arm64` | `windows-11-arm` | runner |

- Each platform job checks its wheel with `just check-dist`. Then
  `scripts/test_wheel.py` installs it into a fresh virtual environment with the
  test dependencies pinned in `uv.lock` (group `test`). It checks that Python
  imports `threatweaver` from that environment and runs the whole Python test
  suite from the checkout. The job uploads the wheel only if its tests pass.
- The container tests mount the repository read-only and run without network
  (SR-DIST-04, scenario O1). A first container of the same image downloads the
  test dependencies, with their hashes checked. The second one has no network
  (`docker run --network none`). There, `scripts/test_wheel.py --offline`
  installs from the downloaded files, again with their hashes checked. Before
  that it fails if there is a route to another machine, or if `cargo`, `rustc`,
  `dot` or `tex` is on the path, so the test can't pass by accident. The
  manylinux image runs on pull requests, too, bare Alpine only in a release run.
  The macOS and Windows tests have a network.
- Fast checks gate the slow ones: the source distribution and the linters
  (`just lint`) first, then the wheel builds. The matrices keep
  `fail-fast: false`, so one run shows every platform that fails.
- In release mode a separate job on `ubuntu-24.04` builds a wheel from the
  source distribution with `uv build --wheel` (`just wheel-from-sdist`,
  SR-DIST-10). It tests that wheel on Python 3.12 only, without `check-dist`
  or upload. A final job checks the eight platform wheels and the source
  distribution together (`just check-dist --complete`).
- The container images of the tests are pinned by digest in the `justfile`, the
  Rust toolchain in the workflows. Dependabot doesn't see either: they are
  bumped by hand, like the tool versions in the workflow inputs.
- The Linux wheels can be built and tested locally the same way (the container
  tests need Docker). macOS and Windows wheels can only be built there.

### Release process

([ADR-0027](../adr/0027-releases-on-pypi-with-trusted-publishing.md))

A release tag is the version in `Cargo.toml`, without a `v` (`0.1.0`,
`0.1.0-rc.1`). The Python package has its PEP 440 form (`0.1.0rc1`). What has
changed since the last version decides whether the next one is a major, a minor
or a patch version (8.14). `just prepare-release` doesn't check that. The
maintainer releases a version like this:

1. On a new change on top of an up-to-date `main` (`jj git fetch`, `jj new
   main`; git-cliff reads the history up to HEAD, the parent of the working
   copy): run `just prepare-release <version>`. It refuses a version that isn't
   a release tag or isn't newer than the one in `Cargo.toml`, writes
   `CHANGELOG.md` (`just changelog`), sets the version in `Cargo.toml` and
   updates `Cargo.lock`. Review `CHANGELOG.md`, and check that `macos_target`
   in the `justfile` is still the oldest macOS release with security updates
   (raise it if not). Check that the README fits the version (its status, the
   versions it names, how to install it): it is the page on PyPI, which can't be
   changed for a version. The start page of the user guide
   (`docs/site/guide/index.md`) says how to install it, too. Commit as
   `chore(release): <version>` on a bookmark, review and merge.
2. Run `release.yaml` manually on `main` (dry run, or `testpypi`). Pull
   requests build only the Linux x86_64 wheel, so this is the first build of
   all eight wheels with the release profile since the last release. Fix
   failures before tagging (it also works on a branch, to debug them). Check
   the performance target by hand at the same revision
   ([Measuring P1](10_quality_requirements.md#measuring-p1)).
3. Tag the merge commit with the version and push the tag (`jj tag set
   <version> -r main`, `jj git push --tag <version>`).
4. `release.yaml` checks the tag against `Cargo.toml` and the source
   distribution, the changelog section, the audit and the notices. It builds and
   tests everything (`wheels.yaml`), generates `sbom-<version>.json`, builds the
   documentation from the tested manylinux x86_64 wheel (`docs-<version>.zip`),
   checks the complete set against the tag, writes `SHA256SUMS` and attests the
   build provenance of all files. It creates a draft GitHub release with these
   files and the changelog section as notes (marked as a pre-release for
   `-alpha`, `-beta` and `-rc` versions).
5. The maintainer approves the `pypi` environment. The workflow uploads the
   wheels and the source distribution to PyPI (with PEP 740 attestations), then
   the SBOM to Dependency-Track.
6. The maintainer publishes the draft GitHub release. Notes that aren't the
   subject of a commit are added to the draft before that. `CHANGELOG.md` is
   written anew for each version, so an edit there is lost. Publishing starts
   `pages.yaml`.
7. The maintainer checks what users get, since no workflow does:
   - The version installs from PyPI in a clean container without Rust, Graphviz
     and TeX. The example of the README runs there and creates its report, also
     without network.
   - The site has the version, also in the version switcher, and its page
     "Internal API" leads to `/latest/`. `/stable/` shows the version if it is a
     final one.

The section of a version in `CHANGELOG.md` covers everything since the last
final version. A candidate lists the changes of the candidates before it again
and replaces their section.

Publishing jobs run only for pushed tags of this repository. A manual run never
attests or creates a release, also not on a tag, and it publishes only to
TestPyPI, if asked to. The tag 0.1.0-rc.1 is an exception: GitHub runs the
workflow file of the chosen tag, and that one still attests and publishes in a
manual run. Don't start one there.

If a release fails halfway, use "Re-run failed jobs" on its run (GitHub allows
it for 30 days). It uploads the same files again, and PyPI accepts those it
already has if their content is the same. "Re-run all jobs" builds new files,
which PyPI refuses if their content differs from what it has under that name. A
new manual run on the tag would succeed and publish nothing. If the job "Draft
GitHub release" failed, delete its incomplete draft first, since a new run of
the job creates another one.

`gh attestation verify <file> --repo Gronner/ThreatWeaver` checks a file
against its attestation.

One-time setup before the first release, done by the maintainer:

- On PyPI and TestPyPI, add a pending trusted publisher for the project
  `ThreatWeaverLib`, the name in `pyproject.toml`
  ([ADR-0027](../adr/0027-releases-on-pypi-with-trusted-publishing.md); the
  import package stays `threatweaver`): owner `Gronner`, repository
  `ThreatWeaver`, workflow `release.yaml`, environment `pypi` (on TestPyPI:
  `testpypi`).
- In the GitHub repository, create the environments `pypi` (required reviewer:
  the maintainer; deployment tags matching `[0-9]*.[0-9]*.[0-9]*`) and
  `testpypi` (deployment branch `main`).
- The secret `DEPENDENCYTRACK_APIKEY` and the variable `DEPENDENCYTRACK_PARENT`
  that `sbom.yaml` used for releases are now read by `release.yaml`.

### Documentation site

([ADR-0034](../adr/0034-documentation-with-sphinx-on-github-pages.md))

`just docs` builds the site from `docs/site/` and the docstrings, with Sphinx
and warnings as errors. It has an environment of its own in `target/docs/`, with
the Python version `docs_python` of the `justfile`, since Sphinx needs a newer
Python than the library. Autodoc imports the package, so the native module has
to be there: `just docs` builds the one of the source tree, and `just docs
<wheel>` installs the wheel.

After the build, `just docs` compares the reference of the Python API with the
installed package (`scripts/check_reference.py`). Every public name and member
(8.14) has to be in it, and no others. The signatures have to show the arguments
of generic types, which Sphinx drops in some cases.

The section "Internal API" is for contributors and only in `/latest/`:

- The pages in `docs/site/internal/` show the internal Python modules, and the
  native module from its stubs. `check_reference.py` keeps them apart from the
  reference: each internal module needs a page there, a public name must not be
  on one, and the guide and the reference don't link to them.
- `scripts/rust_docs.py` runs `cargo doc` with private items and puts the result
  into `internal/rust/`. It fails for each warning of rustdoc, e.g. a broken
  link, and for a type or function without documentation that is reachable from
  outside the crate. Private items, `pub` items of private modules, fields and
  variants aren't checked for documentation. The script also checks the links
  from the pages of Sphinx.
- `just docs <wheel>` leaves all of that out and needs no Rust toolchain. The
  documentation of a release has one page there, which links to `/latest/`.

GitHub Pages serves the site at <https://gronner.github.io/ThreatWeaver/>:

| Path | Content |
|------|---------|
| `/latest/` | The documentation of `main` |
| `/<version>/` | The documentation of a release, as it was built then |
| `/stable/` | A copy of the newest final release with a documentation archive, falling back to the newest pre-release with an archive, then to `/latest/` |
| `/versions.json` | The versions, for the switcher and the banner on old versions. All released versions read it, so its format has to stay compatible |
| `/` | Leads to `/stable/` |

- `pages.yaml` builds the documentation of `main`, downloads
  `docs-<version>.zip` of every published release and assembles the whole site
  from them (`scripts/docs_site.py`, `just docs-site`). So it doesn't matter if
  a run is skipped or repeated. A release without such a file is left out, with
  a notice in the log. That concerns 0.1.0-rc.1 and 0.0.1-m0.
- Only the deployment has the permissions `pages: write` and `id-token: write`.
  No job can write to the repository.
- A published release starts two runs: the first one, on its tag, only starts
  the second one on `main`, which deploys the site. GitHub Pages drops a
  deployment from the event `release` if its commit was deployed before, and
  still reports success
  ([issue](https://github.com/actions/deploy-pages/issues/383)). The job that
  starts the second run has the permission `actions: write` and runs no code of
  the repository.
- If a documentation archive is lost, restore the original `docs-<version>.zip`
  after checking it against `SHA256SUMS` and its attestation, then start
  `pages.yaml` by hand. A new build is not a replacement for the attested file.
- Pull requests build the site in `ci.yaml`. There is no preview.

One-time setup, done by the maintainer:

- Allow the two actions of `pages.yaml` in the list above.
- Set the source of GitHub Pages to "GitHub Actions" (Settings, Pages). Until
  then, the deployment fails.
- In the environment `github-pages`, allow deployments from the branch `main`
  only.

### Dependency updates

Dependabot (`.github/dependabot.yml`) checks weekly and opens one pull request
per update for review. It never merges. It covers three ecosystems:

| Ecosystem | Files |
|-----------|-------|
| `github-actions` | `.github/workflows/`. Updates the pinned commit SHA and the `# vX.Y.Z` comment together. |
| `cargo` | `Cargo.toml`, `Cargo.lock` |
| `uv` | `pyproject.toml`, `uv.lock` |

New releases wait seven days before Dependabot proposes them (security updates
excepted). Dependabot doesn't see the tool versions in the workflow inputs
(`cargo-deny`, `cargo-about`, `cargo-cyclonedx`). Bump them by hand in the
workflows and in [CONTRIBUTING.md](../../CONTRIBUTING.md).

Dependabot's `github-actions` entry also covers the actions of the wheel and
release workflows. The pinned `just` version, the Rust toolchain of the wheel
builds, the container images of the wheel tests and the Python version of the
documentation build and the audit are bumped by hand, too.
