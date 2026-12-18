# 7. Deployment View

<!-- arc42: The technical infrastructure used to execute the system and the mapping of building blocks to it. -->

## 7.1 Infrastructure Level 1

ThreatWeaver is a library. It runs in the user's Python interpreter on a
developer machine or a CI runner. There are no servers or services.

```text
┌───────────── CI (build) ─────────────┐        ┌──────── package index ─────────┐
│ maturin build matrix (abi3, cp312)   │ wheels │ threatweaver-<ver>-cp312-abi3- │
│ Linux x86_64, aarch64:               │───────▶│   <platform>.whl               │
│   manylinux_2_28, musllinux_1_2      │        │ threatweaver-<ver>.tar.gz      │
│ macOS arm64 (x86_64 optional)        │        └────────────────────────────────┘
│ Windows x86_64 (arm64 optional)      │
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
                                        │ output: report.pdf, results.json               │
                                        └────────────────────────────────────────────────┘
```

| Node | Mapped building blocks | Notes |
|------|------------------------|-------|
| CI build | The whole code base | Builds and tests abi3 wheels and a source distribution for the platform matrix below. CI runs on GitHub Actions (see 7.2). |
| Package index | Wheels | Publishing target (e.g. PyPI) still to be decided. |
| User environment | Python front end, native core, bundled resources | Works offline. Needs no system dependencies. |

### Platform matrix

([ADR-0025](../adr/0025-wheel-platform-matrix.md))

| Platform | Architecture | Wheel tag | Priority |
|----------|--------------|-----------|----------|
| Linux (glibc 2.28+, e.g. RHEL 8+, Debian 10+, Ubuntu 20.04+) | x86_64, aarch64 | `manylinux_2_28` | Must |
| Linux (musl, e.g. Alpine) | x86_64, aarch64 | `musllinux_1_2` | Must |
| macOS | arm64 | `macosx_11_0_arm64` or newer (minimum: the oldest macOS release that still receives security updates from Apple when the version is released) | Must |
| Windows | x86_64 | `win_amd64` | Must |
| Windows | arm64 | `win_arm64` | Should |
| macOS | x86_64 | `macosx_*_x86_64` | Could |
| Any other | — | source distribution (needs a Rust toolchain) | Should |

All wheels are abi3 wheels (`cp312-abi3`), so the matrix varies by platform
only. Free-threaded CPython builds would need separate wheels (see the
[roadmap](../roadmap.md)).

## 7.2 Infrastructure Level 2

### Wheel layout

A wheel holds the Python package, one native module and the license texts.
Everything the report needs is compiled into the native module with
`include_bytes!`, so there are no package data files to find at run time and
nothing to install next to the wheel:

```text
threatweaver/
  __init__.py, ...           the Python front end
  _core.abi3.so              native module (Rust core, Typst, and as data:)
                               fonts                  resources/fonts/
                               diagraph 0.3.8         resources/packages/diagraph-0.3.8/
                               default template       resources/templates/default/
                                                      resources/packages/threatweaver-default-report-0.1.0/
  _core.pyi, py.typed
threatweaver-<version>.dist-info/
  licenses/LICENSE           Apache-2.0
  licenses/THIRD-PARTY-NOTICES.md
  licenses/licenses/*        the texts of the third-party licenses
  sboms/                     the Cargo SBOM that maturin adds
```

- The fonts (Libertinus Serif, Source Sans 3 and DejaVu Sans Mono) and the
  vendored diagraph package, with its WebAssembly module, add about 4 MB to the
  native module. `THIRD-PARTY-NOTICES.md` at the root of the repository lists
  every bundled component.
- Measured on Linux x86_64 with the release profile of `Cargo.toml` (fat LTO,
  `opt-level = "s"`, `3` for the WebAssembly interpreter): the wheel is 15.7 MB
  (M0: 1.4 MB), the native module 34.8 MB. Almost all of the growth is Typst's
  own code.
- A directory with a custom template and extra fonts is the only data the user
  supplies at run time (8.9).
- The Typst packages are virtual: Typst finds them under `@preview/diagraph`
  and `@threatweaver/default-report` without a package cache or network access.
- The source distribution contains the same files, since they are part of the
  crate.

### CI pipeline

CI runs on GitHub Actions. All workflow steps call `just` recipes, so a
contributor runs the same commands locally (`just ci` runs everything). The
workflows pin every action to a commit SHA.

| Workflow | Trigger | Content |
|----------|---------|---------|
| `ci.yaml` | Pull request, push to `main` | `lint`, `test` (Python 3.12 and 3.14, to exercise the abi3 build) and `audit` jobs |
| `sbom.yaml` | Pull request, push to `main`, release | Generates the CycloneDX SBOM. On `main` and for releases it also uploads the SBOM to Dependency-Track (see 8.13). |

Setup time is kept low with caches:

- Rust dependencies and build output (`setup-rust-toolchain`, keyed on the
  lock file and the compiler version), and the uv cache and downloaded Python
  builds (`setup-uv`, keyed on `uv.lock`).
- `cargo-deny` and `cargo-cyclonedx` are compiled once per tool version
  (`cache-cargo-install-action`) and restored from the cache after that. Pull
  requests can read the caches written by `main`.
- The lint and audit jobs skip the native build. pyright reads the stubs in
  `python/`, and `pip-audit` reads `uv.lock`.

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
(`cargo-deny`, `cargo-cyclonedx`). They are bumped by hand.

The wheel build matrix and publishing are not part of the pipeline yet.
