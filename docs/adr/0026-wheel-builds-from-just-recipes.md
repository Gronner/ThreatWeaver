# 26. Wheel builds and tests from just recipes

Date: 2026-12-19

## Status

Accepted

## Context

ADR-0025 defines eight abi3 wheels and a source distribution. They must be
built and tested in CI on GitHub Actions. Contributors can run the same build
and test recipes locally (chapter 7.2). `just ci` runs lint, tests, audit,
SBOM generation, the notices check and documentation builds. Distribution
builds and wheel tests use separate recipes.

The usual tool, `PyO3/maturin-action`, runs maturin inside manylinux or
musllinux containers that it chooses. It can't be run locally, and its build
step is not a `just` recipe. maturin itself can link Linux wheels with zig
(`--zig`), which targets a given glibc version and musl from a normal host,
without a container. The native core has one build script that needs a C
compiler (`psm`, which assembles stack switching code for Typst's `stacker`),
and nothing links system libraries.

GitHub offers native x86_64 and arm64 runners for Linux, macOS and Windows to
public repositories at no cost, so no platform needs emulation.

The Typst spike ran only on Linux with glibc. Report generation has to be
tested on every platform, from the wheel a user would install, not from the
source tree.

## Decision

We will build the wheels with plain `maturin build --locked`, called from
`just` recipes, on a native runner of each platform:

- Linux wheels are linked with zig (`maturin[zig]`, pinned in `uv.lock`) for
  `manylinux_2_28` and `musllinux_1_2`. maturin checks the result against the
  manylinux and musllinux symbol rules.
- macOS wheels are built with `MACOSX_DEPLOYMENT_TARGET` set to the oldest
  macOS release that still receives security updates (ADR-0025), kept as one
  variable in the `justfile`.
- Windows wheels are built with MSVC. The recipes run in Git Bash, which the
  Windows runners provide.

`scripts/check_dist.py` checks each platform wheel (tags, layout, license texts,
SBOM, no stray files, size). CI then installs it into fresh environments with
Python 3.12 and the newest Python release. The Python test suite runs against
the installed wheel, from a checkout of the tests, never from the package
source. On Linux the tests run in containers: musllinux wheels on bare Alpine,
manylinux wheels on the glibc 2.28 manylinux image. These containers have no
network: another container of the same image downloads the test dependencies
first. `scripts/check_dist.py` also checks the source distribution. The extra
wheel built from it is tested only on Linux with Python 3.12 and isn't checked
by `scripts/check_dist.py`.

Fast checks gate the slow ones: the source distribution and the linters run
first, and only then the wheel builds.

Only releases build every platform. A release (a version tag, or a manual dry
run of the release workflow) builds all eight wheels and a wheel from the
source distribution with the release profile (fat LTO), from scratch, without
a Rust or uv cache. Pull requests and pushes to `main` build only the Linux
x86_64 wheel (`manylinux_2_28`), with the `release-quick` profile (16 codegen
units instead of one and no LTO), and restore dependencies from a cache that
only `main` writes. The wheel is checked and tested like a release wheel.
Measured on two cores: with cached dependencies the quick Linux wheel takes
9 s to build and a release wheel 154 s; a cold release build takes 305 s. The
core has no system dependencies, so a failure on one platform only is
unlikely.

## Consequences

- Linux wheels build, check and test the same way locally as in CI (with
  Docker for the container tests). macOS and Windows wheels can only be built
  on those systems.
- No action decides the build container or the maturin version. maturin and
  zig are locked in `uv.lock` and updated by Dependabot. The Rust toolchain of
  the wheel builds and the container images of the tests are pinned in the
  workflows and the `justfile` and bumped by hand.
- If zig can't link a future dependency, the fallback is the official manylinux
  and musllinux images (maturin-action or `docker run` from a recipe).
- A pull request gets feedback from one wheel within minutes. A failure that
  shows only on another platform (macOS, Windows, musl, aarch64), or only with
  the release profile, shows up in the next release run or a manual dry run of
  the release workflow, after the merge. The dry run is therefore a step of the
  release process before the tag.
- A cache written on `main` can't reach a release, since releases restore
  none. Anything that runs on `main` could tamper with the cache and make the
  wheel of a pull request pass or fail wrongly, but it is never shipped. The
  cargo tools of the release checks (cargo-deny, cargo-about,
  cargo-cyclonedx) are build tools and do come from a cache, so a tampered
  cargo-cyclonedx could write a wrong SBOM into a release.
- The macOS deployment target must be raised when Apple stops updating the
  oldest release (a step of the release process).
