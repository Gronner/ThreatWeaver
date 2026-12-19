# 26. Wheel builds and tests from just recipes

Date: 2026-12-19

## Status

Proposed

## Context

ADR-0025 defines eight abi3 wheels and a source distribution. They must be
built and tested in CI on GitHub Actions. Every workflow step calls a `just`
recipe, so contributors run the same commands locally (chapter 7.2).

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

We will build the wheels with plain `maturin build --release --locked`, called
from `just` recipes, on a native runner of each platform:

- Linux wheels are linked with zig (`maturin[zig]`, pinned in `uv.lock`) for
  `manylinux_2_28` and `musllinux_1_2`. maturin checks the result against the
  manylinux and musllinux symbol rules.
- macOS wheels are built with `MACOSX_DEPLOYMENT_TARGET` set to the oldest
  macOS release that still receives security updates (ADR-0025), kept as one
  variable in the `justfile`.
- Windows wheels are built with MSVC. The recipes run in Git Bash, which the
  Windows runners provide.

Each wheel is checked by `scripts/check_dist.py` (tags, layout, license texts,
SBOM, no stray files, size) and then installed into fresh environments with
Python 3.12 and the newest Python release. The Python test suite runs against
the installed wheel, from a checkout of the tests, never from the package
source. On Linux the tests run in containers: musllinux wheels on bare Alpine,
manylinux wheels on the glibc 2.28 manylinux image. The source distribution is
checked the same way, and a wheel built from it with a Rust toolchain is
tested, too.

Fast checks gate the slow ones: the source distribution and the Linux x86_64
wheel are built and tested first, and only then the other platforms.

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
- A failing platform shows up on the pull request that breaks it. A pull
  request that touches native code waits for all eight wheels.
- The macOS deployment target must be raised when Apple stops updating the
  oldest release (a step of the release process).
