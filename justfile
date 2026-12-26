# Local and CI tasks. CI calls these recipes too, so both run the same commands.

set shell := ["bash", "-euo", "pipefail", "-c"]

# List the recipes.
default:
    @just --list

# Install the Python dev environment and build the native module (debug).
setup:
    uv sync

# Run all linters.
lint: lint-rust lint-python lint-workflows

lint-rust:
    cargo fmt --check
    cargo clippy --locked --all-targets --features bench-report -- -D warnings

lint-python:
    uv run ruff check
    uv run ruff format --check
    uv run pyright

# Lint the GitHub workflows (actionlint, and zizmor for security problems).
lint-workflows:
    uv run actionlint
    uv run zizmor --offline .github

# Apply automatic formatting.
fmt:
    cargo fmt
    uv run ruff check --fix
    uv run ruff format

# Local release benchmarks: [analyze|scaling|report] [--save-baseline NAME|--baseline NAME].
[positional-arguments]
bench *args:
    uv run --locked --no-sync python -I benchmarks/run.py "$@"

# Flamegraph of the core on a benchmark workload (analyze, report-small or
# report-large) in target/flamegraphs/. Needs Linux, perf and cargo-flamegraph,
# and kernel.perf_event_paranoid at 1 or lower. Frame pointers instead of DWARF
# stacks keep the recording small.
flamegraph case="analyze" iterations="1" frequency="499":
    mkdir -p target/flamegraphs
    uv run --locked --no-sync python benchmarks/profile_input.py {{ case }} target/flamegraphs/{{ case }}.json
    python="$(uv run --locked --no-sync python -c 'import sys; print(sys.executable)')"; \
    library="$("$python" -c 'import sysconfig; print(sysconfig.get_config_var("LIBDIR"))')"; \
    cd target/flamegraphs; \
    PYO3_PYTHON="$python" LD_LIBRARY_PATH="$library" RUSTFLAGS="-C force-frame-pointers=yes" \
    cargo flamegraph --profile profiling --bench analysis --deterministic \
        --cmd "record -F {{ frequency }} --call-graph fp" --title "{{ case }}" --output {{ case }}.svg \
        -- profile {{ case }} {{ case }}.json {{ iterations }}

# Run all tests.
test: test-rust test-python

test-rust:
    cargo test --locked

# Rebuilds the native module first, so Python tests never run against a stale build.
test-python:
    uv run maturin develop --uv
    uv run pytest

# Check dependencies for known vulnerabilities, licenses and bans.
audit: audit-rust audit-python

audit-rust:
    cargo deny --locked check

# Audits the hashed uv.lock with all dependency groups, without a build of the
# native module. pip-audit silently skips packages whose Python marker doesn't
# fit its own interpreter, and those of the documentation need a newer Python
# than the library. So it runs in an environment of its own with `docs_python`.
audit-python:
    UV_PROJECT_ENVIRONMENT=target/audit/environment uv sync --quiet --locked --no-install-project --only-group dev --python {{ docs_python }}
    uv export --locked --all-groups --no-emit-project --quiet --python {{ docs_python }} | target/audit/environment/bin/pip-audit -r /dev/stdin --disable-pip --require-hashes

# Generate the CycloneDX 1.7 SBOM (sbom.json, or <name>.json) of the Rust
# dependencies, plus the bundled fonts and diagraph (resources/sbom-components.json).
# 1.7 needs cargo-cyclonedx 0.5.10 or newer.
sbom name="sbom":
    cargo cyclonedx --all --all-features --format json --spec-version 1.7 --override-filename {{ name }}
    python3 scripts/merge_sbom.py {{ name }}.json

# Regenerate THIRD-PARTY-LICENSES.md (needs cargo-about, see scripts/notices.py).
notices:
    python3 scripts/notices.py generate

# Fail if THIRD-PARTY-LICENSES.md is stale.
notices-check:
    python3 scripts/notices.py check

# The Python version that builds the documentation and audits the dependencies.
# Sphinx needs a newer one than the library, and the version decides how
# signatures look. Bump it by hand.
docs_python := "3.15"

# Build the documentation site into target/docs/html/, with warnings as errors,
# and check that the reference has all public names and no others.
# Without `wheel` it documents the source tree, for which the native module is
# built again first, and the internal API with the Rust core. A release passes
# its wheel, and needs no Rust toolchain.
docs wheel="":
    UV_PROJECT_ENVIRONMENT=target/docs/environment uv sync --locked --no-install-project --no-default-groups --group docs --python {{ docs_python }}
    {{ if wheel == "" { "uv run maturin develop --uv && uv run --no-project python scripts/rust_docs.py build" } else { "uv pip install --python target/docs/environment --no-deps " + wheel } }}
    rm -rf target/docs/html target/docs/doctrees
    {{ if wheel == "" { "PYTHONPATH=python " } else { "" } }}target/docs/environment/bin/sphinx-build --fail-on-warning --keep-going --doctree-dir target/docs/doctrees docs/site target/docs/html
    {{ if wheel == "" { "uv run --no-project python scripts/rust_docs.py add target/docs/html" } else { "" } }}
    {{ if wheel == "" { "PYTHONPATH=python " } else { "" } }}target/docs/environment/bin/python scripts/check_reference.py target/docs/html

# Pack the built documentation into dist/docs-<version>.zip for a release.
docs-archive version:
    uv run --no-project python scripts/docs_site.py archive target/docs/html {{ dist }}/docs-{{ version }}.zip

# Assemble the site with all versions in target/docs/site/, from the built
# documentation and the archives of the releases in target/docs/releases/.
docs-site:
    mkdir -p target/docs/releases
    uv run --no-project python scripts/docs_site.py assemble target/docs/html target/docs/releases target/docs/site

# Everything CI runs.
ci: lint test audit sbom notices-check docs

# --- Wheels and releases (ADR-0026, ADR-0027, chapter 7.2) ---

# Where `wheel` and `sdist` put their files.
dist := "dist"

# The oldest macOS release that still receives security updates from Apple
# (ADR-0025). Raise it when Apple stops updating it (release process, 7.2).
macos_target := "15.0"

# Container images of the wheel tests, pinned by digest. Dependabot doesn't see
# them: bump them by hand.
alpine_312 := "python:3.12.16-alpine3.25@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc"
alpine_315 := "python:3.15.3-alpine3.25@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b"
manylinux_x86_64 := "quay.io/pypa/manylinux_2_28_x86_64:2026.12.19-1@sha256:70ef1f19865cfe172f19bc340a8937d119f29a00822803ae3f1880a6e5ae4de7"
manylinux_aarch64 := "quay.io/pypa/manylinux_2_28_aarch64:2026.12.19-1@sha256:1f465d74b21124b939ef162897c89b92d97d287e3e82480618edd5a9ae5126a6"
manylinux_image := if arch() == "aarch64" { manylinux_aarch64 } else { manylinux_x86_64 }

# Build a wheel for this machine into dist/, with the release profile unless
# `profile` says otherwise (release-quick for wheels that aren't released). On
# Linux, `compat` is manylinux_2_28 or musllinux_1_2 (linked with zig),
# `target` a Rust target.
wheel compat="" target="" profile="release":
    MACOSX_DEPLOYMENT_TARGET={{ macos_target }} uv run --no-sync maturin build --profile {{ profile }} --locked --out {{ dist }} {{ if compat != "" { "--zig --compatibility " + compat } else { "" } }} {{ if target != "" { "--target " + target } else { "" } }}

# Build the source distribution into dist/.
sdist:
    uv run --no-sync maturin sdist --out {{ dist }}

# Check wheels and source distributions (scripts/check_dist.py), by default all
# in dist/. Pass `--tag <version>` for a release, `--complete` for the matrix.
check-dist *args:
    uv run --no-project python scripts/check_dist.py --macos-target {{ macos_target }} {{ args }}

# Run the Python tests against a wheel, installed into a fresh environment of
# the given Python, managed by uv (scripts/test_wheel.py; distribution Pythons
# may lack ensurepip). The wheel path may be a glob.
test-wheel wheel python="3.12": requirements-test
    uv run --managed-python --no-project --python {{ python }} python scripts/test_wheel.py {{ wheel }} --requirements target/requirements-test.txt

# Test a musllinux wheel on bare Alpine with Python 3.12 and 3.15 (needs Docker).
test-wheel-musl wheel: (test-wheel-container alpine_312 wheel) (test-wheel-container alpine_315 wheel)

# Test a manylinux wheel with Python 3.12 and 3.15 on glibc 2.28, the oldest
# glibc of its tag (the manylinux image of this machine's architecture).
test-wheel-manylinux wheel: (test-wheel-container manylinux_image wheel "/opt/python/cp312-cp312/bin/python") (test-wheel-container manylinux_image wheel "/opt/python/cp315-cp315/bin/python")

# Test a wheel inside a container without network (SR-DIST-04). A first
# container of the same image downloads the test dependencies. The repository is
# mounted read-only, so the wheel must be inside it (e.g. in dist/).
test-wheel-container image wheel python="python3": requirements-test
    rm -rf target/test-dependencies
    mkdir -p target/test-dependencies
    docker run --rm --user "$(id -u):$(id -g)" --env HOME=/tmp --volume "$PWD:/src:ro" --volume "$PWD/target/test-dependencies:/dependencies" --workdir /src {{ image }} {{ python }} -m pip --disable-pip-version-check --no-cache-dir download --quiet --only-binary :all: --require-hashes --requirement target/requirements-test.txt --dest /dependencies
    docker run --rm --network none --volume "$PWD:/src:ro" --workdir /src {{ image }} {{ python }} scripts/test_wheel.py {{ wheel }} --requirements target/requirements-test.txt --offline target/test-dependencies

# The pinned test dependencies (pytest, pypdf, typing_extensions) with hashes.
[private]
requirements-test:
    mkdir -p target
    uv export --locked --no-emit-project --no-default-groups --group test --format requirements-txt --quiet --output-file target/requirements-test.txt

# Build a wheel from the source distribution in dist/ the way a user without a
# prebuilt wheel would (SR-DIST-10), into target/sdist-wheel/.
wheel-from-sdist:
    rm -rf target/sdist-wheel
    uv build --wheel --out-dir target/sdist-wheel {{ dist }}/*.tar.gz

# Write CHANGELOG.md from the Conventional Commits, with `version` as the
# newest release (git-cliff, cliff.toml). Run it before the version bump.
changelog version:
    uv run --no-sync git-cliff --tag {{ version }} --output CHANGELOG.md

# Prepare a release in the working copy: CHANGELOG.md, the version in
# Cargo.toml and Cargo.lock (scripts/prepare_release.py). Commits nothing.
prepare-release version:
    uv run --no-project python scripts/prepare_release.py {{ version }}

# Print the section of CHANGELOG.md for a version (the release notes). Fails if
# there is none.
release-notes version:
    @awk -v version='{{ version }}' 'index($0, "## [" version "]") == 1 { found = 1; next } found && /^## / { exit } found { print } END { if (!found) { print "CHANGELOG.md has no section for " version > "/dev/stderr"; exit 1 } }' CHANGELOG.md

# Write dist/SHA256SUMS for the files of a release (check: `sha256sum -c`).
checksums:
    cd {{ dist }} && sha256sum -- *.whl *.tar.gz *.json *.zip > SHA256SUMS
