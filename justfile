# Local and CI tasks. CI calls these recipes too, so both run the same commands.

set shell := ["bash", "-euo", "pipefail", "-c"]

# List the recipes.
default:
    @just --list

# Install the Python dev environment and build the native module (debug).
setup:
    uv sync

# Run all linters.
lint: lint-rust lint-python

lint-rust:
    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings

lint-python:
    uv run ruff check
    uv run ruff format --check
    uv run pyright

# Apply automatic formatting.
fmt:
    cargo fmt
    uv run ruff check --fix
    uv run ruff format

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

# Audits the hashed uv.lock, so it needs only the dev tools in the venv
# (`uv sync --no-install-project` is enough), not a build of the native module.
audit-python:
    uv export --locked --no-emit-project --quiet | uv run --no-sync pip-audit -r /dev/stdin --disable-pip --require-hashes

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

# Everything CI runs.
ci: lint test audit sbom notices-check
