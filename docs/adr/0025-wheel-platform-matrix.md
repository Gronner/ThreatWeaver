# 25. Wheel platform matrix

Date: 2026-12-15

## Status

Accepted

## Context

Users must be able to install ThreatWeaver without a Rust toolchain (ADR-0002),
so prebuilt wheels are needed. With abi3 (ADR-0015), one wheel per platform
covers all supported Python versions. The goal is to cover most users on
Windows, Linux and macOS on x86_64 and aarch64 while keeping CI effort
reasonable. maturin and maturin-action support all of these platforms.

## Decision

We will build abi3 wheels (`cp312-abi3`) for:

- **Must**: Linux x86_64 and aarch64 as `manylinux_2_28` (glibc 2.28+, e.g.
  RHEL 8+, Debian 10+, Ubuntu 20.04+) and `musllinux_1_2` (e.g. Alpine-based
  containers); macOS arm64 (minimum: the oldest macOS release that still receives security
  updates from Apple when the version is released); Windows x86_64.
- **Should**: Windows arm64.
- **Could**: macOS x86_64 (Intel Macs are being phased out, but cross-compiling
  costs little).

A source distribution is published as a fallback for all other platforms. It
requires a Rust toolchain.

## Consequences

- Nearly all desktop, server and CI environments get a prebuilt wheel.
- Six to eight wheels per release. Building aarch64 and Windows arm64 wheels
  needs native ARM runners or cross-compilation.
- The CI system is GitHub Actions. Releases are published on PyPI
  ([ADR-0027](0027-releases-on-pypi-with-trusted-publishing.md)), and the
  wheels are built and tested as described in
  [ADR-0026](0026-wheel-builds-from-just-recipes.md).
- Free-threaded CPython builds aren't covered (see the roadmap).
