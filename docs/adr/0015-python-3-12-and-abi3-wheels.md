# 15. Python 3.12 and abi3 wheels

Date: 2026-12-15

## Status

Accepted

## Context

ThreatWeaver is aimed at users in industries (e.g. automotive, industrial
automation) that often can't run the newest Python release. A high minimum
version would exclude them. Python 3.12 is supported by the Python core team
until October 2028 and has the typing features the public API needs, such as
the generics syntax of PEP 695. Building one wheel per Python version and
platform multiplies CI effort. CPython's stable ABI (abi3) allows one wheel per
platform for all versions from a minimum version on.

## Decision

We will support Python 3.12 and newer and build abi3 wheels (`cp312-abi3`) per
platform with maturin in CI.

## Consequences

- One wheel per platform covers all supported Python versions.
- Users on Python 3.11 and older can't use ThreatWeaver.
- The front end can use the typing features up to Python 3.12 without
  compatibility shims. Features of later versions, e.g. deferred evaluation of
  annotations (Python 3.14), can't be relied on. The exception is type variable
  defaults (Python 3.13), which the element types need
  ([ADR-0004](0004-typed-extensible-property-schemas.md)). They come from the
  `typing_extensions` package, the only Python runtime dependency.
- Free-threaded builds (3.13t and newer) can't use abi3 wheels and would need
  separate wheels (roadmap).
- The minimum version is raised when Python 3.12 reaches its end of life.
