# 13. Profiles on a standard-agnostic core

Date: 2026-12-15

## Status

Accepted

## Context

ThreatWeaver targets several domains and standards (e.g. ISO/SAE 21434 for
automotive, IEC 62443 for industrial automation), but must also be usable
without any standard. Standard-specific concepts (e.g. damage scenarios) would
clutter the core if they were built in.

## Decision

We will keep the core standard-agnostic and provide tailoring through
**profiles**. A profile bundles element types, property schemas, asset types,
rules, a rating scheme, lint defaults and report templates. Two built-in
profiles share the same STRIDE rules: `generic` rates with CVSS v4.0, `simple`
with the simple rating scheme. Standard profiles are Python packages built on
the same extension points users have.

A model uses at most one profile. Without a profile, it has no rules and rates
with the simple scheme, which keeps minimal models (e.g. in tests and examples)
short. Profiles can't be combined, because each one brings its own rules, lint
defaults and report templates. A profile prescribes a rating scheme, which a
model can replace by choosing another one explicitly (ADR-0012). A profile can
be derived from another profile by extending or overriding parts of it.

## Consequences

- The core stays small. Standard support can evolve independently.
- Users and organizations can write their own profiles or extend existing ones.
- Profiles must be possible without core changes, which tests the extension
  points.
- Profile authors must keep their profiles compatible with core versions.
- Users who want parts of two profiles create a custom profile.
