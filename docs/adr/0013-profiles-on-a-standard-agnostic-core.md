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
rules, a rating scheme, lint defaults and a report template. A `Profile`
object holds the rules, the scheme, the lint configuration and the template (a
directory that `Analysis.report` uses when it is given none of its own);
element types, property schemas and asset types are classes that the profile's
package exports. Two built-in profiles share the same STRIDE rules: `generic`
rates with CVSS v4.0, `simple` with the simple rating scheme. Standard profiles
are Python packages built on the same extension points users have.

We reproduce no tables of ISO/SAE 21434 or IEC 62443, neither in the library nor
in examples, tests or documentation. Their concepts and methods may be used.
Examples that need a scheme of that shape invent their scales, cells and
thresholds.

A model uses at most one profile. Without a profile, it has no rules and rates
with the simple scheme, which keeps minimal models (e.g. in tests and examples)
short. Profiles can't be combined, because each one brings its own rules, lint
defaults and report templates. A profile prescribes a rating scheme, which a
model can replace by choosing another one explicitly (ADR-0012). A profile can
be derived from another profile by adding, replacing or removing rules and by
changing the scheme, the lint configuration and the template
([ADR-0029](0029-derived-profiles-and-the-generic-rule-set.md)).

## Consequences

- The core stays small. Standard support can evolve independently.
- Users and organizations can write their own profiles or extend existing ones.
- Profiles must be possible without core changes, which tests the extension
  points.
- Profile authors must keep their profiles compatible with core versions.
- Users who want parts of two profiles create a custom profile.
- A profile for a standard can't bring the tables of the standard along. How its
  users get the values has to be decided with that profile.
