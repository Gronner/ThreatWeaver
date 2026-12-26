# 12. Pluggable rating schemes with factor-based residual risk

Date: 2026-12-15

## Status

Accepted

## Context

Different users and standards rate risk differently: direct levels, likelihood ×
impact matrices, ISO/SAE 21434 (impact categories and attack feasibility),
IEC 62443 (owner-defined matrices), CVSS. Reports and status overviews still
need comparable results. Residual risk set as a free value is hard to audit.
Rating code must run in the Rust core without Python callbacks (ADR-0005).

## Decision

We will make rating schemes pluggable. Every scheme turns its input factors into
a **risk level** on an ordered scale (e.g. none, low, medium, high, critical).
The lowest level stands for a removed or fully mitigated risk. Its name is up to
the scheme (`none` in the built-in scale, but an organization's matrix may start
at `low`). The risk level is the only result all schemes share. When the
original and residual levels are equal, the `residual-above-rating` lint also
compares the numerical risk values if both ratings have one.

Beyond that, schemes provide what their standard or method defines:

- Most schemes use a **likelihood** and an **impact** factor, from which the
  level is computed. Standards may name them differently, e.g. attack
  feasibility and impact in ISO/SAE 21434.
- Some schemes also produce a **numerical risk value**, e.g. the CVSS score or a
  risk value from 1 to 5 in ISO/SAE 21434.
- The simple scheme has a single factor, the risk level itself.

Schemes work as follows:

- Schemes are defined as data: factor scales, combination steps (`Sum`, `Max`,
  `Min`, `Lookup`, `Matrix`) and `Thresholds`. Users define custom schemes in
  Python with this vocabulary. The built-in simple and matrix schemes are
  written in it, too.
- Formula-based schemes (CVSS v3.1 and v4.0) are built into the core
  (ADR-0028).
- Residual risk is expressed as changes to factors and recomputed with the same
  scheme. Results can't be overridden. A treatment that leaves the risk as it
  is, i.e. `Accept` (ADR-0011), has no residual rating of its own. Its residual
  risk is the original rating. An `Eliminate` without a residual of its own has
  no factors to change, because the cause of the threat is removed: its residual
  risk is the lowest level, without factors and without a numerical value.
  Setting every factor to its lowest value instead would leave many matrices
  with a residual risk above the lowest level.
- Each model uses exactly one scheme. Its profile prescribes the scheme, and the
  user can replace it by choosing another scheme explicitly, e.g. because the
  organization rates differently than the profile's default. Standards such as
  ISO/SAE 21434 don't mandate one method either. A model without a profile and
  without a scheme of its own uses the simple scheme.

## Consequences

- Ratings and residual risks are reproducible and auditable.
- All schemes feed the same status overview and report sections through the
  risk level. Reports show likelihood, impact and a numerical value only where a
  scheme provides them.
- Organizations can use their own matrices without writing code outside Python.
- Schemes that need arbitrary logic beyond the vocabulary need a built-in
  implementation in Rust.
- Profile rules and report templates rely on the risk level only, so they keep
  working when a model replaces its profile's scheme. A lint threshold of the
  profile is a level of the profile's scale. If the replacing scheme has another
  level scale, the threshold doesn't apply, and a lint reports that instead of
  the check failing silently.
- Mixing schemes within one model isn't possible.
