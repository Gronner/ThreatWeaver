# 24. Rating scales as Python enums with rationale

Date: 2026-12-15

## Status

Accepted

## Context

Ratings must be type-checked, i.e. a type checker should reject a factor value
from the wrong scale or scheme, and each rated value should be justifiable for
audits. Rating schemes, including custom ones, are defined as data in Python and
computed in Rust (ADR-0012).

PyO3 can expose Rust enums to Python, but `#[pyclass]` enums are not subclasses
of `enum.Enum` (no iteration, `name`/`value` or standard enum behavior), and
they exist only for enums compiled into the native module. Custom schemes are
defined at runtime, and classes created by the native module are invisible to
type checkers without hand-written stubs. Third-party crates that produce real
`enum.Enum` classes exist but are very young.

## Decision

We will define all factor scales as Python enums (subclasses of a `Scale` base,
itself an `enum.Enum`) in the Python front end, for built-in and custom schemes
alike. Scales of data-based schemes (the built-in simple and matrix schemes as
well as custom schemes) are written as Python enums by hand, and the core
receives them as data. Only formula-based schemes implemented in Rust (e.g.
CVSS) define their scales once in the core, and their Python enums are generated
from these definitions, so both sides can't drift apart. The generated modules
are checked in, and a test of the core fails if they differ from what the core
renders. Each member carries its numeric weight. For CVSS, the weights are ranks
(higher is more severe), because the formula constants stay in the `cvss` crate
the core uses (ADR-0028). The core receives only data: scale ID, member name and
weight.

Each rating scheme provides a typed rating class with one field per factor, and
a residual class with the same fields, all optional. The scheme object holds
both, and profiles, models and assessments are generic over the rating class, so
a type checker can reject a rating of another scheme. Factor values can carry a
rationale via `Scale.MEMBER.because("...")`. A lint `factor-without-rationale`
(default `warn`) reports values without a rationale. Lowering rejects rating
classes that don't belong to the model's scheme.

## Consequences

- Assessments are fully type-checked without stubs, and IDEs offer completion
  for factor values.
- Built-in and custom scales work the same way.
- Every factor value, original or residual, can be justified, and the report
  shows the rationales next to the factors.
- Formula-based schemes implemented in Rust (e.g. CVSS) define their scales
  once. The generated Python enums are never edited by hand. Generating them is
  not a build step but a checked-in file and a test, so the build needs no code
  generation and drift fails the tests.
