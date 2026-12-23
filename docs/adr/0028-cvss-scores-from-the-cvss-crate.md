# 28. CVSS scores from the cvss crate

Date: 2026-12-20

## Status

Proposed

## Context

ThreatWeaver must rate with CVSS v3.1 and v4.0 (SR-RAT-07). Neither can be
written in the combination vocabulary of ADR-0012: the v3.1 Base Score
multiplies weights, raises to a power and rounds up, and PR depends on Scope
(CVSS v3.1 specification, section 7.1). The v4.0 score looks up one of 270
MacroVectors and interpolates between them by severity distances (CVSS v4.0
specification, section 8.2). The lookup table is part of FIRST's reference
calculator (BSD-2-Clause), not of the specification text.

Two ways were compared:

- Implement both versions in the core: v3.1 from the specification, v4.0 by
  porting the tables of FIRST's calculator, with FIRST's notice. About 600
  lines of Rust and tables that we maintain, and test against FIRST's
  calculators.
- Use the `cvss` crate of the RustSec project (version 3.0.0 of September 2026,
  Apache-2.0 OR MIT, no required dependencies, maintained in the
  `rustsec/rustsec` repository). It parses vector strings and scores v3.1
  (Base, Temporal, Environmental) and v4.0 (Base, Threat, Environmental). Its
  v3.1 scores agree with FIRST's v3.1 calculator on all 2,592 Base vectors. Its
  v4.0 scores agree with FIRST's v4.0 calculator on 104,454 of the 104,976 Base
  vectors. The scores of FIRST come from `cvsscalc31.js` of first.org and from
  commit `c5b0d40` of `FIRSTdotorg/cvss-v4-calculator`, which has the same files
  as the calculator on first.org.

The 522 v4.0 vectors that differ have an exact score of x.x5. The specification
says only that the score "is rounded to one decimal place" (section 8.2). The
crate adds 10⁻⁶ to the floating-point result and rounds half up, as Red Hat's
`cvss` library does, which gives the half-up rounding of the exact value (8.55
becomes 8.6). FIRST's calculator rounds the floating-point result directly,
which lies just under the half (8.549999999999999 becomes 8.5). The crate
doesn't expose the unrounded score, so its rounding can't be changed.

## Decision

We will compute CVSS scores with the `cvss` crate, as it is:

- Only the Base metrics count: the eight of v3.1 and the eleven of v4.0. The
  score is the v3.1 Base Score or the v4.0 CVSS-B. Threat, Environmental and
  Supplemental metrics come after v1.
- Ratings are typed fields, one per metric, with a Python enum per metric.
  A vector string is accepted as well and turned into the same fields. The
  core builds the vector string of the fields and passes it to the crate.
- The level follows the qualitative severity rating scale of the specification
  (v3.1 Table 14, v4.0 Table 22), which matches `RiskLevel`. It isn't
  configurable.
- The scores are the crate's, including its rounding. The documentation states
  the difference from FIRST's calculator.
- Our tests cover the integration: the mapping of every metric value to the
  crate, vector strings, residuals, the level mapping, values and vectors in
  the result and the report. They don't re-test the crate's formulas, apart
  from a few published FIRST examples as end-to-end checks.
- The report shows the score with its vector string and names CVSS as owned
  by FIRST and used by permission, as FIRST asks. The notices credit FIRST's
  calculator, from which the crate's v4.0 tables are derived, although the
  crate ships no notice of its own for them.

## Consequences

- No scoring code or tables of our own to maintain, and fewer tests.
- For 522 of the 104,976 v4.0 Base vectors, a score differs by 0.1 from FIRST's
  web calculator. Users who compare will see it; the documentation explains
  it. None of these vectors gets another level, because no difference crosses
  a threshold of the severity scale.
- We depend on the crate's maintenance and on its following new CVSS versions
  and errata. Its license is already allowed, and it adds no other
  dependencies.
- The Threat and Environmental metrics can be added later without another
  scoring implementation, since the crate already computes them.
