# 22. Verification of treatments

Date: 2026-12-15

## Status

Accepted

## Context

A treatment records a decision, e.g. to mitigate a threat with a control. That
doesn't mean the control is implemented yet. Users need to track which
treatments are actually implemented, both for project tracking and for audits,
and the report's status overview should show it.

## Decision

We will add a *verified* state after *treated*. A treatment is verified with
`.verify(Verification(evidence=[...], date=..., by=...))`, which records evidence
references (e.g. tests, reviews, audits) and optionally a date and who verified
it.

- `Mitigate`, `Transfer` and `Eliminate` can be verified. `Accept` has nothing
  to implement and is final once recorded.
- The derived status becomes: identified → triaged / rated → treated →
  verified (plus *eliminated* for eliminations whose threat is gone).
- A lint `unverified-treatment` (default `allow`) reports treatments that
  aren't verified yet, so projects can enforce verification, e.g. before a
  release.
- The report's status overview distinguishes treated from verified threats.

## Consequences

- Implementation progress is visible in the analysis and the report.
- Verification is recorded in the assessment, next to the treatment it
  confirms, and reviewed in version control like everything else.
- Verification is a manual statement backed by references. ThreatWeaver doesn't
  check the evidence itself.
