# 9. Separate model and assessment layers

Date: 2026-12-15

## Status

Accepted

## Context

The model describes the system. The assessment captures judgements about its
threats: triage, ratings, treatments. They change at different rates and may be
maintained by different people. Users still want to write both in Python, often
in the same project or even the same file.

## Decision

We will keep the assessment as a separate `Assessment` object, written in Python
and keyed by threat ID, which is passed to the analysis together with the model.
Model elements never contain assessment data. The library doesn't prescribe
where users put the assessment code.

## Consequences

- Models can be reused or analyzed without an assessment, e.g. to see the
  generated threats.
- Assessment entries can be checked against the current threats, e.g. to find
  orphaned entries.
- Users can keep model and assessment in one file or split them freely.
- Threats are referenced by ID strings (checked by lints) or by rule and
  element objects (checked by type checkers).
