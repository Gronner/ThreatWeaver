# 21. Configurable lints

Date: 2026-12-15

## Status

Accepted

## Context

Beyond hard validation errors, many issues depend on the project and its phase:
unassessed threats are expected while drafting but unacceptable before a
release, and disconnected elements may be intentional. Users want to choose what
is checked and how strictly, and to fail CI on selected issues.

## Decision

We will implement checks as lints with stable IDs (e.g. `unassessed-threat`,
`orphaned-assessment`, `missing-required-property`) and the
levels `allow`, `warn` and `deny`, similar to Rust's Clippy. Profiles provide
default levels, and users override them in Python per model or per analysis.
`deny` findings make `analyze` raise `LintError` by default. The exception's
`findings` contains all `deny` findings. Its `analysis.lints` includes warnings
as well. Missing required properties are a lint rather than a hard error, so
incomplete models can still be analyzed. For rules, such a property is unset
(ADR-0005).

## Consequences

- Strictness can grow with the project's maturity.
- CI gating comes from configuration, not separate tooling.
- Lint IDs become a public interface and must stay stable.
