# 11. Treatment decisions and documented eliminations

Date: 2026-12-15

## Status

Accepted

## Context

Users need to record how each threat is handled and what risk remains.
Eliminating a threat usually means changing the model (e.g. removing an
interface). After that change, the threat is no longer generated, but the
decision and its rationale should stay documented and traceable.

## Decision

We will support four treatments, each with a rationale:

- `Accept`: the risk is retained; residual risk equals the original rating.
- `Mitigate`: controls reduce the risk; references controls; residual risk is
  required.
- `Transfer`: the risk is moved to or shared with another party; residual risk
  is optional.
- `Eliminate`: the cause is removed, usually by a model change; records a change
  reference (e.g. ADR, commit, ticket); residual risk is optional and defaults
  to the lowest risk level of the scheme, without factors (ADR-0012).

`Accept` takes no residual risk of its own: nothing is done about the risk, so
the residual risk is the original rating. It needs a rating, because only a
rated risk can be accepted. `Mitigate` and `Transfer` need a rating, because
their residual risk is a modification of it (ADR-0012). `Eliminate` doesn't
need one, because a threat may be eliminated before anyone rated it. Without a
rating, it can't state a residual risk.

An assessment entry whose threat is no longer generated is normally reported as
orphaned. If it's an `Eliminate` entry, it's valid instead: the threat gets the
status *eliminated* and is listed in the report's section on eliminated threats.
If an `Eliminate` entry's threat is still generated, the lint
`eliminated-threat-still-present` reports it. Additionally, triage can close a
threat as *not applicable* or as a *duplicate* of another threat, which it
references, with a justification.

## Consequences

- Eliminations remain documented after the model change, and an elimination
  that the model doesn't reflect yet is detected.
- Eliminated threats live on as assessment entries. Their full original text is
  not regenerated, so the report shows what the entry recorded (ID, rationale,
  change reference).
- Treatment semantics are explicit and can be mapped to standards (e.g.
  ISO/SAE 21434: avoid, reduce, share, retain).
