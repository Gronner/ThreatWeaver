# 7. Canonical, human-readable threat IDs

Date: 2026-12-15

## Status

Accepted

## Context

Generated threats need IDs that assessments and external documents can rely on.
The IDs should be generated automatically but remain human-readable. A lock file
mapping threats to short numbers (e.g. `TM-0042`) would give shorter IDs, but it
adds persistent state that has to be maintained next to the model.

Rules evolve. If a threat ID depended on a rule's content, every rule revision
would invalidate all references to its threats.

## Decision

We will derive threat IDs deterministically as
`<rule-id>@<full-element-id>` (e.g. `STRIDE.T.flow-tampering@ota-eu/f-sign`).
Manual threats use their user-provided ID in the same format
(`<threat-id>@<full-element-id>`). The ID depends only on the rule (or manual
threat) ID and the element ID, not on the rule's content. A manual threat has
one target element. The front end puts the component path of that element in
front of the user's ID, as for elements (`ota-eu/supply-chain@ota-eu/api`), and
the full ID is unique among manual threats and rules.

No lock file is used. Short IDs backed by a lock file are on the roadmap.

## Consequences

- IDs are readable, deterministic and need no stored state.
- References survive rule revisions. A revised rule doesn't trigger a review
  of existing assessment entries.
- IDs can get long, especially with nested component namespaces.
- The ID depends on rule and element IDs, so renaming either one changes the
  threat ID.
