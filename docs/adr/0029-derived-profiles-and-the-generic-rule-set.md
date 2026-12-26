# 29. Derived profiles and the generic rule set

Date: 2026-12-21

## Status

Accepted

## Context

[ADR-0013](0013-profiles-on-a-standard-agnostic-core.md) says that a profile can
be derived from another by extending or overriding parts of it. A method that
only adds rules isn't enough: to replace or remove a rule, users would copy the
rule list by hand, and a duplicate ID would show up late as a problem in the
core. SR-GEN-05 asks for a default rule set, for example STRIDE per element. Its
rule IDs are part of the threat IDs in every assessment, so they need a scheme,
and users need to know what they can rely on when they update the library.

## Decision

- **`Profile.derive`** takes `add`, `replace`, `remove`, `rating_scheme`,
  `lints` and `template`. It returns a new profile and raises one `ModelError`
  with all problems (an unknown ID to replace or remove, an ID that exists to
  add, an ID named twice). It is the only way to derive, also for adding
  rules only (`derive(add=...)`). A derived profile is a profile, so the IR
  doesn't change. Replacing keeps the rule's ID and its place; assessment
  entries refer to the ID.
- **The rule set of `generic` is STRIDE per element**, 15 rules, after
  Shostack's chart. Rules without a condition are reminders, one threat per
  element of their type. Conditions use the assets an element carries or
  holds and the properties flows already have, so no property schema changes.
- **Rule IDs are `STRIDE.<letter>.<element-type>`** and the Python names
  `<category>_<element_type>` (`STRIDE.T.flow` is `tampering_flow`). These are
  the 15 IDs:

  | Element type | Rule IDs |
  |--------------|----------|
  | External entity | `STRIDE.S.external-entity`, `STRIDE.R.external-entity` |
  | Process | `STRIDE.S.process`, `STRIDE.T.process`, `STRIDE.R.process`, `STRIDE.I.process`, `STRIDE.D.process`, `STRIDE.E.process` |
  | Data store | `STRIDE.T.data-store`, `STRIDE.R.data-store`, `STRIDE.I.data-store`, `STRIDE.D.data-store` |
  | Data flow | `STRIDE.T.flow`, `STRIDE.I.flow`, `STRIDE.D.flow` |

- **Stability from 1.0.** The ID, target type and category of a rule of
  `generic` never change, and no rule is added or removed before 2.0. A minor
  version may change conditions, titles and descriptions, and lists them in the
  changelog. A patch version changes none. A user who needs a fixed behavior
  replaces the rule in a derived profile.
- **Users can extend STRIDE.** They can add rules with IDs that start with
  `STRIDE.` to a derived profile, and manual threats with such IDs. A new
  built-in rule in `generic` could have the same ID as one of theirs, and their
  model would no longer be valid. So the library extends STRIDE in new profiles,
  which a model has to choose.
- **The built-in profiles set `untreated-risk-above` to `warn`**, threshold
  `RiskLevel.HIGH`.

## Consequences

- Overriding is one call, and mistakes surface when the profile is made, not
  when the model is analyzed.
- A model that adopts `generic` gets many threats from the reminders, e.g. six
  per process. They are the checklist of STRIDE per element and are triaged
  or removed, which the user decides.
- A new minor version can add or remove threats or change whether they
  are undecided. An assessment entry can become an orphan. The changelog
  names the affected rules and describes the change. To keep a rule's
  behavior, replace it with a rule of your own. To keep the whole rule
  set unchanged, pin the package version.
- The stability policy for the whole API
  ([ADR-0033](0033-stability-policy-from-1-0-on.md)) builds on this one.
- The built-in element types get no new properties in v1. Properties such as
  `authenticated` on a process or `stores_logs` on a data store could turn
  reminders into conditions. They would change the built-in schemas, so they
  need a major version (ADR-0033).
