# 29. Derived profiles and the generic rule set

Date: 2026-12-21

## Status

Proposed

## Context

[ADR-0013](0013-profiles-on-a-standard-agnostic-core.md) says that a profile can
be derived from another by extending or overriding parts of it, but the library
only had a method that adds rules. Replacing or removing a rule meant copying
the rule list by hand, and a duplicate ID showed up late as a problem in the
core. The `generic` profile had three rules whose IDs were chosen for the M0
example (`STRIDE.T.flow-tampering`) and don't follow one scheme, while SR-GEN-05
asks for STRIDE per element. Users also need to know what they can rely on when
they pin a version: the threat IDs of their assessments are the IDs of these
rules.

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
  `<category>_<element_type>`. The three older rules are renamed before 1.0.
- **Stability from 1.0.** The ID, target type and category of a rule of
  `generic` never change, and no rule is removed before 2.0. A minor version
  may add rules and change conditions, titles and descriptions, and lists
  them in the changelog. A patch version changes none. A user who needs a
  fixed behavior replaces the rule in a derived profile.
- **The built-in profiles set `untreated-risk-above` to `warn`**, threshold
  `RiskLevel.HIGH`.

## Consequences

- Overriding is one call, and mistakes surface when the profile is made, not
  when the model is analyzed.
- A model that adopts `generic` gets many threats from the reminders, e.g. six
  per process. They are the checklist of STRIDE per element and are triaged
  or removed, which the user decides.
- A new minor version of the library can add threats to an existing model.
  The changelog says so, and a replaced rule or a derived profile pins the
  behavior.
- Assessment entries that use the old IDs become orphans after the rename
  (there are no released users of them yet, 0.1.0-rc.1 aside).
- The stability policy for the whole API is decided in work package 9 and may
  restate this one.
- Profiles that add properties to the built-in element types (for example
  `authenticated` on a process) are not part of v1, which keeps the schemas of
  the built-in types and the goldens as they are.
