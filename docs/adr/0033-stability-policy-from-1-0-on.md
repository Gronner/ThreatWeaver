# 33. Stability policy from 1.0 on

Date: 2026-12-26

## Status

Accepted

## Context

From 1.0 on, users rely on what an update of the library keeps. Their models and
assessments are Python code, so a removed name breaks them. A changed rule or
check doesn't break the code, but it changes the threats they have assessed.

Python doesn't enforce what is public. Many modules have helpers without an
underscore that only the library itself uses, such as
`threatweaver.model.element_schema`. The library also has interfaces outside of
Python: the report data and the default template package
([ADR-0030](0030-report-templates-from-facts-and-blocks.md)), the IDs of rules
and lints, and the pickled form of its objects.

One maintainer releases the library, from `main` only
([ADR-0027](0027-releases-on-pypi-with-trusted-publishing.md)).

## Decision

We will follow [Semantic Versioning](https://semver.org) for the public
interface. [Chapter 8.14](../design/08_14_stability.md) says what belongs to it
and which version may change what. It can be amended when the library grows. A
change that takes back a promise needs a new ADR and a major version.

- **A Python name is public if it is in the `__all__` of a module and no part of
  the module's path starts with an underscore.** It is public under every path
  that exports it, e.g. as `threatweaver.Flow` and `threatweaver.model.Flow`.
  Only the library creates the objects of a result, so they can get new fields.
- **What users extend grows only in a major version.** They derive their own
  classes from the element types, `Asset`, the property schemas and the classes
  for ratings and scales. A new property or attribute there can collide with one
  of theirs.
- **A pickled object isn't guaranteed to work with another version** than the
  one that wrote it.
- **Only the newest version gets fixes, and only from `main`.** There are no
  maintenance branches. If `main` already has a new feature, a breaking change
  or a candidate, a fix comes with the next version from `main`, which can be a
  minor or a major one.
- **A minor version may drop a Python or operating system version** that no
  longer gets security updates
  ([ADR-0015](0015-python-3-12-and-abi3-wheels.md),
  [ADR-0025](0025-wheel-platform-matrix.md)).
- **A minor version may add lints at `allow` or `warn`** if they need no
  configuration. One at `deny` needs a major version, since `analyze` raises for
  its findings.

[ADR-0029](0029-derived-profiles-and-the-generic-rule-set.md) stays the policy
for the rules of `generic`, and ADR-0030 the one for the template package.

## Alternatives considered

- **Every name without an underscore is public.** It needs no work, but it
  freezes helpers that nobody outside should use.
- **Only the names of `threatweaver`, `threatweaver.rating` and
  `threatweaver.profiles` are public.** Classes could then move between modules.
  But imports such as `from threatweaver.model import Element` look right and
  work, so users would write them anyway.
- **Pickles work within a major version.** Every private attribute would become
  a part of a format, with code to read the old ones. A model is Python code and
  can be built again.
- **Maintenance branches for fixes.** Users would get a fix without new features
  or changed rules. It needs a second release process, and every fix is made
  twice. It can still be added, since nothing here rules it out.
- **Only fixes on `main` between a candidate and its final version.** The wait
  for a fix would be shorter, but work on features would stop meanwhile.

## Consequences

- Users can tell from `__all__` and the API reference what they can rely on.
  Type checkers don't warn about all internal names.
- A public module can't be renamed or removed before 2.0.
- A user who needs a fix may have to take a minor version, whose rules can add
  or remove threats (ADR-0029), or a major one, which can break their code. The
  changelog lists these changes.
- A pickle of a model or a threat may not work after an update.
- A new property of `FlowProps` or a new attribute of `Flow` or `Asset` has to
  wait for 2.0, even if it is useful. Until then, users add it in a subclass,
  and their feedback shows which ones the library needs.
