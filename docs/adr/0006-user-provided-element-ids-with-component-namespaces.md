# 6. User-provided element IDs with component namespaces

Date: 2026-12-15

## Status

Accepted

## Context

Threats, assessments and external documents must reference elements by IDs that
stay stable when the model is regenerated. IDs derived from names or creation
order change too easily. Components (reusable groups of elements) may be
instantiated several times in one model, which would make their inner element
IDs collide.

## Decision

We will require a unique, user-provided ID for every element (character set
`[a-z0-9][a-z0-9-]*`). Elements inside a component instance get a full ID
prefixed with the IDs of the enclosing component instances, joined by `/`
(e.g. `ota-eu/api`). Duplicate full IDs on different objects are a validation
error. Reusing the same object in several places is allowed.

This decision may be revisited in the future (e.g. automatic IDs).

## Consequences

- IDs are predictable, readable and stable as long as the user keeps them.
- Components can be instantiated several times without ID collisions.
- Users have to come up with IDs, which adds some modeling effort.
- Renaming an ID orphans its threats' assessment entries. The `orphaned-assessment`
  lint reports this, but re-keying is manual.
