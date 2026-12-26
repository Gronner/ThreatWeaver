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

Controls and assets get the same prefix, but only from the component that
owns them (`Component(controls=..., assets=...)`), not from the elements that
use them. Otherwise an ID would change when another element starts to use the
object. A control or asset without an owner keeps its local ID, which must be
unique in the model.

This decision may be revisited in the future (e.g. automatic IDs).

## Consequences

- IDs are predictable, readable and stable as long as the user keeps them.
- Components can be instantiated several times without ID collisions, also if
  they create their own controls and assets.
- A component function has to pass the controls and assets it creates to the
  component to get them namespaced.
- Users have to come up with IDs, which adds some modeling effort.
- Object references in an assessment follow ID changes. Users must update
  string IDs themselves. If the old ID no longer matches a threat, the
  `orphaned-assessment` lint reports the entry unless its treatment is
  `Eliminate`. Such entries record eliminated threats instead.
