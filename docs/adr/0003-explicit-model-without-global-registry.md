# 3. Explicit model without a global registry

Date: 2026-12-15

## Status

Accepted

## Context

pytm registers every element in a global threat model object when the element is
created. This makes elements hard to reuse across models, makes it hard to use
functions or modules to build parts of a model, and creates hidden global state.

## Decision

We will make model elements plain values that know nothing of any model. A
`Model` is constructed explicitly from the flows and elements passed to it.
Collection follows structural references, such as flow endpoints, component
members, assets and controls. A reference in a property value doesn't bring
its target into the model. Trust boundaries, otherwise unreachable elements,
assumptions and manual threats are passed explicitly. A boundary lists its
children (ADR-0018), which are collected with it. There is no global or
implicit registration.

## Consequences

- Elements, groups of elements and components can be built by ordinary Python
  functions, imported from modules and reused across models.
- Several models can exist in one interpreter without interfering.
- Tests can build small models in isolation.
- Elements and boundaries outside the collected structure aren't part of the
  model. The `disconnected-element` lint can only check elements in the model.
