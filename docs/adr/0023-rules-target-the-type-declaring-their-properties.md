# 23. Rules target the type declaring their properties

Date: 2026-12-15

## Status

Accepted

## Context

Users extend property schemas and define specialized element types (e.g.
`KeyStore` derived from `DataStore`). A rule might target a parent type but use
a property that only some subtypes have. Treating a missing property as "no
match" would hide mistakes such as typos or rules aimed at the wrong type, and
would make rule behavior depend on which subtypes happen to be in a model.

## Decision

We will require rules to target the element type that declares every property
their condition uses, i.e. the specialized subtype rather than a parent type.
If a condition refers to a property that isn't part of the target type's schema,
lowering fails with a validation error.

Consequently, an extended property schema is always bound to a specialized
element type that declares it (e.g. `class MyFlow(Flow[MyFlowProps])`). Built-in
element types can't carry extended schemas.

## Consequences

- Rules are checked strictly. Every matched element's schema declares every
  property its condition uses. The value may still be unset (ADR-0005).
- Type checkers can also catch many such mistakes when rules are written,
  because the target type and the property schema are both typed.
- Rules on a parent type still match all its subtypes as long as they only use
  the parent's properties.
- Adding custom properties requires defining a specialized element type, which
  is slightly more effort than attaching an extended schema to a built-in type.
