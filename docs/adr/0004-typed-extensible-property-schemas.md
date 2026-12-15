# 4. Typed, user-extensible property schemas

Date: 2026-12-15

## Status

Accepted

## Context

In pytm, properties are untyped attributes. Misspelled or wrongly typed
properties go unnoticed, which makes it hard to ensure people use the right
ones. Users still need to add their own properties, and specialized element
types (e.g. a key store) should come with predefined properties.

Since rules are evaluated in Rust (ADR-0002, ADR-0005), the core needs a
schema to validate and interpret property values.

## Decision

We will declare property schemas as Python classes with typed field descriptors:

- On an instance, a field is a plain value. On the class, it's a typed rule
  expression. Typing overloads make both visible to static type checkers.
- Element types are generic over their property schema
  (e.g. `KeyStore(DataStore[KeyStoreProps])`).
- Users extend schemas by subclassing them, including multiple inheritance.
- Schemas support defaults and required fields. A field without a value and
  without a default is *unset* (see ADR-0005). They are lowered to Rust
  schemas with stable, fully qualified IDs and validated by the core.

## Consequences

- Type checkers and IDEs catch unknown properties and wrong value types before
  the model runs.
- Rules refer to properties through the same typed fields, so renaming a
  property is a checked refactoring.
- Specialized element types are cheap to define and can be shared in profiles.
- The descriptor and generics typing must work with common type checkers
  (pyright, mypy). This is a risk to prototype early.
- The set of supported value types is limited to what the core can represent.
