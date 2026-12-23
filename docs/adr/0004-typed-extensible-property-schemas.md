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
  expression. Typing overloads make both visible to static type checkers. A
  field is annotated with its descriptor type, e.g. `Prop[bool]`.
- Element types are generic over their property schema
  (e.g. `KeyStore(DataStore[KeyStoreProps])`).
- Users extend schemas by subclassing them, including multiple inheritance.
- Schemas support defaults and required fields. A field without a value and
  without a default is *unset* (see ADR-0005). They are lowered to Rust
  schemas with stable, fully qualified IDs and validated by the core.

pyright in strict mode is the type checker we test with. mypy and pyrefly are
best effort and don't run in CI. A prototype of the generic rating classes
(ADR-0024) passes all three with the same errors. But mypy (2.5.0, strict)
reports eight errors in the package itself and treats the code after
`if FlowProps.encrypted:` as unreachable, so its users miss the mistakes there.
A second checker in CI would also need a second ignore comment on every line of
the typing tests that shows a misuse. A later switch to pyrefly is on the
[roadmap](../roadmap.md).

## Consequences

- Type checkers and IDEs catch unknown properties and wrong value types before
  the model runs.
- Rules refer to properties through the same typed fields, so renaming a
  property is a checked refactoring.
- Specialized element types are cheap to define and can be shared in profiles.
- The descriptor and generics typing must work with common type checkers. It is
  only tested with pyright, so users of another checker may miss mistakes.
- Expressions are `Expr[T]`. They don't record which schema they belong to, so
  a property of the wrong element type in a rule is caught when the rule is
  lowered (ADR-0023) and not by the type checker. Recording the schema in the
  type (`Expr[T, Schema]`) works with pyright, but it adds a second type
  parameter to every expression type and appears in every annotation and error
  message. We decided against it to keep rules and helper functions easy to
  write.
- `==` and `!=` on expressions aren't type-checked, `.is_()` is. Users will
  write `==`, so we keep it as the natural spelling and accept the missing check
  as a trade-off of ergonomics over correctness.
- Element types with a default schema (`Flow` for `Flow[FlowProps]`) need
  type variable defaults, which come from `typing_extensions` on Python 3.12.
- The set of supported value types is limited to what the core can represent.
