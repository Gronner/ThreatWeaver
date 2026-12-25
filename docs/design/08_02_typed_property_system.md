# 8.2 Typed Property System

Property schemas are Python classes. Their fields are typed descriptors that
behave differently depending on how they're accessed
([ADR-0004](../adr/0004-typed-extensible-property-schemas.md)):

- on an **instance**, a field is the plain value (`props.encrypted -> bool`);
- on the **class**, a field is a typed rule expression
  (`FlowProps.encrypted -> Expr[bool]`).

Typing overloads on the descriptor's `__get__` make both cases visible to static
type checkers.

```python
class KeyStoreProps(DataStoreProps):
    hsm_backed: Prop[bool] = prop(default=False)
    key_types: Prop[list[KeyType]] = prop(required=True)

class KeyStore(DataStore[KeyStoreProps]):
    """A data store holding cryptographic keys."""
```

- Fields are annotated with `Prop[T]`, not with `T`. A field declared as `bool`
  would be a `bool` for the type checker on the class too, and the class-level
  expression would be lost. The schema base class makes the constructor
  keyword-only and takes its parameter types from the descriptors
  (`dataclass_transform`), so `KeyStoreProps(hsm_backed="yes")` is a type error.
  All parameters are optional, because a missing required property is a lint
  finding, not a construction error.
- A misspelled property is a type error, both in the constructor and in an
  assignment. Without a type checker (or through `setattr` or `**values`), it
  raises nothing when it is set. Lowering reports it with the element or asset
  that has it and the nearest declared property: `'f-order': FlowProps has no
  property 'encryptd' (did you mean 'encrypted'?)`. The property it was meant to
  be stays unset. Lowering compares the public attributes of the object with
  its declared fields, so attributes that aren't properties are problems.
  Private attributes (`_name`) and a `cached_property` of a subclass are fine,
  but not as arguments of the constructor. A schema object that belongs to no
  element isn't checked, and one that two elements share is reported for both.
- A declaration that would have no effect is a problem of the schema class, also
  if no object uses it: a property that nothing annotates as `Prop[T]`, a field
  annotated with something else (`secure: bool = True`) or without `prop()`, and
  an attribute, method or mixin that hides an inherited property. `on = False`
  over `on: Prop[bool]` would change what the object says, but not what the
  rules see. To change the default, a subclass declares the property again with
  `prop(default=...)`. It may leave out the annotation then, since the one of
  the base class still holds.
- A property has the same type in all classes of a schema. A subclass that
  declares it with another type is a problem, also with a narrower one, and so
  are two base classes that disagree. A rule on the base class would read a
  value of a type it wasn't checked for.
- Two names for one property (`blocked = flagged`, also for a property of a base
  class) are a problem that names both. There would be one value for both, and
  the order of the arguments would decide which.
- An asset can't have a property named `component`. That attribute holds the
  component that owns the asset, and its ID needs it. The class definition
  raises a `TypeError`, since lowering couldn't name the asset correctly.
- Besides properties, a schema class may hold private names, methods, properties
  of Python and other descriptors, nested classes, and constants. A constant is
  annotated `ClassVar` or `Final`, or not at all. Its type must exist at run
  time, not only under `TYPE_CHECKING`, since the annotations of a class are
  resolved together with those of its properties.
- Reading an unset property on an instance raises `AttributeError`. A schema
  instance tells with `is_set(name)` whether a property has a value or a
  default.
- A default that is a list, dict, set or tuple is copied per instance on first
  read, with the ones inside of it, so changing it on one instance doesn't
  change the others. Model objects in it, such as assets, aren't copied. A
  property declared outside a schema or asset class raises a `TypeError`.
- Element types are generic over their schema, with the built-in schema as the
  default type argument (`Flow` means `Flow[FlowProps]`). The defaults (PEP 696)
  come from `typing_extensions`, which makes it a runtime dependency of the
  Python package ([ADR-0015](../adr/0015-python-3-12-and-abi3-wheels.md)).
- An element type may have type parameters of its own
  (`class Worker[P: AuditProps, Job](Process[P])`). Its schema is the argument
  that reaches `Element`, so `class MailWorker(Worker[MailProps, str])` has
  `MailProps`. A parameter without an argument counts as its default, else as
  its bound. Only a named subclass binds a schema: `Worker[MailProps, str](...)`
  creates a plain `Worker`, which has `AuditProps`, although type checkers
  accept `MailProps` there.

- Built-in element types come with built-in schemas (e.g. `FlowProps` with
  `protocol`, `encrypted`, `authenticated`).
- Users extend schemas by subclassing them, including multiple inheritance to
  combine schemas. An extended schema is always bound to a specialized element
  type that declares it (e.g. `class MyFlow(Flow[MyFlowProps])`). A built-in
  element type can't carry an extended schema, because no rule could target
  its additional properties (see 8.4).
- Supported value types: `bool`, `int`, `float`, `str`, enums, lists and
  optionals of these, and references to model elements. More types can be added
  when needed.
- At lowering, each schema becomes a Rust schema (fields, types, enum variants,
  defaults, required flags) with a stable, fully qualified schema ID.
- The core validates all values. A missing required property is reported by
  the lint `missing-required-property` (default level `deny`), so incomplete
  models can still be analyzed while being drafted.
- A property without a value and without a default is *unset*. A rule
  condition that uses it is *unknown* (three-valued logic), and a rule produces
  a threat unless its condition is false. A missing value doesn't hide a threat,
  and rules that don't use the property are unaffected. An optional bool that is
  `None` has a value, but as a condition it is unknown, too. Conditions can test
  explicitly whether a property is set
  ([ADR-0005](../adr/0005-declarative-rules-without-python-callables.md)).
