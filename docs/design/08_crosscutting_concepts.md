# 8. Cross-cutting Concepts

<!-- arc42: Overall regulations and solution ideas that are relevant in multiple parts of the system. -->

> The code snippets in this chapter sketch the intended API. They show concepts,
> not final signatures.

## 8.1 Domain Model

```text
Model ──┬── Element (a DFD element; has id, name, description, props, controls, assets)
        │     ├── ExternalEntity
        │     ├── Process
        │     ├── DataStore ── (user specializations, e.g. KeyStore)
        │     └── Flow (source → destination, data: [Asset], pair: Flow?)
        ├── Boundary (nested; lists its child elements and boundaries)
        ├── Component (namespaced, reusable group of elements, flows,
        │              controls and assets)
        ├── Asset ── (user specializations, e.g. SafetyAsset)
        ├── Control (kinds: [ControlKind])
        ├── Assumption
        └── Threat (manual threats)
```

- **Model elements** are all items of the threat model that have an element ID:
  DFD elements, boundaries, assets, controls and assumptions. Only some of them
  appear in the data flow diagram.
- **DFD elements** are the visual nodes and edges of the data flow diagram
  (the `Element` base class). Every DFD element type carries a *type chain*
  (e.g. `Element → DataStore → KeyStore`), and rules match on any type in that
  chain.
- **Flows** are one-way. A flow may reference its counterpart as a
  request/response pair. Each flow keeps its own ID and its own threats; the pair
  link is used to present them together in the report, and rules can navigate
  from a flow to its counterpart with `Flow.pair.where(...)` (8.4). The helper
  `request_response(...)` creates both flows
  ([ADR-0019](../adr/0019-one-way-flows-with-request-response-pairing.md)).
- **Boundaries** are nested containers that list their children (DFD elements
  and other boundaries). Every DFD element belongs to at most one innermost
  boundary. Component instances don't imply boundaries. The core derives from
  the boundary tree whether a flow crosses a boundary, which rules read as
  `crosses_boundary` ([ADR-0018](../adr/0018-nested-trust-boundaries.md)). It
  doesn't derive which boundaries a flow crosses, so a rule can't ask for a
  specific one.
- **Assets** are the things worth protecting: data, user safety, firmware IP,
  reputation. There is one class, `Asset`, with the optional properties
  `confidentiality`, `integrity` and `availability`, each a `Level`. Profiles
  and users specialize it with typed properties, like any property schema
  (8.2), e.g. a `SafetyAsset` with a severity scale.
  There is no separate type for data. A flow *carries* assets and a data store
  *stores* them (`data=[...]`). Any element may also name the assets it
  *affects* without carrying or storing them (`assets=[...]`). That is how
  assets outside the diagram, such as user safety on an actuator command, enter
  the analysis. Carried, stored and named assets together are the *affected
  assets* of the element's threats
  ([ADR-0017](../adr/0017-assets-as-separate-model-elements.md)).
  `Model(assets=[...])` adds assets that no element names, e.g. to relate an
  assumption to them. `Component(assets=[...])` makes a component own them
  (8.3).
- **Controls** are security measures attached to elements. They describe what
  exists, or what is planned as part of a mitigation (8.5). They never suppress
  threats ([ADR-0010](../adr/0010-controls-do-not-suppress-threats.md)). A
  control has an ID, a name and a description, and optionally `kinds` and
  `evidence`: `Control("order-signing", "Signed orders",
  kinds=[ControlKind.INTEGRITY], evidence=["DOC-17"])`. It is attached with
  `controls=[...]` on the element. A kind says which security property the
  control provides. It is coarse on purpose (8.4, "Control kinds"), and a
  control without kinds is still attached and shown. A control is always
  attached to at least one element. `evidence` are plain
  strings (documents, tickets, test reports) in the user's order. Treatments
  reference controls (8.5). `Component(controls=[...])` makes a component own
  controls, so that a component function that creates its own controls can be
  instantiated several times (8.3).
- **Assumptions** are premises the model relies on. They have a status
  (*unvalidated*, *validated*, *invalid*), related elements and optional
  evidence references:
  `Assumption("vpn-only", "Backend only reachable through the VPN",
  status=AssumptionStatus.VALIDATED, relates_to=[backend],
  evidence=["NET-12"])`. The status defaults to *unvalidated*. It is a
  statement about the system, not a decision about a threat, so it belongs to
  the model and changes with it
  ([ADR-0009](../adr/0009-separate-model-and-assessment-layers.md)).
  `relates_to` takes the model elements the assumption is about: DFD elements
  and flows, components, trust boundaries, assets and controls. They must
  be part of the model, and relating to them doesn't add them to it.
  `evidence` are plain strings (documents, tickets, decision records) in the
  user's order. Treatments reference the assumptions they rely on (8.5).
- **Manual threats** are threats the user identifies by hand, for what no
  rule can express (ADR-0005). `ManualThreat("supply-chain", "Compromised
  dependency", element=api, category=Stride.TAMPERING,
  references=["CAPEC-538"])` has a user-provided ID, a title, exactly one
  target element (which may be a flow), and optionally a description, a
  category and references. Several manual threats may target the same
  element. Title and description are plain text: they are shown as written
  and are not templates. Like any threat, a manual threat is assessed through
  its threat ID (8.5), and it is never *undecided*.

### Building a model

Elements are plain values. A `Model` is built from the flows and elements
passed to it. Everything reachable from those (flow endpoints, carried and
named assets, controls, the complete component an element belongs to) is
collected automatically. Boundaries, elements and
components that no flow reaches, assets that no element names, assumptions and
manual threats are passed explicitly. A boundary brings its
children along. Assumptions and manual threats are only collected from
`Model(assumptions=...)` and `Model(threats=...)`: neither a component nor a
treatment that references one adds it. A component function that needs an
assumption or a manual threat returns it next to the component, or takes it as
an argument. A manual threat names its element by object, also one inside a
component (the full ID, `ota-eu/api`, comes from the component path), and the
element must be part of the model. The ID of a manual threat gets the same
component path (8.3), so a component function used twice, as
`ota_backend("ota-eu")` and `ota_backend("ota-us")`, may return a manual
threat with the same local ID both times. There is no global
registry ([ADR-0003](../adr/0003-explicit-model-without-global-registry.md)).

```python
model = Model(
    "shop", "Web shop",
    profile=simple.profile,        # STRIDE rules, simple rating scheme (8.7)
    flows=[login, store_order],
    elements=[audit_log],          # not reached by any flow
    components=[monitoring],       # not reached by any flow
    assets=[user_safety],          # named by no element
    boundaries=[internet, cloud],  # list their children
    assumptions=[asm_vpn_only],
    threats=[supply_chain],        # manual threats
)
```

### Components

A component is a namespaced group of elements and flows, usually returned by an
ordinary Python function. Ports expose selected inner elements so outer flows
can connect to them.

```python
def ota_backend(id: str) -> Component:
    api = Process("api", "OTA API")
    keys = KeyStore("keys", "Signing keys",
                    props=KeyStoreProps(hsm_backed=True, key_types=[KeyType.ECDSA_P256]))
    image = Asset("image", "Firmware image")
    signing = Control("signing", "Image signing", kinds=[ControlKind.INTEGRITY])
    sign = Flow("f-sign", "Sign image", api, keys, data=[image], controls=[signing])
    return Component(id, "OTA backend",
                     flows=[sign],
                     controls=[signing], assets=[image],
                     ports={"api": api})

eu = ota_backend("ota-eu")
us = ota_backend("ota-us")
cloud = Boundary("cloud", "Cloud", children=[eu, us])  # puts their elements into the boundary
Flow("f-fetch-eu", "Fetch update", vehicle, eu.port("api"))
```

Element IDs inside a component are prefixed with the component instance ID
(`ota-eu/api`, `ota-us/api`), and so are the IDs of the controls and assets it
owns (`ota-eu/signing`, `ota-eu/image`). Components can be nested.

- The elements of a component are the ones passed as `elements`, the flows
  passed as `flows`, and the endpoints of those flows, unless an endpoint
  already belongs to another component. An element belongs to one component.
- Elements inside a component are only reachable from outside through its
  ports. A flow outside that connects to an inner element that isn't exposed is
  a validation error. A nested component's port must be exposed again by the
  enclosing component.
- Flows between an inner and an outer element are created outside the component,
  through ports.
- A component owns the controls and assets passed as `controls` and `assets`.
  Ownership is explicit: using a control or asset in an element of the component
  doesn't make it the component's. An object belongs to one component (a second
  owner is an error, as for elements), and it may be used by elements anywhere,
  also outside the component, but the component itself must be part of the
  model: an owned control or asset reached from an element of the model or
  passed in `Model(assets=)` while its component isn't is a problem (`control
  'lock-auth' belongs to component 'locker-paris', which isn't part of the
  model`), and doesn't add the component with its elements, flows and threats
  silently. An owned control that no element of the model has is a problem too,
  since a control is attached to elements (`control 'lock-auth' of component
  'locker-paris' is not attached to any element of the model`). An owned asset
  that no element names is fine. That is why there is a `Model(assets=)` and no
  `Model(controls=)`. Objects without an owner keep their local ID and must be
  unique in the whole model.

### Assets

`Asset(id, name, *, confidentiality=None, integrity=None, availability=None,
description="")` is a plain class. The three levels say how much the security
property matters for the asset. They are optional, and an unset one is unknown
in rules (ADR-0005). The `generic` profile's rules read `confidentiality` for
now. A subclass adds typed properties, as a property schema does (8.2), and
rules read them with `of_type` (8.4):

```python
class Severity(Enum):
    NEGLIGIBLE = 1
    MODERATE = 2
    MAJOR = 3
    SEVERE = 4

class SafetyAsset(Asset):
    severity: Prop[Severity] = prop(required=True)

user_safety = SafetyAsset("user-safety", "Safety of the driver",
                          severity=Severity.SEVERE)
brake = Flow("f-brake", "Brake command", ecu, actuator,
             data=[command], assets=[user_safety])
```

`command` is carried by the flow. `user_safety` is only affected by it. Both
are affected assets of every threat on `f-brake`. The standards define their
own scales and impact categories, so the profiles for ISO/SAE 21434 and
IEC 62443 ship their own subclasses. The core ships none.

A property the class doesn't have (`Asset("a", "A", colour=...)`) is a problem
that names the asset, as for a property schema (8.2). The typing base class of
`Asset` is not part of the IR; the schema of an asset has the asset classes
in its `mro`, ending in `Asset`.

### Request/response pairs

`request_response` creates both flows of an interaction and pairs them:

```python
request, response = request_response(
    "order", "Order", customer, api,
    data=[order], response_data=[confirmation],
    props=FlowProps(protocol="https"),
)
```

The request runs from `customer` to `api` and has the ID `order-request` and the
name "Order (request)". The response runs the other way, from `api` to
`customer`, with the ID `order-response` and the name "Order (response)". The
parameters are `data`, `response_data`, `props`, `response_props`, `assets`,
`response_assets`, `controls`, `response_controls` and `description` (for both).
The result is a named tuple with the fields `request` and `response`. Both flows
are passed to `Model` or `Component` like any flow. `Flow(..., pair=other)` and
`Flow.pair_with` still pair two flows that exist already, with IDs the user
chose. The flows keep their own IDs, properties and threats
([ADR-0019](../adr/0019-one-way-flows-with-request-response-pairing.md)).

## 8.2 Typed Property System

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
  its declared fields, so attributes that aren't properties, also a field
  annotated `T` instead of `Prop[T]`, are problems. Private attributes
  (`_name`) and a `cached_property` of a subclass are fine, but not as arguments
  of the constructor. A schema object that belongs to no element isn't checked,
  and one that two elements share is reported for both.
- Reading an unset property on an instance raises `AttributeError`. A schema
  instance tells with `is_set(name)` whether a property has a value or a
  default.
- A mutable default (list, dict, set) is copied per instance on first read, so
  changing it on one instance doesn't change the others. A property declared
  outside a schema or asset class raises a `TypeError`.
- Element types are generic over their schema, with the built-in schema as the
  default type argument (`Flow` means `Flow[FlowProps]`). The defaults (PEP 696)
  come from `typing_extensions`, which makes it a runtime dependency of the
  Python package ([ADR-0015](../adr/0015-python-3-12-and-abi3-wheels.md)).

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
  and rules that don't use the property are unaffected. Conditions can test
  explicitly whether a property is set
  ([ADR-0005](../adr/0005-declarative-rules-without-python-callables.md)).

## 8.3 Identifiers

| Kind | Format | Source |
|------|--------|--------|
| Element ID (local) | `[a-z0-9][a-z0-9-]*` | User-provided |
| Element ID (full) | Local IDs of the enclosing component instances and the element, joined by `/`, e.g. `ota-eu/api` | Derived |
| Control ID (local) | Like a local element ID | User-provided |
| Control ID (full) | The local ID, with the component path of the component that owns the control in front, like an element: `ota-eu/signing`. Without an owner, the local ID, unique in the whole model | Derived |
| Asset ID (local) | Like a local element ID. Elements and assets have separate ID namespaces | User-provided |
| Asset ID (full) | As for controls: `ota-eu/image` for an asset of the component `ota-eu`, else the local ID | Derived |
| Assumption ID | Like a local element ID. Not namespaced by component, unique in the whole model | User-provided |
| Rule ID | `[A-Za-z0-9][A-Za-z0-9._-]*`, e.g. `STRIDE.T.flow` | Rule author |
| Manual threat ID (local) | Same character set as rule IDs. Not the ID of a rule of the profile, because rules and manual threats share the namespace of threat IDs | User-provided |
| Manual threat ID (full) | The local ID, with the component path of its element in front, like an element: `ota-eu/supply-chain` for a threat on `ota-eu/api`, `supply-chain` for a top-level element. Unique in the whole model | Derived |
| Threat ID | `<rule-or-threat-id>@<full-element-id>`, e.g. `STRIDE.T.flow@ota-eu/f-sign` | Derived |

- IDs are unique within their kind. Duplicates are a validation error. Reusing
  the *same* Python object in several places is allowed. Two *different* objects
  with the same full ID are not.
- The component path of a control or an asset comes from the component that
  owns it (`Component(controls=..., assets=...)`), never from the elements that
  use it. Otherwise the ID would change when a second element starts to use the
  control, and assessment entries that reference it would break. The front end
  puts the path in front, so a `/` in a local ID is a problem, reported with the
  ID the user wrote (`control 'a/b'`). Any other invalid character is found by
  the core, which reports the full ID (`control 'web/Sig'`). The core also
  checks that the prefix of an owned control or asset is the path of its
  component.
- Threat IDs are deterministic. They depend only on the rule (or manual threat)
  ID and the element ID, so they stay valid when a rule's wording or condition
  is revised
  ([ADR-0007](../adr/0007-canonical-human-readable-threat-ids.md)). A manual
  threat has one target, so its full ID alone is unique in the model. The element
  part keeps the format of generated threats.
- Short IDs (e.g. `TM-0042`) backed by a lock file are postponed (see the
  [roadmap](../roadmap.md)).
- Renaming an element ID changes the IDs of its threats. Their assessment
  entries then show up as orphaned, and the user re-keys them. Assisted renaming
  is a possible future extension.

## 8.4 Rules and Threat Generation

A rule consists of:

- a stable **ID**;
- a **target** element type (matches the whole subtree of the type chain);
- a **condition**, a declarative expression over the target's type, properties,
  boundary crossings, carried, stored and other affected assets, and the
  counterpart of a paired flow (see "Relations and the counterpart");
- a **category** (e.g. STRIDE category or a profile-defined taxonomy);
- a **title** and **description** template (minijinja syntax, rendered in Rust,
  see below) with access to the target, its endpoints (for flows), its assets
  and its controls. A plain string is a template without placeholders;
- optionally, the **control kinds** that address the threat (`addressed_by`),
  used to show the relevant existing controls next to the threat (see "Control
  kinds");
- optional **references** (e.g. CAPEC, CWE).

```python
Rule(
    id="STRIDE.I.flow",
    category=Stride.INFORMATION_DISCLOSURE,
    target=Flow,
    when=~FlowProps.encrypted
         & Flow.data.any(Asset.confidentiality >= Level.HIGH),
    title="Confidential data sent unencrypted over {{ target.name }}",
    description="{{ data | map(attribute='name') | join(', ') }} ...",
    addressed_by=[ControlKind.CONFIDENTIALITY],  # the default for category I
)
```

Templates:

- A template can use `target` (with `id`, `name`, `description`, `props`,
  `controls` (each with `id`, `name`, `description` and `kinds`, but no state),
  `affected_assets`, `boundary` and `component`; flows also have `source`,
  `destination`, `data` and `pair`, data stores `data`) and the shortcuts
  `source`, `destination`, `data`, `affected_assets`, `pair`, `controls` and
  `relevant_controls`. `data` is a list of the carried or stored assets and
  `affected_assets` the list of all affected assets (`data` and the named
  ones, as on a threat), each with `id`, `name`, `description` and `props`,
  sorted by ID. `pair` is the counterpart of a paired flow, with `id`, `name`,
  `description`, `props`, `source` and `destination`, and `None` for an
  unpaired one. Since every template is rendered for every element its rule
  targets (see below), a template that uses `pair` on a flow rule needs a
  guard: `{% if pair %}{{ pair.name }}{% endif %}`. `{{ pair.name }}` is an
  undefined-value problem for an unpaired flow, like any attribute of `None`.
  `relevant_controls` are the controls of the element that address the rule
  (see "Control kinds"). A control in a template has `id`, `name`,
  `description` and `kinds`, and `kinds` holds the names of the variants
  (`INTEGRITY`) without their enum, so `ControlKind.INTEGRITY` and a profile's
  own `INTEGRITY` look the same there, although the core tells them apart.
  `props` holds every
  property of the element's schema: the value that is set, else the default,
  else `None`. An enum renders as the name of its variant, a reference as its
  ID. Booleans and `None` render as in Python (`True`, `None`).
- The environment is restricted. Expressions, filters and `if` and `for`
  blocks work. Includes, inheritance and macros don't, and a render has a fuel
  budget, so nested loops like `range(1000)` in `range(1000)` fail. A single
  `range` is limited to 100000 items by minijinja.
- Undefined names are errors, so `{{ target.nmae }}` is a problem and not an
  empty string, also inside `if`. An unset property is `None`, not undefined, so a threat that
  exists only because of a missing value still renders.
- Syntax errors are reported when the model is indexed. Then, if the model has
  no other problems, each template is rendered for every element its rule
  targets. Each problem is reported once per rule and part, with the first
  element that has it, e.g.
  `rule 'X': title: undefined value (on 'f-order')`. The message doesn't name
  the undefined attribute. A rule without matching elements is only parsed. A
  template without `{{`, `{%` and `{#` is plain text, the same for every
  element, so it is rendered for the first one only. That can still fail: a text
  of several megabytes uses up the fuel.
  Rendering a threat can't fail afterwards, its errors are a safety net.
- Auto-escaping is off, since the output isn't HTML. The report must escape
  the text for Typst.

Evaluation:

- Expressions are lowered to an expression tree and evaluated in Rust. There
  are no Python callbacks, so evaluation can run in parallel across elements
  ([ADR-0005](../adr/0005-declarative-rules-without-python-callables.md)).
- `&` and `|` evaluate the right side only if the left one doesn't decide the
  result (false for `&`, true for `|`; unknown decides neither). The result is
  the same either way, so a cheap and selective test is best written first.
- Each rule produces **at most one threat per matching element**. Affected
  assets are listed in the threat
  ([ADR-0008](../adr/0008-one-threat-per-rule-and-element.md)).
- A rule targets the element type that declares the properties its condition
  uses, i.e. the specialized subtype rather than a parent type
  ([ADR-0023](../adr/0023-rules-target-the-type-declaring-their-properties.md)).
  If a condition refers to a property that isn't part of the target type's
  schema, lowering fails with a validation error. Because of this, the schema of
  every matched element declares every property the condition uses. Its value
  may still be unset.
- The default rule set (STRIDE per element) lives in the `generic` profile (8.7)
  and is written with the same Python syntax as user rules.
- Rules over multi-hop paths are postponed indefinitely (see the
  [roadmap](../roadmap.md)).

### Relations and the counterpart

Conditions navigate from the target to related objects:

- `Flow.data`, `DataStore.data`, `Element.assets` and `Element.affected_assets`
  are relations over assets. `any` and `all` take a predicate over `Asset`
  properties (`Asset.confidentiality >= Level.HIGH`). `Element.assets` holds
  the assets named with `assets=`, `Flow.data` and `DataStore.data` the carried
  or stored ones, and `Element.affected_assets` all of them, without
  duplicates, as the threat lists them. On an instance, `flow.assets` is the
  list of named assets, and `flow.affected_assets` the deduplicated carried,
  stored and named assets, in that order (a property of the element, not the
  empty list a relation descriptor would give). Use `affected_assets` when it
  doesn't matter how an asset reached the element: a safety asset in `data=` is
  missed by `assets`.
- `of_type(SafetyAsset)` keeps the assets whose type chain contains the class
  and types the predicate with its properties:
  `Element.affected_assets.of_type(SafetyAsset).any(SafetyAsset.severity >=
  Severity.MAJOR)`. Assets of other types are left out, and the validation
  checks that the predicate only uses properties of that class. The class must
  be an `Asset` subclass: pyright rejects another one (the parameter is
  `type[A]` with `A` bound to `Asset`), lowering reports it at runtime, and the
  core checks the schema in hand-written IR. Without matching
  assets `any` is false and `all` true, as for an empty relation. An unset
  property of a matching asset is unknown, as everywhere (ADR-0005).
- `Flow.pair` is a descriptor like the relations: on the class it is an
  expression with `where` and `is_set`, on an instance (`flow.pair`) it is the
  counterpart flow or `None`, as today. `Flow.pair.where(predicate)` evaluates
  a predicate on the counterpart of a paired flow. The predicate may use the
  properties of `FlowProps`, but not those of a subtype's schema, since the type
  of the counterpart isn't known when the rule is written. Every leaf inside
  `where` refers to the counterpart, also derived values and relations:
  `Flow.pair.where(Flow.crosses_boundary)` asks whether the counterpart
  crosses a boundary, and `Flow.pair.where(Flow.data.any(...))` about the
  assets it carries. A nested `pair` inside `where`, `where` or `is_set()`, is a
  problem, since the counterpart of the counterpart is the flow itself. For an
  unpaired flow the result is unknown, so by ADR-0005 the rule still produces a
  threat unless the rest of its condition is false. `Flow.pair.is_set()` tells
  whether the flow is paired, and is never unknown. Write the guard in front of
  every `where`:

  ```python
  when=Flow.pair.is_set() & ~FlowProps.encrypted
       & Flow.pair.where(FlowProps.encrypted)
  ```

  `pair` is only available on `Flow` (a problem for another target, like any
  relation).

### Control kinds

A `ControlKind` says which security property a control provides. The core
ships six, the properties that STRIDE threats violate: `AUTHENTICATION`,
`INTEGRITY`, `NON_REPUDIATION`, `CONFIDENTIALITY`, `AVAILABILITY` and
`AUTHORIZATION`. They are coarse on purpose. What a control exactly does goes
in its name, description and evidence, and not in an enum that grows with every
new control. `ControlKind` is the set the core ships. Like a category, a kind
may be a member of any `Enum` (a profile with a finer taxonomy defines its
own). `Control(kinds=[...])` takes any number
of kinds, since mutual TLS provides authentication, integrity and
confidentiality.

A control is *relevant* to a threat if the control is attached to the target
element and one of its kinds is in the `addressed_by` of the rule. Kinds match
by enum class and member. In the result, categories and kinds are the members
the user passed (8.5). A manual threat has the same two sources: an optional
`addressed_by` and, without it, the default from its category. `addressed_by` of
a rule or manual threat is:

- the list it gives, if it gives one, also an empty one (nothing is
  relevant);
- otherwise, if its category is a member of `Stride`, the kind of the violated
  property: spoofing `AUTHENTICATION`, tampering `INTEGRITY`, repudiation
  `NON_REPUDIATION`, information disclosure `CONFIDENTIALITY`, denial of
  service `AVAILABILITY`, elevation of privilege `AUTHORIZATION`. The front end
  fills the list in, so the IR holds only the result and the core knows
  nothing about STRIDE;
- otherwise empty. Profiles that don't use STRIDE write `addressed_by` on their
  rules or manual threats, or have no relevant controls.

The relation is only used to present controls. It doesn't decide anything:
controls still never suppress threats
([ADR-0010](../adr/0010-controls-do-not-suppress-threats.md)), `Mitigate`
references controls of any kind, and no lint compares the two.

### Manual threats

A manual threat becomes a threat after the rules were evaluated (06), one per
`ManualThreat`, on its element. The user gives it a local ID; the front end
puts the component path of its element in front (`supply-chain` on
`ota-eu/api` becomes `ota-eu/supply-chain`), as for elements, so the same
function can create it in two components. The core checks that the prefix
matches the element. The threat has the ID `<manual-id>@<full-element-id>`,
its title and description as written (no template is rendered), its category
and references, an optional `addressed_by` (8.4, "Control kinds"), and the
assets of its element as affected assets (the data of a flow or a data store and
the named assets, like the threats of rules). It is never *undecided*. The
threat view marks it with `manual`. Its `rule_id` is the ID of the manual
threat, since rules and manual threats share one namespace of IDs (8.3). Threats
are sorted as before, by element ID and then by that ID.

### Expression syntax

An expression has the type `Expr[T]`, where `T` is the type of the value it
yields. A relation (`Flow.data`) is a `ListExpr[T]` of its objects, and
`Flow.pair` a `PairExpr`. The three are exported from `threatweaver`, to annotate
functions that build conditions. Rules combine expressions like this:

```python
~FlowProps.encrypted & Flow.data.any(Asset.confidentiality >= Level.HIGH)
```

- Use `&`, `|` and `~` for boolean logic. They are only available on
  `Expr[bool]`. `and`, `or` and `not` raise a `TypeError`, because Python would
  silently drop the expression otherwise. pyright rejects `if expr:`, but not
  `and` and `or`. mypy and pyrefly are best effort (8.6); mypy treats the code
  after `if expr:` as unreachable instead of reporting it.
- Comparisons (`>=`, `<`, ...), `.is_()`, `.in_()` and `.is_set()` check their
  operand against `T`. `==` and `!=` build expressions as well and are the
  natural spelling, but static checkers don't check their operand, so
  `FlowProps.encrypted == "yes"` passes. We accept this trade-off of ergonomics
  over correctness. `.is_()` is available for those who want the check.
- For boolean properties, use the expression itself and `~` instead of comparing
  with `True` or `False` (`FlowProps.encrypted`, `~FlowProps.encrypted`). Both
  are type-checked, and linters don't flag them (ruff `E712` flags
  `== False`).
- Collection predicates (`.any()`, `.all()`) take an `Expr[bool]` about the
  related objects.
- Expressions over an unset property are *unknown*, and `~` keeps them
  unknown. A rule produces a threat unless its condition is false (see 8.2).
  `~FlowProps.encrypted` therefore matches a flow whose `encrypted` is unset.
  `.is_set()` is the explicit test.
- The type checker doesn't know which schema an expression belongs to. A
  property of another element type in a rule is found when the rule is lowered
  ([ADR-0023](../adr/0023-rules-target-the-type-declaring-their-properties.md)),
  not in the editor.

## 8.5 Assessment and Threat Lifecycle

The assessment is a separate object that references threats by ID. Users may
write it in the same file as the model
([ADR-0009](../adr/0009-separate-model-and-assessment-layers.md)). It is
created for one model and passed to `analyze` together with that model. The
front end lowers it into the same IR document as the model, and the core merges
it with the threats in the same call (see 8.10).

```python
a = Assessment(model)

a.threat(generic.tampering_flow, f_store_order).rate(
    SimpleRating(level=RiskLevel.HIGH.because("Anyone on the service VLAN can alter orders."))
).treat(
    Mitigate(
        "Service-to-service traffic uses mutual TLS.",
        controls=[mtls],
        assumptions=[asm_pki_managed],
        residual=SimpleRating.residual(
            level=RiskLevel.LOW.because("Requires a valid client certificate."),
        ),
        references=["SEC-123"],
    )
).verify(Verification(evidence=["TEST-42"], date=date(2027, 2, 1), by="QA"))

a.threat("STRIDE.S.external-entity@sensor").not_applicable(
    "The sensor is hard-wired and has no identity to spoof."
)

analysis = analyze(model, a)
```

### Referencing threats

An entry names its threat in one of three ways. All give the same threat ID, so
the IR doesn't depend on the form.

- **By rule and element**: `a.threat(generic.tampering_flow, f_order)`. The ID
  is built from the rule ID and the element's full ID, including its component
  path. pyright checks that the element has the rule's target type
  (`a.threat(generic.tampering_flow, customer)` is a type error), and a
  misspelled name fails as an unknown name. This is the recommended form.
- **By manual threat**: `a.threat(supply_chain)`. The ID is built from the
  ID of the manual threat and its element. The manual threat must be part of
  the model.
- **By ID string**: `a.threat("STRIDE.T.flow@orders/f-store")`. It's
  needed where no suitable Python object is at hand: elements inside a
  component that aren't exposed as ports, ports (`Component.port()` returns
  `Element[Any]`, which doesn't match a rule's target type), and threats of
  elements that were removed. Only the syntax of the string is checked. A
  string that names no threat is reported as an orphan, with suggestions (see
  below).

Neither form can check that the rule actually produces the threat. That's only
known after evaluation, and it's what orphan detection reports.

### Entries

`a.threat(...)` returns the entry for one threat. Its methods record a decision
and return the entry, so calls can be chained:

| Method | Records |
|--------|---------|
| `rate(rating)` | The rating, an instance of the rating class of the model's scheme (8.6) |
| `treat(treatment)` | One of the treatments below |
| `verify(Verification(evidence=[...], date=..., by=...))` | That the treatment is implemented: evidence references (at least one), optionally a `datetime.date` and who verified it |
| `not_applicable(justification)` | Triage: the threat doesn't apply |
| `duplicate_of(threat, justification)` | Triage: another threat covers it. `threat` is an ID string, a manual threat, or a rule and an element as for `a.threat`, so the call is `duplicate_of("<rule-id>@<element-id>", justification)`, `duplicate_of(manual_threat, justification)` or `duplicate_of(rule, element, justification)` |

- **Triage** closes a threat without a rating.
- **Treatments** ([ADR-0011](../adr/0011-treatment-decisions-and-documented-eliminations.md))
  take a rationale as their first argument:

  | Treatment | Meaning | Needs a rating | Residual risk |
  |-----------|---------|----------------|---------------|
  | `Accept(rationale)` | Risk is retained, with justification | Yes | Not given. Equal to the original rating |
  | `Mitigate(rationale, residual=..., controls=[...])` | Controls reduce the risk; references controls | Yes | Factor modification, required |
  | `Transfer(rationale, residual=...)` | Risk is shared with or moved to another party (e.g. a supplier or insurance) | Yes | Factor modification, optional. Defaults to the original rating |
  | `Eliminate(rationale, change_reference=...)` | The cause is removed, usually by a model change; records the change reference (e.g. ADR, commit, ticket) | No | Factor modification, optional. Defaults to the lowest risk level, without factors (8.6) |

  `Transfer` has no field for the party that takes the risk. The transfer
  happens outside the threat model, and the rationale names the party.

  `Accept` takes no residual: nothing is done about the risk, so the residual
  risk is the original rating. It needs a rating, because only a rated risk
  can be accepted. For `Mitigate` and `Transfer`, the residual is a
  modification of the original rating (8.6), so they need a rating as well.
  An elimination can be recorded without a rating, because the threat may be
  gone before anyone rated it. Without a rating, it can't state a residual.
  All four derive from `Treatment`, which is exported to annotate functions and
  lists that hold any of them (`list[Treatment]`).
  All treatments take optional `references` (ticket or requirement IDs as
  plain strings). `controls` are `Control` objects attached to elements of the
  model, and the list may be empty. A control
  referenced by `Mitigate` entries counts as *planned* until one of them is
  verified, and as *implemented* from then on. A control no treatment references
  is *implemented*: it describes what already exists.
  - Only entries that survive the merge count. An orphaned `Mitigate` entry
    doesn't make a control planned.
  - Without an assessment, every control is implemented. Which controls are
    planned is recorded only in the assessment. The state is derived during
    the analysis and never stored in the model, so the model stays free of
    assessment data
    ([ADR-0009](../adr/0009-separate-model-and-assessment-layers.md)).
  - A `Mitigate` may reference a control attached to any element of the model,
    since one control can address several threats (SR-ASM-07), e.g. input
    validation in a process that mitigates a threat on a flow. The threat view
    lists the controls of its own element (`Threat.controls`) and, as
    `Threat.relevant_controls`, the ones among them that address its rule
    (8.4), and the treatment view the controls it references, wherever they are
    attached.
- All four treatments take `assumptions=[...]`: the `Assumption` objects of
  the model they rely on (SR-ASM-08). An assumption the model doesn't have is
  a problem, so the model never depends on the assessment. Several treatments
  may rely on the same assumption, but one treatment lists it only once.
  A treatment that relies on an *invalid* assumption is flagged (below), and
  the lint `treatment-relies-on-invalid-assumption` reports it (8.8). Like
  the control states, the flag is derived during the analysis, and only
  entries that survive the merge count.
- **Verification** confirms that a treatment has been implemented. It records
  evidence references (e.g. tests, reviews, audits), and optionally a date and
  who verified it. `Mitigate`, `Transfer` and `Eliminate` can be verified.
  `Accept` has nothing to implement and is final once recorded
  ([ADR-0022](../adr/0022-verification-of-treatments.md)).
- Rationales, justifications, change references and evidence entries must not
  be empty. A factor value may come without a rationale (8.6).
- A valid entry holds exactly one of these: a triage; a rating; a rating and a
  treatment, optionally verified (except `Accept`); an `Eliminate`, with or
  without a rating, optionally verified. An entry that records nothing is a
  problem, because it's almost always an unfinished edit.
- Each method can be called once per entry, and each threat has at most one
  entry. Two entries for the same threat, e.g. one by objects and one by
  string, are a problem.

### Derived status

The core derives the status of every threat from its entry. Users never set
it.

```text
                    ┌─ no entry ─────────────────▶ identified
                    ├─ triage ───────────────────▶ triaged
threat generated ───┼─ rating, no treatment ─────▶ rated
                    ├─ treatment, not verified ──▶ treated
                    └─ treatment, verified ──────▶ verified

threat not          ┌─ Eliminate ────────────────▶ eliminated
generated ──────────┴─ any other entry ──────────▶ orphaned entry
```

| Status | Condition |
|--------|-----------|
| identified | The threat is generated and has no valid entry (an orphaned duplicate is none) |
| triaged | Marked not applicable or duplicate |
| rated | Rating present, no treatment |
| treated | Treatment present, not verified. An accepted threat stays treated, because `Accept` can't be verified. For `Accept`, *treated* is final, and lints and reports count it as complete |
| verified | `Mitigate`, `Transfer` or `Eliminate` confirmed as implemented, with evidence |
| eliminated | `Eliminate` entry whose threat is no longer generated, verified or not |

- Reports sort the threats into three groups: *complete* (verified, or treated
  with `Accept`), *closed by triage* (triaged, which the user may handle in
  another process) and *open* (everything else). Closed by triage isn't
  complete: a duplicate is closed even if the threat it duplicates isn't.
  The report counts complete and closed together as *settled*.
- An `Eliminate` entry whose threat is still generated is *treated* or
  *verified* like any other treatment. The lint
  `eliminated-threat-still-present` reports it.
- Status and the `undecided` marker (8.10) are independent. An undecided threat
  is assessed like any other and keeps its marker. Once the missing value is
  set, the threat either stays (and is no longer undecided) or disappears, and
  then its entry is orphaned. Either way, the entry isn't lost silently.
- Only threats have a status. An orphaned entry has no threat, so it's
  reported separately.
- A `duplicate_of` entry whose target isn't generated is orphaned as well (see
  below). Its own threat then has no valid entry and is *identified*, so it
  isn't closed by a triage that no longer points anywhere.
- Independent flags: *existing controls present* (the threat's element has an
  implemented control) and *relies on invalid assumption*. They don't change
  the status: a verified threat whose treatment relies on an invalid
  assumption stays verified and carries the flag. The second one is
  `relies_on_invalid_assumption` on threats and eliminated threats. The first
  one has no field of its own: the controls of the element are listed with
  their state.

### Orphans and eliminations

An entry whose threat ID names no generated threat is *orphaned*, unless its
treatment is `Eliminate`. Then the threat is *eliminated*. A `duplicate_of`
entry whose target names no generated threat is orphaned too, typically after
the original's element was renamed and the duplicate wasn't re-keyed. Orphans
don't stop the analysis: after a rename, the user needs the analysis to see the
new threat IDs. The core returns orphans on the `Analysis` and in its text. The
lint `orphaned-assessment` (default `warn`) reports them and can be raised to
`deny` (8.8).

Each orphan has one reason, checked in this order:

| Reason | Condition | Message, e.g. |
|--------|-----------|---------------|
| `unknown_element` | No element has the element ID, typically after a rename or because of a typo | `there is no element 'orders/web'` |
| `unknown_rule` | The profile has no rule and the model no manual threat with the ID | `there is no rule or manual threat 'STRIDE.T.flwo'` |
| `no_match` | Rule or manual threat and element exist, but no threat results: the rule produces none on the element (the element doesn't have the target type, or the condition is false), or the manual threat targets another element | `the condition of rule 'STRIDE.T.flow' is false for 'orders/f-store'`, `rule 'STRIDE.T.flow' targets Flow, but 'orders/db' is a DataStore`, `manual threat 'supply-chain' targets 'orders/api', not 'orders/db'` |
| `unknown_duplicate_target` | The entry's threat is generated, but its `duplicate_of` target isn't. The rest of the message is one of the three reasons above, applied to the target | `duplicate of 'STRIDE.R.no-audit-logging@orders/api', which is not a threat of the model: there is no element 'orders/api'` |

If both IDs are unknown, the reason is `unknown_element` and the message names
both (`there is no element 'orders/web' and no rule or manual threat
'STRIDE.T.flwo'`).
The message explains the reason. The text output puts the threat
ID in front of it.

To help with renames and typos, an orphan carries up to three suggestions:
current threats of the same rule or manual threat (for `unknown_element`) or
on the same element (for `unknown_rule`), ranked by the edit distance
(Levenshtein) between the old and the new element or rule ID, ties broken by
the threat order (8.10). A suggestion may name a threat that already has an
entry, and the user decides what to do with it. For
`unknown_duplicate_target`, the suggestions are computed the same way for the
target ID. `no_match` has no suggestions, and neither has
`unknown_duplicate_target` if the target fails with `no_match`. After renaming
`orders/api` to `orders/web`, the entry `STRIDE.R.no-audit-logging@orders/api`
is orphaned (`unknown_element`) with the suggestion
`STRIDE.R.no-audit-logging@orders/web`. The user re-keys the entry. ThreatWeaver
never re-keys entries itself.

- A string that isn't a threat ID (`<rule-id>@<full-element-id>`, 8.3) can never
  match anything and is a problem, not an orphan.
- `Eliminate` entries are never orphaned, so a misspelled elimination can't be
  told apart from one whose element was removed. Catching that is left to
  review. ThreatWeaver doesn't try. The same holds after a rename: the old
  entry counts as eliminated, and the renamed element's threat is
  *identified*. Reporting this is on the [roadmap](../roadmap.md). Eliminated
  threats are listed separately, and the report shows what their entries
  recorded (ID, rationale, change reference).
- The content of an orphaned entry is checked like any other, except the target
  of `duplicate_of`.

### Results

The views on the `Analysis` handle are read-only Python objects. They only
look up and format what the core computed: enum IDs become members of the
enums that were lowered, and date strings become `datetime.date`. They are
frozen dataclasses in `threatweaver.analysis`: `Threat`, `EliminatedThreat`,
`Orphan`, `ControlView`, `AssumptionView`, `TriageView`, `RatingView` (with
`FactorView`), `TreatmentView`, `VerificationView` and `LintFinding`, and the
enums `Status`, `ControlState` and `OrphanReason`. The status of an assumption
is the `AssumptionStatus` of `threatweaver.model`. `analysis.threat(id)`
returns one threat and raises `KeyError` for an unknown ID. The core hands the
results over as JSON (`threats_json`, `eliminated_json`, `orphans_json`,
`assumptions_json`, `lints_json`), parsed on first access.

- `analysis.threats`: each `Threat` adds `manual` (`True` for a manual threat,
  whose `rule_id` is the ID of the manual threat; users rarely need it),
  `category` (the member the rule or manual threat was given, so
  `threat.category is Stride.TAMPERING` works, also for an enum of the user),
  `status` (a `Status` enum), `controls` (the controls on its element, each
  with its ID, name, `kinds` (members, like the category), `evidence` and state,
  *planned* or *implemented*), `relevant_controls` (a tuple of the same views: the ones
  among them that address its rule or manual threat, 8.4), `affected_assets`
  (the IDs of the carried, stored and named assets, sorted),
  `relies_on_invalid_assumption`, `triage`, `rating`, `treatment`, `residual`
  and `verification`. Each of the last five is `None` if not recorded. The
  treatment lists the `assumptions` it relies on, sorted by ID. A rating view
  lists its factors (name, value as a member of the Python scale, rationale),
  the risk level as a member of the level scale, the risk `value` (a
  `decimal.Decimal`, `None` if the scheme has none) and the `vector` (the CVSS
  vector string, otherwise `None`). `residual` is computed by the core and marks
  which factors the treatment changed. It's set for every treatment, including
  `Accept` (equal to the rating) and an `Eliminate` without a residual (no
  factors, the lowest level, 8.6).
- `analysis.eliminated`: the `Eliminate` entries whose threat isn't generated,
  with the same assessment fields, `relies_on_invalid_assumption`, and the IDs
  taken apart into rule and element ID.
- `analysis.assumptions`: every assumption of the model, sorted by ID. Each
  `AssumptionView` has `id`, `name`, `description`, `status`, the sorted IDs
  it relates to (`elements` with components, `boundaries`, `assets`,
  `controls`), `evidence`, and the `threats` whose treatment relies on it:
  threats and eliminated threats whose entry survives the merge, sorted like
  threats. All treatment views share these `AssumptionView`s. The core hands
  over only the IDs with a treatment, so the size of the result grows linearly
  with the threats, even if all of them rely on one assumption.
- `analysis.orphans`: each `Orphan` has the threat ID, its reason (an
  `OrphanReason` enum), the message and the suggestions.
- `analysis.lints`: the lint findings (8.8), sorted. Each `LintFinding` has the
  `lint` (a member of the `Lint` enum), the `level` (`LintLevel`), the
  `message` and the sorted IDs it concerns: `elements`, `assets`,
  `assumptions` and `threats`. `str(finding)` is `<level> <lint>: <message>`.
- `analysis.text()`: one line per threat, then one per eliminated threat, then
  one per orphan. The format is meant for reading. Tests compare it, but it
  isn't a stable interface:

  ```text
  STRIDE.S.external-entity@customer: triaged, not applicable
  STRIDE.I.flow@f-order: rated, risk HIGH
  STRIDE.T.flow@f-order: verified, mitigate, risk HIGH -> LOW
  STRIDE.R.no-audit-logging@orders/api: identified
  eliminated STRIDE.I.flow@f-debug-port: ADR-12
  orphaned STRIDE.T.flow@orders/f-store: the condition of rule 'STRIDE.T.flow' is false for 'orders/f-store'
  ```

  A duplicate shows `triaged, duplicate of <threat ID>`. A treated or verified
  threat shows `risk <rating> -> <residual>` if the two levels or risk values
  differ, and `risk <rating>` otherwise. With a scheme that has a risk value, it
  follows the level: `risk HIGH (8.7) -> MEDIUM (5.9)`. An `Eliminate` without a
  rating shows the lowest level, e.g. `residual risk NONE`. An orphan with
  suggestions ends with `(did you mean '<id>', ...?)`. Undecided threats keep
  the suffix `(undecided: a value is missing)`, and threats and eliminated
  threats whose treatment relies on an invalid assumption end with `(relies on
  an invalid assumption)`.

### Problems

Problems in the assessment are collected with all other problems and raised
together as `ModelError` (8.10). Messages name the entry by its threat ID.

Lowering reports the problems that need the Python objects. A threat referenced
by rule and element can't go stale through a rename, because the objects carry
their current IDs. A rule or element object that doesn't resolve is therefore
always a mistake, while the same threat written as a string is an orphan:

| Problem | Message |
|---------|---------|
| The assessment was created for another model | `the assessment was created for model 'other', not for 'shop'` |
| An element object that isn't part of the model | `assessment entry 'STRIDE.T.flow@f-old': element 'f-old' is not part of the model` |
| A rule object that isn't in the model's profile | `assessment entry 'STRIDE.T.old-rule@f-order': rule 'STRIDE.T.old-rule' is not in the profile 'generic'` |
| A method called twice on one entry | `assessment entry 'X': rated twice` (likewise `treated`, `verified`, `triaged`) |
| A rating or residual class that doesn't belong to the model's scheme (for a matrix: a factor scale that differs from the scheme's) | `assessment entry 'X': MatrixRating is not a rating of the scheme 'threatweaver.rating.simple'`, `assessment entry 'X': Cvss31Residual is not a residual of the scheme 'threatweaver.rating.cvss40'` |
| A factor value from another scale (pyright reports this too) | `assessment entry 'X', rating, factor 'level': expected RiskLevel, got <Level.HIGH: 3>` |
| A control no element of the model has | `assessment entry 'X': control 'tls' is not attached to any element of the model` |
| A string where a list of strings is expected (`Sequence[str]` accepts a `str`, so pyright doesn't catch it) | `assessment entry 'X', verification: evidence must be a list of strings, got 'TEST-42'` |
| A scale whose member values aren't integers | `scale 'module.Name': the member values must be integers, they are the weights` |
| Something that isn't a `Control` in `controls`, or a treatment or rating of a type the front end doesn't know | `'tls' is not a control` (for an element: `'orders/api': 'tls' is not a control`), `assessment entry 'X': <object> is not a treatment` |
| A rule object in a model without a profile | `assessment entry 'X': rule 'R' is not in a profile, the model has none` |
| A verification date that is neither a `datetime.date` nor a string | `assessment entry 'X', verification: the date must be a datetime.date, got 3` |
| An assumption the model doesn't have, or something that isn't an `Assumption` in `assumptions` (each reported once) | `assessment entry 'X': assumption 'pki-managed' is not part of the model`, `assessment entry 'X': 'pki' is not an assumption` |
| A manual threat the model doesn't have | `assessment entry 'supply-chain@api': manual threat 'supply-chain' is not part of the model` |

The core reports the rest. These come before rule evaluation:

| Problem | Message |
|---------|---------|
| Not a threat ID | `assessment entry 'X': not a threat ID, expected '<rule-id>@<element-id>'` |
| Two entries for one threat | `duplicate assessment entry 'X'` |
| An entry that records nothing | `assessment entry 'X': records nothing` |
| Triage combined with anything else | `assessment entry 'X': triaged, so it can't also have a rating, treatment or verification` |
| `Accept`, `Mitigate` or `Transfer` without a rating | `assessment entry 'X': 'mitigate' needs a rating` |
| A residual without a rating | `assessment entry 'X': a residual needs a rating` |
| Verification without treatment | `assessment entry 'X': verified, but not treated` |
| Verification of `Accept` | `assessment entry 'X': 'accept' can't be verified, there is nothing to implement` |
| Verification without evidence | `assessment entry 'X': the verification has no evidence` |
| An invalid date | `assessment entry 'X': '2027-13-01' is not a date (YYYY-MM-DD)` |
| Empty text | `assessment entry 'X': the rationale is empty` (likewise the justification, change reference, an evidence entry and `the rationale of factor 'level'`; in a residual: `assessment entry 'X', residual: the rationale of factor 'level' is empty`) |
| Factors that don't fit the scheme (every model has one, 8.6) | `assessment entry 'X', rating: unknown factor 'impact' of scheme 'threatweaver.rating.simple'`, `... factor 'level' is missing` |
| A factor value of the wrong scale or variant | `assessment entry 'X', rating, factor 'level': expected enum 'threatweaver.rating.RiskLevel', got 'threatweaver.props.Level'`, `... unknown variant 'HUGE'` |
| An unknown control | `assessment entry 'X': unknown control 'tls'` |
| An unknown assumption, or one listed twice by the treatment | `assessment entry 'X': unknown assumption 'pki-managed'`, `assessment entry 'X': assumption 'pki-managed' is listed twice` |
| A duplicate of itself | `assessment entry 'X': is a duplicate of itself` |
| A duplicate target that isn't a threat ID | `assessment entry 'X': duplicate of 'Y', which is not a threat ID, expected '<rule-id>@<element-id>'` |
| A rating scheme the core doesn't know or that is invalid (the checks of the vocabulary and of the CVSS kinds are listed in 8.6) | `rating scheme 'S': unknown kind 'matrix'` (known: `composed`, `cvss-3.1`, `cvss-4.0`), `rating scheme 'S': unknown level scale 'E'`, `rating scheme 'S': the level scale 'E' has no variants`, `rating scheme 'S': the scale 'E' gives the variants 'A', 'B' the same weight 1`, `rating scheme 'S': factor 'impact' is used by neither the level nor the value` |
| A control that an element lists but the model doesn't define, or a control ID with the wrong syntax | `element 'f-order': unknown control 'tls'`, `control 'Tls': IDs consist of lowercase letters, digits and '-'` |
| An assumption ID with the wrong syntax, an unknown status, a related ID the model doesn't define, an empty evidence entry | `assumption 'Vpn': IDs consist of lowercase letters, digits and '-'`, `assumption 'vpn-only': unknown status 'maybe', expected unvalidated, validated or invalid`, `assumption 'vpn-only': unknown element 'backend'` (likewise boundary, asset and control), `assumption 'vpn-only': an evidence entry is empty` |
| A manual threat ID with the wrong syntax, the ID of another manual threat or of a rule, an unknown target element, an empty title, a category that isn't an enum value | `manual threat 'a b': IDs consist of letters, digits, '.', '_' and '-'`, `manual threat 'api-risk': the ID must start with 'orders/', the component of its element` (or `the ID must have no component path` on a top-level element), `duplicate manual threat ID 'supply-chain'`, `manual threat 'X': a rule has this ID`, `manual threat 'X': unknown element 'api'`, `manual threat 'X': the title is empty`, `manual threat 'X': the category must be an enum value, got str` |

This one needs the generated threats and is only checked for entries whose
threat and target are generated. The target counts as a duplicate if its own
target is generated, too. Otherwise its entry is orphaned and its threat is
*identified*:

| Problem | Message |
|---------|---------|
| A duplicate of a duplicate | `assessment entry 'X': duplicate of 'Y', which is itself a duplicate of 'Z'` |

As with the model, problems found before evaluation stop the analysis there.
The checks after evaluation only run if nothing was found before.

- Bulk assessment via selectors and rule versioning with a "needs re-review"
  flag are postponed (see the [roadmap](../roadmap.md)).

## 8.6 Rating Schemes

Every rating scheme turns a set of **factors** into a **risk level** on an
ordered scale (e.g. none, low, medium, high, critical). The lowest level stands
for no risk. Its name is up to the scheme (`NONE` in `RiskLevel`, but it can be
`LOW` in an organization's matrix). The risk level is the only
result all schemes share. Reports, status overviews and lints rely on it alone.
Beyond that, a scheme provides what its standard or method defines: typically a
**likelihood** and an **impact** factor (possibly named differently), and
sometimes a numerical **risk value**, e.g. a CVSS score or a risk value from 1
to 5 in ISO/SAE 21434. The simple scheme has a single factor, the risk level
itself
([ADR-0012](../adr/0012-pluggable-rating-schemes-with-factor-based-residual-risk.md)).

- Schemes are **data**: factor scales (ordered values with numeric weights) and
  a tree of combination steps (`Sum`, `Max`, `Min`, `Lookup` tables, `Matrix`
  and `Thresholds` that map numbers to members of a scale) for the level and,
  optionally, the risk value. This vocabulary covers simple matrices as well as
  attack-potential-based feasibility and multi-category impact. Users define
  custom schemes in Python with the same vocabulary. The simple scheme and the
  matrix scheme are written in it, too.
- CVSS can't be expressed this way: v3.1 multiplies and rounds up, and v4.0
  looks up MacroVectors and interpolates between them. Both are built into the
  core and computed by the `cvss` crate
  ([ADR-0028](../adr/0028-cvss-scores-from-the-cvss-crate.md)).
- Built-in schemes in v1: *simple* (level assigned directly), configurable
  *likelihood × impact matrix*, and *CVSS* v3.1 and v4.0 (Base metrics). The
  `generic` profile uses CVSS v4.0, the `simple` profile the simple scheme
  (8.7). ISO/SAE 21434 and IEC 62443 follow as profiles (see the
  [roadmap](../roadmap.md)).
- **Residual risk** is expressed as changes to individual factors. The core
  recomputes the residual result with the same scheme. Results can't be
  overridden directly.
- A model uses exactly **one** scheme: the one passed as
  `Model(..., rating_scheme=...)`, otherwise its profile's, otherwise the
  simple scheme.
- Ratings in reports always show the input factors, with their rationales, next
  to the results.

### Scales, rating classes and rationale

Factor scales are real Python enums (subclasses of `enum.Enum`) defined in the
Python front end, for built-in and custom schemes alike. Scales of data-based
schemes (simple, matrix and custom) are written in Python. The scales of the
CVSS schemes are defined once in the core, and their Python enums are generated
from these definitions (see CVSS below). Each member carries its numeric weight.
The core receives only data: scale ID, member name and weight
([ADR-0024](../adr/0024-rating-scales-as-python-enums-with-rationale.md)).

```python
class Likelihood(Scale):
    RARE = 1
    UNLIKELY = 2
    POSSIBLE = 3
    LIKELY = 4

class Impact(Scale):
    MINOR = 1
    MODERATE = 2
    MAJOR = 3
    SEVERE = 4
```

Each scheme provides a typed **rating class** with one field per factor, and a
**residual class** with the same fields, all optional. The scheme object holds
both as `rating` and `residual`, so the same call works for every scheme. Every
factor value can carry a rationale via `because(...)`:

```python
# risk is the matrix scheme configured below
a.threat("STRIDE.T.flow@f-store-order").rate(risk.rating(
    likelihood=Likelihood.POSSIBLE.because("Requires access to the service VLAN."),
    impact=Impact.MAJOR.because("Affects the order data of all customers."),
))

residual = risk.residual(
    likelihood=Likelihood.RARE.because("Tampering requires a valid client certificate."),
)
```

- `scheme.rating(...)` and `scheme.residual(...)` are the documented way for
  every scheme. Calling the classes directly (`AcmeRating(...)`,
  `AcmeResidual(...)`) is the same. The built-in rating classes add shortcuts:
  `SimpleRating.residual(...)`, `Cvss31Rating.residual(...)` and
  `Cvss40Rating.residual(...)`, and the vector-string constructors of CVSS.
  `MatrixRating` has no `residual` class method: it is generic over its two
  scales, and only the scheme object knows them, so the matrix residual is
  `risk.residual(...)`. A custom rating class has none either, because the base
  class can't type it per factor.
- pyright rejects factor values from the wrong scale and a rating or residual
  of another scheme (see Typing below). At runtime, lowering also rejects a
  rating or residual that doesn't belong to the model's scheme.
- `Scale.because(rationale)` returns a `Rated` holding the member and its
  rationale. A factor accepts the member alone or a `Rated` of the same scale
  (the type alias `Factor[S]` is `S | Rated[S]`). The rationale is optional
  ([ADR-0024](../adr/0024-rating-scales-as-python-enums-with-rationale.md)).
- A factor value without a rationale is allowed. The lint
  `factor-without-rationale` reports it.
- Weights are integers, because scales reuse the IR's enum format, whose
  variant numbers are integers. ADR-0012 speaks of numeric weights. Fractional
  weights would need the enum format extended, if a data-based scheme ever
  needs them. Equal values need no check: Python makes the second member an
  alias of the first. The core still reports two variants with the same weight
  in hand-written IR as a problem.
- PyO3's native enums are not `enum.Enum` subclasses and can't be defined at
  runtime, which custom schemes need. Defining the scales in Python avoids both
  problems and keeps them visible to type checkers without stubs.

### Levels

```python
class RiskLevel(Scale):
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4
```

- A scheme names its **level scale**. Levels are ordered by their weights (the
  member values), like enum values in rule conditions (8.10).
- The lowest member of the level scale stands for no risk, whatever its name.
  It's the level of an elimination without a residual (see Residuals below).
  Weights are unique (see above), so the lowest member is unique, too.
- `RiskLevel` is the level scale of the simple scheme, of both CVSS schemes and
  of a matrix configured without `levels`. Its members match
  the qualitative severity ratings of CVSS. It's written in Python and lowered
  like a custom scale.
- A model has exactly one scheme, so the statistics by level (8.9), the lints
  that compare levels (8.8) and the text output only ever deal with one level
  scale. Levels of different schemes are never compared.
- The rating views type `level` as `Scale`, because custom schemes bring their
  own level scales.

### The simple scheme

The simple scheme is the scheme of the `simple` profile (8.7) and of a model
without a profile. Its single factor is the risk level itself:

```python
profile = Profile("simple", rules=[...], rating_scheme=simple)

a.threat(generic.tampering_flow, f_order).rate(
    SimpleRating(level=RiskLevel.HIGH.because("Orders cross the internet unencrypted."))
).treat(
    Mitigate(
        "The client signs every order. The API rejects orders with a bad signature.",
        controls=[order_signing],
        residual=SimpleRating.residual(
            level=RiskLevel.LOW.because("Changing an order needs the signing key."),
        ),
    )
)
```

- The scheme object `threatweaver.rating.simple` has the ID
  `threatweaver.rating.simple`, the level scale `RiskLevel`, the rating class
  `SimpleRating` and the residual class `SimpleResidual`.
  `SimpleRating.residual(...)` is a shortcut for `SimpleResidual(...)`.
- In the vocabulary below it's the scheme with one factor, `level` on
  `RiskLevel`, whose level is that factor (`level="level"`) and which has no
  risk value.

### The matrix scheme

A profile author, or a user, configures a likelihood × impact matrix with
`matrix(...)`:

```python
L, M, H, C = RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL

risk = matrix(
    "shop.risk-4x4",
    likelihood=Likelihood,
    impact=Impact,
    levels=RiskLevel,
    cells={
        #                    MINOR MODERATE MAJOR SEVERE
        Likelihood.RARE:     (L, L, M, M),
        Likelihood.UNLIKELY: (L, M, M, H),
        Likelihood.POSSIBLE: (M, M, H, C),
        Likelihood.LIKELY:   (M, H, C, C),
    },
)

profile = Profile("shop", rules=[...], rating_scheme=risk)
```

- `levels` is optional and defaults to `RiskLevel`.
- `cells` has one row per likelihood member. Each row has one cell per impact
  member, ordered by the impact weights, lowest first. A cell is a member of
  the level scale. The size follows the two scales, so a 5×5 matrix is two
  scales with five members each.
- The factors are named `likelihood` and `impact`. A scheme with other factor
  names, more factors or a risk value is a custom scheme (below).
- `matrix(...)` returns a `RatingScheme` whose `rating` is
  `MatrixRating[Likelihood, Impact]` and whose `residual` is
  `MatrixResidual[Likelihood, Impact]`. An entry calls `risk.rating(...)` and
  `risk.residual(...)` as in the example above.
- Lowering turns the rows into the `matrix` step of the vocabulary and reports
  a row of the wrong length, a row for a member of another scale and a missing
  row (`rating scheme 'shop.risk-4x4': the row of Likelihood.RARE has 3 cells,
  Impact has 4 members`). The core checks the step again like any other.

### Custom schemes and the combination vocabulary

A custom scheme is a rating class, a residual class, a level scale and a tree of
combination steps for the level and, optionally, the risk value:

```python
class Exposure(Scale):
    REMOTE = 1
    LIMITED = 2
    MODERATE = 3
    LIKELY = 4
    CERTAIN = 5

class Harm(Scale):
    NEGLIGIBLE = 1
    NOTICEABLE = 2
    SERIOUS = 3
    GRAVE = 4
    DISASTROUS = 5

class AcmeRating(Rating):
    exposure: Factor[Exposure]
    safety: Factor[Harm]
    financial: Factor[Harm]

class AcmeResidual(Residual[AcmeRating]):
    exposure: Factor[Exposure] | None = None
    safety: Factor[Harm] | None = None
    financial: Factor[Harm] | None = None

risk_value = Matrix("exposure", Max("safety", "financial"), cells={...})

acme = composed_scheme(
    "acme.risk-5x5",
    rating=AcmeRating,
    residual=AcmeResidual,
    levels=RiskLevel,
    level=Thresholds(risk_value, below=RiskLevel.NONE,
                     at_least={1: RiskLevel.LOW, 3: RiskLevel.MEDIUM, 5: RiskLevel.HIGH}),
    value=risk_value,
)
```

- `Rating` and `Residual` are dataclass-transform bases: subclasses become
  frozen, keyword-only dataclasses. The factors are the fields of the rating
  class, read from their annotations (`Factor[S]`), so the classes must be
  defined at module level, like schema classes. The residual class has the same
  fields, each optional with the default `None`.
- The scheme ID is any string and has no syntax check, since it only names the
  scheme in messages and reports. Lowering checks that it is a string. A dotted
  name like `acme.risk-4x4` is the convention.
- `composed_scheme(...)` returns a `RatingScheme[AcmeRating, AcmeResidual]`.
  Like `matrix(...)`, it is named after what it builds, which is also its kind
  in the IR (`composed`). Lowering reports a rating class that isn't a `Rating`
  subclass, a field that isn't a `Factor[S]`, residual fields that differ from
  the rating's or have no default, and a step that isn't part of the vocabulary.

The steps, evaluated in the core with integers only, so nothing is rounded:

| Step | Arguments | Result |
|------|-----------|--------|
| a factor name (`"exposure"`) | | The member of that factor's scale |
| `Sum(*steps)` | at least one step | A number: the sum of the arguments; a member counts as its weight |
| `Max(*steps)`, `Min(*steps)` | at least one step | A member if every argument is a member of the same scale (the highest or lowest by weight), otherwise a number |
| `Lookup(step, table)` | a step that gives a member, and a value for every member of its scale | The value: all values are numbers, or all are members of one scale |
| `Matrix(row, column, cells)` | two steps that give members, and one row per member of the row scale with one cell per member of the column scale, by weight | The cell: all cells are numbers, or all are members of one scale |
| `Thresholds(step, below, at_least)` | a step that gives a number (a member counts as its weight), the member for values under every bound, and bounds mapped to members of one scale | The member of the largest bound at or below the value, else `below`. Bounds are inclusive, so there are no gaps |

- `Thresholds` always needs `below`, even where no value can fall under the
  first bound, as in the example above, whose risk values are 1 to 5. The
  core doesn't report an unreachable `below`.
- `level` must give a member of the level scale. `value` must give a number;
  it is the risk value. Without `value`, the scheme has no risk value.
- Every factor of the rating class must be used by `level` or `value`.
- The core validates the tree before evaluation and reports, with the scheme
  ID: unknown factor names, unused factors, a step without arguments (or a
  `Thresholds` without bounds), a `Lookup` or `Matrix` that misses a member or
  has one of another scale, cells
  or values that mix numbers and members or members of different scales, an
  argument of the wrong kind (a number where a member is needed), bounds that
  aren't strictly increasing or map to different scales, a `level` that
  doesn't give a member of the level scale, a `value` that doesn't give a
  number, and sums that could leave the range of a 64-bit integer (computed
  from the lowest and highest weights, so evaluation can't overflow).
- Evaluation of a validated scheme doesn't fail.
- The steps are frozen dataclasses in `threatweaver.rating`. A step object can
  be used several times, as `risk_value` above is used by `level` and `value`.
  Lowering writes it out at each place.

### CVSS

The CVSS schemes rate with the Base metrics of CVSS v3.1 and v4.0. The core
computes the score with the `cvss` crate, maps it to a level and produces the
vector string
([ADR-0028](../adr/0028-cvss-scores-from-the-cvss-crate.md)).

| | CVSS v3.1 | CVSS v4.0 |
|---|---|---|
| Module | `threatweaver.rating.cvss31` | `threatweaver.rating.cvss40` |
| Scheme object and ID | `scheme`, `threatweaver.rating.cvss31` | `scheme`, `threatweaver.rating.cvss40` |
| Classes | `Cvss31Rating`, `Cvss31Residual` | `Cvss40Rating`, `Cvss40Residual` |
| Metrics (spec) | The eight Base metrics (section 2) | The eleven Base metrics (section 2) |
| Score | Base Score (section 7.1) | CVSS-B (sections 1.3 and 8.2) |
| Level | Table 14 (section 5) | Table 22 (section 6) |

`threatweaver.rating` is a package: `rating/__init__.py` holds scales, rating
classes, the vocabulary and the simple and matrix schemes, and each CVSS
version is a submodule of its own. Both versions name their scales alike
(`AttackVector`, `Impact`), so the module keeps them apart, and the generated
files sit apart from hand-written code.

The fields are named after the metrics, the scales after the metric (one
`Impact` scale for the impact metrics), and the members after the metric
values:

- v3.1: `attack_vector` (`AttackVector`: `NETWORK`, `ADJACENT`, `LOCAL`,
  `PHYSICAL`), `attack_complexity` (`AttackComplexity`: `LOW`, `HIGH`),
  `privileges_required` (`PrivilegesRequired`: `NONE`, `LOW`, `HIGH`),
  `user_interaction` (`UserInteraction`: `NONE`, `REQUIRED`), `scope`
  (`Scope`: `UNCHANGED`, `CHANGED`), `confidentiality`, `integrity` and
  `availability` (`Impact`: `HIGH`, `LOW`, `NONE`).
- v4.0: `attack_vector`, `attack_complexity`, `attack_requirements`
  (`AttackRequirements`: `NONE`, `PRESENT`), `privileges_required`,
  `user_interaction` (`UserInteraction`: `NONE`, `PASSIVE`, `ACTIVE`), and
  `vulnerable_confidentiality`, `vulnerable_integrity`,
  `vulnerable_availability`, `subsequent_confidentiality`,
  `subsequent_integrity`, `subsequent_availability` (`Impact`).

```python
from threatweaver.rating.cvss40 import AttackRequirements, AttackVector, Cvss40Rating, Impact, PrivilegesRequired

a.threat(generic.tampering_flow, f_order).rate(Cvss40Rating(
    attack_vector=AttackVector.NETWORK.because("Orders cross the internet."),
    ...,
    vulnerable_integrity=Impact.HIGH.because("An attacker can change any order."),
)).treat(Mitigate(
    "The client signs every order.",
    controls=[order_signing],
    residual=Cvss40Rating.residual(
        privileges_required=PrivilegesRequired.HIGH.because("Changing an order needs the signing key."),
        attack_requirements=AttackRequirements.PRESENT.because("The order must be intercepted in transit."),
    ),
))

# The same rating as a vector string:
Cvss40Rating.from_vector(
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N",
    rationales={"AV": "Orders cross the internet.", "VI": "An attacker can change any order."},
)
Cvss40Rating.residual_from_vector("PR:H/AT:P", rationales={"PR": "..."})
```

- **Score and level.** The score has one decimal. The level follows the
  qualitative severity rating scale of the spec (v3.1 Table 14, v4.0 Table 22,
  the same for both): 0.0 is `NONE`, 0.1 to 3.9 `LOW`, 4.0 to 6.9 `MEDIUM`,
  7.0 to 8.9 `HIGH`, 9.0 to 10.0 `CRITICAL`. The thresholds aren't
  configurable; another mapping is a custom scheme. The level scale is
  `RiskLevel`.
- **Rounding.** v4.0 section 8.2 says only that the score "is rounded to one
  decimal place". The crate adds 10⁻⁶ to the floating-point result and then
  rounds half up, which gives the half-up rounding of the exact value. FIRST's
  web calculator rounds the floating-point result directly. For 522 of the
  104,976 Base vectors that result lies just under the half, and the calculator
  shows 0.1 less, e.g. 8.5 instead of 8.6 for
  `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H`. We use the
  crate as it is and document the difference. None of the 522 vectors gets
  another level. v3.1 rounds up as the spec defines (section 7.1, Appendix A);
  the crate and FIRST's calculator agree on all 2,592 Base vectors.
- **Vector string.** `from_vector` and `residual_from_vector` are class
  methods that return an ordinary rating or residual, with the fields set from
  the vector and the rationales keyed by metric abbreviation. The generated
  module knows the abbreviations, so this is a lookup, not analysis.
  `from_vector` follows the vector string rules of the spec (v3.1 section 6:
  any order; v4.0 section 7: the order of Table 23) and needs every Base
  metric. A metric of another group is accepted with the value `X` (Not
  Defined) and rejected with any other value, since only the Base metrics
  count (see the [roadmap](../roadmap.md)). `residual_from_vector` takes only
  the metrics it changes, without the `CVSS:` prefix. Mistakes raise
  `ModelError` with every problem of the vector, as `Component` does when it
  is created (`CVSS:4.0 vector: metric 'VA' is missing`, `... unknown value
  'Q' of metric 'AV'`, `... metric 'E' isn't supported, only Base metrics
  are`, `... rationale for 'XX', which isn't a Base metric of the vector`).
- **Result.** The core builds the vector string of the factors (in the order of
  the spec), passes it to the crate, and puts the score as the risk value and
  the vector string next to the level in the result. FIRST requires both to be
  published together. The report names CVSS as owned by FIRST and used by
  permission.
- **Residuals** may change any metric. A residual that raises the score is
  reported by `residual-above-rating` (8.8).
- **Generated enums.** The core holds one table per version: metric
  abbreviation, field name, scale name and the values with their abbreviation,
  member name and rank. The checked-in modules `cvss31.py` and `cvss40.py`
  are rendered from it. A Rust test fails if they differ from the rendering
  (`UPDATE_GOLDEN=1` rewrites them, as for the golden IR), and another one
  checks that the crate parses every value of the table. The member values are
  ranks, higher meaning more severe (`AttackVector.NETWORK = 4`); the formula
  constants stay in the crate.
- In the IR, a CVSS scheme is a built-in kind (`cvss-3.1`, `cvss-4.0`) with
  the fixed factors. The core checks that the factors and their scales match
  its table and that the level scale is `RiskLevel` (8.10).

### Residuals and eliminations

- A residual starts from the original factors and replaces the ones it gives:
  `SimpleRating.residual()` keeps the level, `residual(level=...)` replaces it.
  The core computes level and risk value of the result and marks the changed
  factors.
- The residual of `Accept`, and of a `Transfer` without a residual, is the
  original rating.
- The residual of an `Eliminate` without a residual of its own has **no
  factors**, the lowest level of the level scale and no risk value, for every
  scheme. The cause is removed, so there is nothing to rate. Setting every
  factor to its lowest member and computing the level instead would give an
  eliminated threat a residual risk above the lowest level in many matrices.
  An `Eliminate` with a residual is computed like any other residual.
- The core doesn't check that a residual is lower than the rating. The lint
  `residual-above-rating` does (8.8).

### Typing

`Profile`, `Model`, `Assessment` and the entries are generic over the rating
class of their scheme, and a scheme object over its rating and residual
classes:

```python
generic.profile                                  # Profile[Cvss40Rating]
shop = Profile("shop", rating_scheme=risk)       # Profile[MatrixRating[Likelihood, Impact]]
Model("m")                                       # Model[SimpleRating]
Model("m", profile=shop)                         # Model[MatrixRating[Likelihood, Impact]]
Model("m", profile=shop, rating_scheme=simple)   # Model[SimpleRating]
Assessment(model).threat(...)                    # Entry[R] with rate(rating: R)
```

- `composed_scheme(...)` doesn't tie its residual class to its rating class
  in the type: Python can't bound `X` by `Residual[R]` for another type
  variable. A residual class for the wrong rating class is reported by lowering
  (8.6, custom schemes) and, in the entry, by pyright at `treat`.
- `RatingScheme[R, X]` has `rating: type[R]` and `residual: type[X]`.
  `Residual[R]` names the rating class it modifies. `Mitigate[R]` needs a
  `Residual[R]`; `Transfer` and `Eliminate` take an optional one (their type
  parameter defaults to `Any` without a residual); `Accept` takes none.
  `Entry[R].treat` takes a treatment of `R`. `analyze(model, assessment)`
  requires both to have the same `R`.
- Overloads of `Profile` and `Model` pick `R`: from `rating_scheme` if it's
  given, otherwise from the profile, otherwise `SimpleRating`.
- pyright rejects a rating or residual of another scheme, a factor value from
  another scale (also in a hand-built `MatrixRating`), and a residual passed
  to `rate()`. `test_typing.py` checks each case. Lowering checks the scheme
  at runtime, too.
- The views (8.5) aren't generic: `level` is a `Scale`, factor values are the
  members of their scales.
- pyright (strict) is the type checker we test with. mypy and pyrefly are best
  effort: the typing prototype of the rating classes passes both with the same
  errors as pyright, but neither runs in CI. mypy doesn't report misuse after
  `if FlowProps.encrypted:` (it treats the rest as unreachable). A switch to
  pyrefly is on the [roadmap](../roadmap.md).

## 8.7 Profiles

A profile bundles element types, property schemas, asset types, rules, a rating
scheme, lint defaults and report templates
([ADR-0013](../adr/0013-profiles-on-a-standard-agnostic-core.md)). The
worked examples are in
[the work package 3 document](../milestones/v1/profiles.md).

- The core is standard-agnostic. Two built-in profiles share the same STRIDE
  rules: `generic` (`threatweaver.profiles.generic`) rates with CVSS v4.0, and
  `simple` (`threatweaver.profiles.simple`) with the simple scheme (8.6). The
  rule objects live in `threatweaver.profiles.generic`
  (`generic.tampering_flow`, ...), and `simple.profile` holds the same objects,
  so an entry names a threat with them under either profile.
- Standard profiles (e.g. ISO/SAE 21434 with damage scenarios, IEC 62443) are
  Python packages that use the same extension points as users do.
- A model uses at most one profile. Profiles can't be combined. A model without
  a profile has no rules and rates with the simple scheme, which keeps minimal
  models and tests short.
- A profile has an `id`, its `rules`, a `rating_scheme` (the simple scheme if
  none is given), `lints` (a `LintConfig`, 8.8) and a `template`, a directory
  with a report template (8.9) or none. Element types, property schemas and
  asset types are classes that the profile's package exports; the profile
  doesn't list them.
- A profile prescribes a rating scheme (`Profile(..., rating_scheme=...)`). A
  model replaces it with `Model(..., rating_scheme=...)`, with or without a
  profile
  ([ADR-0012](../adr/0012-pluggable-rating-schemes-with-factor-based-residual-risk.md)).
  The profile's lint threshold `untreated_risk_above` then may not fit the
  model's level scale (8.8).

### The rule set of `generic`

The rules follow STRIDE per element: external entity S and R, process S, T, R,
I, D and E, data store T, R, I and D, data flow T, I and D (Hernan, Lambert,
Ostwald, Shostack, "Uncover Security Design Flaws Using the STRIDE Approach",
MSDN Magazine, 2006; Shostack, "Threat Modeling: Designing for Security",
Wiley, 2014, Appendix B, Table B-0). The book marks the repudiation of a data
store as applicable when the store holds logs. `generic` has it anyway, as a
reminder.

| Element | Rules (the category letter is in the ID) | Condition |
|---------|------------------------------------------|-----------|
| `ExternalEntity` | `STRIDE.S.external-entity`, `STRIDE.R.external-entity` | none |
| `Process` | `STRIDE.S.process`, `.T.`, `.R.`, `.I.`, `.D.`, `.E.` | none |
| `DataStore` | `STRIDE.R.data-store` | none |
| `DataStore` | `STRIDE.T.data-store` | an asset in `data` with `integrity >= MEDIUM` |
| `DataStore` | `STRIDE.I.data-store` | an asset in `data` with `confidentiality >= HIGH` |
| `DataStore` | `STRIDE.D.data-store` | an asset in `data` with `availability >= MEDIUM` |
| `Flow` | `STRIDE.T.flow` | not encrypted, and the flow crosses a boundary |
| `Flow` | `STRIDE.I.flow` | not encrypted, and an asset in `data` has `confidentiality >= HIGH` |
| `Flow` | `STRIDE.D.flow` | an asset in `data` with `availability >= MEDIUM` |

- A rule without a condition is a **reminder**: one threat per element of its
  type, since nothing in the model can rule it out. The user triages it
  (`not_applicable`, with the reason) or removes the rule in a derived profile.
  The description of `STRIDE.R.data-store` says that it applies only if the
  store holds logs.
- A condition lets the model rule a threat out. A missing value is unknown
  (ADR-0005): an asset without the level gives an undecided threat, a store or
  flow without assets none.
- The IDs are `STRIDE.<letter of the category>.<element type>`, the Python
  names `<category>_<element_type>` (`spoofing_process`, `tampering_flow`,
  `disclosure_data_store`, `denial_of_service_flow`,
  `elevation_of_privilege_process`). They have no `addressed_by`, so the
  STRIDE default of 8.4 gives each threat its relevant controls.
- The set leaves out some threats on purpose: elevation of privilege on data
  stores and flows, which isn't in the chart, and threats of a trust boundary
  itself, since threats belong to DFD elements.
- The built-in profiles need no properties besides those of `FlowProps`
  (`encrypted`), the assets and the derived `crosses_boundary`. The property
  schemas of the other element types stay empty.
- **What a user can rely on** ([ADR-0029](../adr/0029-derived-profiles-and-the-generic-rule-set.md)):
  from 1.0 the ID, target type and category of a rule of `generic` never
  change, and no rule is removed before 2.0. A minor version may add rules and
  change conditions, titles and descriptions, since both change which threats
  a model has, so the changelog lists them. A patch version changes none. A
  user who needs a fixed behavior replaces the rule in a derived profile.
- The built-in profiles set the lint `untreated-risk-above` to `warn` with the
  threshold `RiskLevel.HIGH`. `RiskLevel` is the level scale of the simple
  scheme and of CVSS (8.6), so it fits both.

### Deriving and overriding

Users can create their own profiles, or start from an existing profile and
override parts of it:

```python
profile = generic.profile.derive(
    "shop",
    add=[no_audit_logging],                    # rules the parent doesn't have
    replace=[tampering_unencrypted_flow],      # same ID as a rule of the parent
    remove=[generic.repudiation_data_store],   # rules, or rule IDs
    rating_scheme=acme_risk,                   # KEEP (the default), None or a scheme
    lints=LintConfig({Lint.UNTREATED_RISK_ABOVE: LintLevel.DENY}),
    template=Path(__file__).parent / "shop",   # KEEP, None or a directory
)
```

- `derive` returns a new profile and leaves the parent unchanged. It removes,
  then replaces, then adds. A replacing rule takes the place of the old one
  and may have another target, category and condition: the ID is what
  assessment entries refer to. An entry that names a rule by object needs the
  object that is in the model's profile (8.5), so after a replacement it
  names the new rule or uses the ID string.
- A rule ID that the parent has can't be added (the problem names `replace`),
  and one it doesn't have can't be replaced or removed. A rule object in
  `remove` must be the one of the parent. An ID named twice, or an item that
  isn't a rule, is a problem. `derive` collects the problems and raises one
  `ModelError`.
- `rating_scheme` and `template` take `KEEP` (the default, unchanged) or a
  value; `None` is the simple scheme and no template, as for `Profile(...)`. The
  parent's `untreated_risk_above` stays if it is a member of the new scheme's
  level scale. Otherwise it is dropped, and the lint goes back to `allow` with
  it, unless `lints` sets a level: the threshold was written for the old scale,
  and `warn` without a threshold would make every analysis with the new profile
  fail. The user turns it on with a level and a threshold in `lints` (or on the
  model). `untreated-risk-above` at `warn` or `deny` needs a threshold (8.8).
- `lints` is merged over the parent's configuration: a level that is given wins
  for its lint, the others stay, and `untreated_risk_above` replaces the
  parent's if given. A level of the parent can be changed, but not taken back.
- `KEEP` is in `threatweaver.profiles`. A `template` that is no path (also
  in `Profile(...)`) is a `ModelError`.
- The result is an ordinary `Profile` and lowers like one: derivation adds
  nothing to the IR (8.10).

### The template

A profile with a `template` has a report template that `Analysis.report` uses
when it is given no `template=` of its own. An explicit `template=` wins, so
customization stays possible, and `derive(template=None)` gives a profile that
uses the default template. A profile package ships the directory as package
data in its wheel and passes `Path(__file__).parent / "template"`. A relative
path is relative to the working directory when the report is made. The
directory is checked when the report is made, with the errors of 8.9. The
built-in profiles have none and use the bundled default template.

## 8.8 Lints (Checks)

Lints are named checks over model and assessment. Each lint has a stable ID and
a level: `allow`, `warn` or `deny`
([ADR-0021](../adr/0021-configurable-lints.md)).

| Lint ID (initial set) | Default | Finds |
|-----------------------|---------|-------|
| `missing-required-property` | deny | Required properties without a value (neither set nor a default), on elements and assets, including the properties of asset subclasses |
| `unassessed-threat` | warn | Threats in status *identified*, one finding per threat. Without an assessment, or with one that has no entry, a single finding with their number (below) |
| `orphaned-assessment` | warn | Assessment entries without a threat (except eliminations), and duplicates whose original isn't a threat |
| `eliminated-threat-still-present` | warn | `Eliminate` entries whose threat is still generated |
| `unvalidated-assumption` | warn | Assumptions with status *unvalidated* |
| `treatment-relies-on-invalid-assumption` | deny | Treatments that reference an *invalid* assumption, on threats and eliminated threats. Orphaned entries are skipped |
| `disconnected-element` | warn | Elements without any flow. Flows are not elements in this sense |
| `flow-without-data` | warn | Flows that carry no asset |
| `factor-without-rationale` | warn | Rated factor values (original or residual) without a rationale: one finding per rating and one per residual, which lists all its factors without a rationale in the order of the scheme (`threat 'X': the rating factors 'attack_complexity', 'user_interaction' have no rationale`; with one: `threat 'X': the residual factor 'level' has no rationale`). A residual the core computes (the default of `Eliminate`, or of `Transfer`) isn't checked, since the user didn't write it |
| `unverified-treatment` | allow | `Mitigate`, `Transfer` and `Eliminate` treatments in status *treated*, i.e. not yet verified. `Accept` can't be verified and is never reported |
| `untreated-risk-above` | allow | Threats in status *rated* (rated, no treatment, no triage) whose risk level is at or above the configured level. Unrated threats are `unassessed-threat`'s business |
| `residual-above-rating` | warn | Residual risk above the original rating: a higher level, or the same level and a higher risk value if the scheme has one (a CVSS score of 7.5 after 7.3). It can be intended, e.g. when a treatment increases the attack surface, and is then explained in the rationale |
| `mitigation-without-control` | warn | `Mitigate` treatments that reference no control |
| `paired-flows-not-opposite` | warn | Request/response pairs whose flows don't run in opposite directions, i.e. the source of one isn't the destination of the other. One finding per pair, listing both flows in `elements` and naming both in the message |
| `lint-config-not-applicable` | warn | A lint setting that doesn't fit the model and is therefore ignored: the profile's `untreated_risk_above` on another level scale than the model's scheme, after the model replaced the profile's scheme (8.7), while `untreated-risk-above` isn't `allow`. One finding, which names no IDs |

The core has a registry of these lints (`src/lint.rs`): ID, default level and
the check, sorted by ID. IDs are a public interface and don't change. The
checks are declarative and run in the core with the interpreter lock released,
after the assessment is merged. There are no callbacks into Python
([ADR-0005](../adr/0005-declarative-rules-without-python-callables.md)). Every
check collects all its findings.

`factor-without-rationale` has one finding per rating and not per factor, since
a CVSS rating has eight or eleven factors. These cases have no lint, since they
can be intended: a `Mitigate` whose residual changes nothing, and a pair whose
flows belong to two components or carry different data.

SR-CHK-03.4 asks for unvalidated and invalid assumptions. An invalid
assumption is reported through the treatments that rely on it (SR-ASM-08.2).
One that no treatment references has no lint, since nothing depends on it.
The report shows the status of every assumption (8.9).

Manual threats are threats like any other for the lints: `unassessed-threat`,
`orphaned-assessment` and the others treat them the same way, and a finding
names the threat and its element as usual. No lint is specific to them.

### Levels

- A level is `allow`, `warn` or `deny`. A lint at `allow` isn't evaluated at
  all, so it costs nothing and has no findings.
- The levels come from four layers, and a later layer wins per lint: the default
  of the core (table above), the profile (`Profile(..., lints=LintConfig(...))`,
  [ADR-0013](../adr/0013-profiles-on-a-standard-agnostic-core.md)), the model
  (`Model(..., lints=LintConfig(...))`) and the analysis call (`analyze(model,
  assessment, lints=LintConfig(...))`). The `generic` and `simple` profiles set
  `untreated-risk-above` to `warn` with the threshold `RiskLevel.HIGH` (8.7).
- `LintConfig(levels, *, untreated_risk_above=None)` is a frozen dataclass in
  `threatweaver.lints`. `levels` maps a lint to a `LintLevel` (`ALLOW`, `WARN`
  or `DENY`). The keys are members of the `Lint` string enum or plain ID
  strings; the enum protects against typos in pyright. `untreated_risk_above`
  is a member of the level scale of the rating scheme, the lowest level
  `untreated-risk-above` reports. It is needed as soon as that lint isn't
  `allow`.
- A model can replace its profile's scheme, and the profile's
  `untreated_risk_above` may then be a member of another level scale. In that
  case `untreated-risk-above` doesn't run, and `lint-config-not-applicable` says
  so (`untreated-risk-above doesn't run: its threshold 'model.AcmeLevel.HIGH'
  from the profile 'acme' isn't on the level scale
  'threatweaver.rating.RiskLevel' of the scheme 'threatweaver.rating.simple'`).
  If `untreated-risk-above` is `allow`, nothing would run anyway, and there is
  no finding. The built-in profiles set it to `warn`, so a custom scale on a
  built-in profile gets the finding until the model sets a threshold. The
  model or the call can set a threshold that fits.
  A threshold of the wrong scale set by the model or the call is a problem, as
  before, since it was written for this model. So is a profile whose threshold
  doesn't fit its own scheme: lowering reports it, since it knows both (`profile
  'acme': untreated_risk_above RiskLevel.HIGH is not on the level scale
  AcmeLevel of its scheme 'acme.risk-4x4'`). The scheme, profile and scales are
  those of the [worked example](../milestones/v1/rating-schemes.md) (variations
  15 and 26).
- The front end merges the layers (a dictionary merge, no analysis) and lowers
  the result into the key `lints` of the IR (8.10), with the layer that set
  `untreated_risk_above`. The core finds unknown lint IDs, unknown levels, and a
  risk level from the model or the call that isn't a variant of the scheme's
  level scale, as validation problems. They come back as `ModelError` with the
  other problems. `untreated-risk-above` with a level other than `allow` and no
  risk level is a problem, too.

### Findings and deny

- A finding carries the lint ID, its level, a message that names the IDs
  involved, and the IDs it concerns, split in `elements`, `assets` (they
  have their own ID namespace), `assumptions` (likewise) and
  `threats`. Each list is sorted.
  Findings about threats name the threat and its element. The element of an
  orphaned entry and of an eliminated threat that isn't generated can be gone
  from the model, so these findings name the threat only.
- `unassessed-threat` has one finding per threat once the assessment has an
  entry, also an orphaned one: `threat 'X' is identified: the assessment has no
  valid entry for it`. On a first run nothing is assessed yet, and a finding for
  each threat would hide the ones that say something about the model. `analyze`
  without an assessment, or with an `Assessment` without entries, therefore
  gives a single finding: `37 threats are identified: there is no assessment
  yet`. It names no IDs, since it concerns every threat of `Analysis.threats`.
  At level `deny` it fails like any other finding. A model without threats has
  none.
- `unvalidated-assumption` has one finding per assumption, which names only
  the assumption: `assumption 'vpn-only' is unvalidated`.
  `treatment-relies-on-invalid-assumption` has one finding per treatment, which
  names the threat (and its element), and all the invalid assumptions it
  relies on: `threat 'X': the 'mitigate' treatment relies on the invalid
  assumption 'vpn-only'` (with two or more: `the invalid assumptions 'a',
  'b'`).
- Findings are sorted by lint ID, then by their threat IDs, assumption IDs,
  asset IDs, element IDs and message, so they don't depend on the order of
  the IR. They are read through `Analysis.lints`, a tuple of `LintFinding`
  (8.10).
- `analyze` raises `LintError` if any finding has the level `deny`, unless it
  is called with `raise_on_deny=False`. The default makes CI runs fail
  (SR-CHK-04). The error carries `findings` (all findings at level `deny`) and
  `analysis` (the complete result, so warnings and the report stay
  available). With `raise_on_deny=False`, `analyze` returns the analysis, and
  `deny` findings keep their level in `Analysis.lints` and in the report.
- Lints only run on a valid model. A problem that validation finds raises
  `ModelError` first. Lints are no hard errors, so incomplete models can be
  analyzed, and a rule sees an unset required property as unset
  ([ADR-0005](../adr/0005-declarative-rules-without-python-callables.md)).
- The report lists the findings in its lint summary (8.9), whatever the level.

## 8.9 Reporting

Reports are PDFs compiled by an embedded Typst compiler
([ADR-0014](../adr/0014-pdf-reports-with-embedded-typst.md)).

### Entry point

```python
analysis.report(
    path=None, *, template=None, fonts=(), creation_date=None,
    language="en", pdf_ua=True, diagram_risk_colors=False,
) -> bytes
```

- It returns the PDF as bytes and also writes it to `path` if one is given. The
  front end only passes the options to the core and writes the file. It holds no
  report logic (8.10).
- `template` is a directory whose entry point is `main.typ`, `fonts` are extra
  font files or directories of font files, tried before the bundled fonts.
  Both are the only parts of the file system a report reads. Without
  `template`, the report uses the template of the model's profile (8.7), and
  without that the bundled default. An explicit `template` always wins.
- `creation_date` (a `date`, today if omitted) is the date in the PDF and what
  `datetime.today()` returns in the template. The core never reads the clock,
  so the same analysis, options and date give byte-identical PDFs. Typst's
  caches are cleared after each report, so earlier reports in the process don't
  matter either.
- `language` (a two or three letter code) sets the language of the document.
  The default template is in English whatever it says.
- `pdf_ua` checks the PDF against PDF/UA-1 and fails if it doesn't conform. The
  default template does. A custom template that doesn't (no title, a diagram
  without alt text) needs `pdf_ua=False`.
- `diagram_risk_colors` colors the overview diagram by risk (see
  [Colors and charts](#colors-and-charts)). It never fails: a model without
  ratings has a white diagram and a legend that says so, and one that is too
  large for the diagram has the usual notice.
- The core builds the report with the interpreter lock released. Problems come
  back as a `ReportError` that carries every message in `problems`: an unusable
  template directory or font, a language that isn't a code, and every error
  Typst reports for a template as `file:line:column: message`. A template
  can't panic the process.

### Data model, diagram and template

- The core builds a **report data model** from the analysis result it holds.
  It's passed to Typst as the virtual file `data.json` next to `main.typ`, and
  it is meant as the basis of the JSON export planned after v1 (SR-RPT-07), so
  it holds facts and no presentation, with one exception (the diagram below).
  Every list is sorted by ID, and threats, eliminated threats and orphans keep
  the order of the analysis, so the data doesn't depend on the order of the IR.
  The shape (`src/report/data.rs`, `format_version` 9):

  | Key | Content |
  |-----|---------|
  | `model`, `profile`, `rating_scheme` | ID, name and description of the model, the profile ID, and the scheme: `id`, `kind` (`composed`, `cvss-3.1` or `cvss-4.0`), the levels of its risk scale, lowest first, its `factors` (`name`, `scale` and the scale's variants, lowest first), `has_value` (whether it computes a risk value), `level_is_factor` (whether the level is a factor as it was rated, not computed from the factors), and `matrix` if its level is a `Matrix` step over two factors (`row` and `column` factor, `cells` as level variants, rows and columns lowest first), otherwise `null` |
  | `boundaries`, `components`, `assets` | Each with `id`, `name`, `description`. Boundaries add `parent`, `depth` and their `elements`, components `parent` and their `elements`, `controls` and `assets` (the IDs they own), assets their `props`, their owning `component` and the flows and data stores that carry or hold them, and the elements that name them (`elements`) |
  | `elements` | Elements and flows: `kind` (`external_entity`, `process`, `data_store`, `flow` or `other`), `types`, `props` (all properties of the schema, `null` if unset), `component`, `boundary`, `controls`, the IDs of its named `assets`, the IDs of its `threats`, and `highest_level`, the highest risk level of its rated threats after treatment (`null` if none is rated). Flows add `flow` (`source`, `destination`, `data`, `pair`, `crosses_boundary`), data stores their `store` assets |
  | `controls` | `id`, `name`, `description`, `kinds`, `evidence`, `component`, `state` (planned or implemented), the `elements` it is attached to and the threats it `mitigates` |
  | `assumptions` | As in 8.10: `id`, `name`, `description`, `status`, the related `elements`, `boundaries`, `assets` and `controls`, `evidence` and the `threats` whose treatment relies on it |
  | `threats` | The threats as in 8.10 (rule, `manual`, rendered title and description, status, controls, `relevant_controls`, `affected_assets`, `relies_on_invalid_assumption`, triage, rating, treatment with the IDs of its `assumptions`, residual, verification; a rating or residual has its factors with `changed`, the level, `value` and `vector`) plus `open` (neither `complete` nor `closed_by_triage`, as `statistics` counts them), `element_name` and `element_kind` |
  | `eliminated`, `orphans` | As in 8.10 |
  | `lints` | The lint summary, facts only: `counts` (`deny`, `warn` and `total` findings), `by_lint` (every lint of the core sorted by ID, with `level`, `default` and the number of `findings`; a lint at `allow` wasn't evaluated and has none) and the `findings` as in 8.10 (`lint`, `level`, `message`, `elements`, `assets`, `assumptions`, `threats`) |
  | `statistics` | Threats by status and by treatment, how many threats are `manual`, how many are `complete` (verified, or accepted, which can't be verified), `closed_by_triage` (triaged) and `open` (the rest, so the three add up to the threats), the undecided ones, the counts of eliminated threats and orphans, for each risk level the number of rated threats before (`initial`) and after treatment (`residual`, a threat without a residual keeps its rating), and the assumptions by status (`unvalidated`, `validated`, `invalid`) |
  | `rules` | The rules of the profile with category, target type, the unrendered title and description templates, references and how many threats each produced. Manual threats aren't rules and aren't listed here |
  | `diagram` | See below |

  Version 2 added `lints`, version 3 `assumptions`, the assumptions of
  treatments, `relies_on_invalid_assumption`, the `assumptions` of findings and
  the assumption counts of `statistics`, version 4 `manual` on threats and
  `statistics.manual`, version 5 the `kind`, `factors`, `has_value` and `matrix`
  of `rating_scheme` and the `value` and `vector` of ratings, version 6 the
  `kinds`, `evidence` and `component` of controls, the `component` of assets,
  the `controls` and `assets` a component owns, the named `assets` of elements,
  and `relevant_controls` and `affected_assets` of threats, version 7 the
  `highest_level` of elements and the `colored_dot` and `edge_levels` of the
  diagram, version 8 the `open` of threats and the `level_is_factor` of
  `rating_scheme`. Since version 9, the `assumptions` of a treatment are IDs and
  no longer copies of the entries in `assumptions`. The default template doesn't show `component`, since the ID
  of a control or asset starts with the path of its owner, or `open`. Custom
  templates can use them.
- The core generates the **DOT** text of the overview diagram (boundaries as
  nested clusters, element types as shapes: box for external entities, ellipse
  for processes, cylinder for data stores, hexagon for other types, flows as
  edges). The vendored **diagraph** package lays it out and renders it inside
  Typst, using Graphviz compiled to WebAssembly. No system Graphviz is needed.
  The DOT always sets `newrank=true`, since Graphviz fails to lay out flows
  between nested clusters otherwise, and the template renders with
  `fail-on: "error"`, so a failed layout fails the report instead of drawing a
  broken diagram. Boundaries without elements are left out, since Graphviz
  can't draw an empty cluster.
- The overview diagram is limited to 100 elements (everything but flows) or
  200 flows, whichever is reached first. Layout in WebAssembly is slow and runs
  out of memory for larger graphs, which are hard to read anyway. Above the
  limit, the `diagram` of the data has `status` `too_large` and no DOT, and the
  report shows a notice naming both counts (see the
  [spike](../spikes/typst-report.md)). A model without elements has the
  status `empty`. The key holds the counts and the limit, the DOT, and the
  texts for the diagram (`node_labels`, `cluster_labels`, `edge_labels`).
- User text (names, rendered titles and descriptions) reaches Typst only as
  JSON data, so it's never parsed as markup and needs no escaping. The DOT
  holds only generated text: element IDs (validated in the core), flow IDs as
  edge labels and generated cluster names (`cluster_0`, ...), since the syntax
  of boundary IDs isn't checked. The template passes the names to diagraph as
  `labels`, `clusters` and `edges` (as `text(name)`), with `math-mode: "text"`
  so they aren't evaluated as math. diagraph addresses an edge by its endpoints
  and its index among the edges between them, so `edge_labels` lists the flow
  names in the order of the edges in the DOT.
- The core knows the risk levels, but the colors belong to the palette of the
  template. So the diagram has the DOT a second time as `colored_dot`, a list of
  pieces. A piece is DOT text, or the level whose color belongs there:
  `{"fill": "HIGH"}` for an element and `{"line": "HIGH"}` for a flow. The
  template replaces the levels by colors and joins the list, and never edits
  or writes DOT. `edge_levels` has the levels of the flows in the shape and
  order of `edge_labels` (`null` if none of its threats is rated), so two flows
  between the same elements keep their own.
- The core implements Typst's file-access interface (`World`,
  `src/report/world.rs`): virtual files, bundled fonts, the bundled default
  template and the vendored packages. Report generation needs no network
  access, uses no system fonts and reads no files besides a custom template
  directory and extra fonts. A template can only read inside its directory:
  `..` is rejected, and a symbolic link that leads out of it is refused.
  The bundled fonts are Libertinus Serif, Source Sans 3 and DejaVu Sans Mono
  (7.2). There is no math font, so a template that sets math falls back to
  text fonts.
- The **default template** is a complete report and doubles as an example. Its
  entry point `resources/templates/default/main.typ` is a few lines: it imports
  the package `@threatweaver/default-report:0.1.0` (`resources/packages/`),
  reads `data.json` and calls the sections in the order below. The package has
  the styling, one function per section, and the
  [building blocks](#building-blocks) the sections are made of:

  | Section function | Content |
  |------------------|---------|
  | `scope-section` | Title, model, profile, rating scheme (its factors, unless the level itself is rated, the matrix as a table with colored levels if it has one, and for CVSS the note that CVSS is owned by FIRST and used by permission), size, the number of threats (and how many of them were added manually), and the assumptions: their number by status and a table with ID, name, status, what they relate to and the threats that rely on them |
  | `diagram-section` | The system overview diagram, colored by risk on request, or the notice |
  | `elements-section` | Tables of trust boundaries, elements, flows and assets. The two flows of a request/response pair follow each other and name their counterpart (a column that is only there if a flow is paired). The asset table says "Carried, held or named by" if an element names an asset |
  | `status-section` | Mitigation status: how many threats are settled (complete or closed by triage) and how many are open, with a progress bar, counts by status and treatment and the risk before and after treatment with bars, and the risk matrix as heat maps if the scheme has one |
  | `threats-section` | The threats of each element with status and risk (level and risk value). Manual threats are marked |
  | `details-section` | Per threat: rating (the factors with their values and, if given, rationales, only the rationale if the level itself is rated, level, risk value, vector), treatment with the assumptions it relies on (an invalid one is marked), the affected assets, the relevant controls and then the other controls of the element, residual risk (the factors the treatment changed are marked, with their rationales, next to the recomputed level and value), verification, triage. A manual threat says so |
  | `controls-section` | Controls with their kinds, evidence (columns that are only there if a control has any), state, where they are attached and what they mitigate |
  | `lints-section` | Lint summary: the number of findings per level, every lint with its level (a lint at `allow` is marked as not evaluated) and the findings, those at level `deny` first, with the IDs they concern (threats, elements, assets and assumptions) |
  | `eliminated-section` | Eliminated threats with the assumptions they rely on, and the assessment entries that name no threat (orphans) |
  | `rules-section` | Rules with category, target and number of threats |

  The status comes before the threats, so that the state of the threat model is
  easy to find.

  Counts in the text are correct in singular and plural ("1 finding", "2
  findings").
- Users select a custom template directory and optionally additional fonts. A
  custom `main.typ` imports the sections and blocks it wants from the same
  package, writes its own, or ignores them. A template is code that runs during
  report generation, so only templates from trusted sources should be used. A
  template that loads a crafted CSL citation style can make report generation
  hang or run out of memory (see 8.13). The default template and the
  docstring of `Analysis.report` say so.
- The default template sets the document title and language and uses tables
  with header rows, headings and alt text for the diagram, so the tagged PDF
  passes PDF/UA-1 validation (SR-RPT-08). The validation is on by default.
  Typst's own validator is the check we rely on. It doesn't cover
  everything, and no external validator (veraPDF) is run, which is enough for
  the goals of v1.

### Colors and charts

- No meaning is carried by color alone (SR-RPT-08): every colored thing also has
  its name or number as text.
- The color of a risk level comes from its **rank** in the scale, since a scheme
  can have any levels: a ramp from pale yellow over orange and red to burgundy.
  It gets darker with every level, so the order survives a grayscale print and
  color blindness. The same name can have different colors in two schemes, e.g.
  the lowest of four levels and the second of five.
- Text on a colored background is black or white, whichever has the higher
  contrast, which is always at least 4.5 to 1. Typst's validator doesn't check
  contrast.
- Risk levels are colored in the threats and details sections, in the matrix of
  the scope and in the status section. The ramp is for risk only: bars that
  don't show a risk level and the levels of lint findings use a blue accent
  color.
- The status section has a progress bar (complete, closed by triage, open),
  bars in the tables by status, by treatment and of the risk before and after
  treatment, and, if the scheme has a matrix, the matrix as two heat maps with
  the number of threats per cell, before and after treatment. A full bar stands
  for all threats in every table.
- The rows and columns of the heat maps have the same order as in the scope. A
  rating without factors (an elimination) has no cell, and a line below the maps
  says how many threats that concerns, so that the numbers add up with the risk
  table. The maps are next to each other if every name fits its cell, otherwise
  one below the other. Without a rated threat, a sentence replaces the maps.
- Long names of levels, factors and their values wrap in the risk matrix, the
  heat maps, the risk table and the threats section: after an underscore or, if
  that isn't enough, anywhere. The list of levels in the scope and the threat
  details don't do that, so a single word that is longer than a line runs off
  the page there.
- The bars and heat maps are tables that contain the numbers. The progress bar
  is a figure with a text alternative.
- Sections that use colors take a `palette` argument. The package exports
  `color-palette`, the default, and `gray-palette`. A custom template passes
  another one, or changes single colors:

  ```typst
  #status-section(data, palette: gray-palette)
  #status-section(data, palette: (..color-palette, bar: rgb("#00594f")))
  ```

  The `levels` of a palette are two or more stops, which have to get darker. The
  text on them is black or white by itself.
- `Analysis.report(diagram_risk_colors=True)` colors the overview diagram; the
  default is `False`. Elements (their fill) and flows (their arrow) with a rated
  threat get the color of their highest level after treatment, their labels name
  the level, and a legend appears. Pale colors are darkened on arrows to a
  contrast of at least 3 to 1 on white, so the arrows of the lowest levels can
  look alike, and the label tells them apart. The arrows are only a little
  thicker than the black ones, since thick ones hide the arrowheads of others.
- Elements without a rated threat stay white and flows black, and the legend
  says that this means "not rated", not "safe". It also says that the color
  counts rated threats only: an element with one `MEDIUM` threat and six that
  aren't rated has the color of `MEDIUM`.
- The option reaches the template as `language` does
  (`sys.inputs.diagram-risk-colors`, a boolean). `diagram-section` and the block
  `overview-diagram` read it, also in a custom template. Their argument
  `risk-colors` (`true` or `false`) wins over the option.

### Building blocks

A block is a function that shows one part of the report. Custom templates place
it wherever they want, and the sections of the default template are built from
the same blocks.
[`examples/templates/status-report/`](../../examples/templates/status-report/main.typ)
is a complete template made of them.

```typst
= Management summary
#progress(data)
#risk-chart(data, palette: gray-palette)

= Open work
#threat-details(data, filter: threat => threat.open)
```

- Every block takes the report data as its first argument. The ones marked with
  a "P" also take a `palette`.
- A block draws no heading and no page break. The exceptions are
  `threats-by-element` with a heading for each element and `threat-details` with
  one for each threat. Their level is the argument `level`. PDF/UA-1 doesn't
  allow a report to skip a level, so the default of 2 needs a heading of level 1
  before it.
- Without data, a block shows a sentence instead of an empty table.
- A block ends its paragraph, so the text of the next one starts a new
  paragraph.
- A block says nothing about other parts of the report, since it can't know
  whether they are there. Three sentences of the default report do that (the
  tables that follow the diagram, in its text alternative and in the notice for
  a large model, and the risk table above the heat maps), so only the sections
  have them.
- The look of the tables and the fonts come from `report-style`.

| Block | | Content | Without data |
|-------|---|---------|--------------|
| `scope-facts` | | Model, report date, profile, rating scheme, size, number of threats and of assumptions | |
| `rating-scheme` | P | The factors with their values, whether ratings have a risk value, the note about CVSS, and the matrix with colored levels | If the level is a factor as it was rated and there is no value: a sentence that says so, with the levels |
| `assumption-table` | | The assumptions with status, what they relate to and the threats that rely on them | "The model has no assumptions." |
| `overview-diagram` | P | The data flow diagram with its legend. `risk-colors` works as in `diagram-section` | The sentence for a model without elements, or the notice for one that is too large |
| `boundary-table` | | The trust boundaries | "The model has no trust boundaries." |
| `element-table` | | The elements except flows | "The model has no elements." |
| `flow-table` | | The data flows, pairs next to each other | "The model has no data flows." |
| `asset-table` | | The assets | "The model has no assets." |
| `progress` | P | How many threats are settled, complete, closed by triage and open, as a sentence and a bar | "No threats were identified." |
| `status-chart` | P | The threats by status, with bars | "No threats were identified." |
| `treatment-chart` | P | The threats by treatment, with bars | "No threats were identified." |
| `risk-chart` | P | The threats per risk level before and after treatment, with bars | "No threats were identified." |
| `risk-heat-maps` | P | The risk matrix before and after treatment with the number of threats per cell | "No threat is rated yet.", or "The rating scheme has no risk matrix." |
| `threats-by-element` | P | The threats of all elements that have any: a heading and a table with status and risk for each element | "No threats were identified." |
| `threat-table` | P | The same table for a single element, without a heading: `threat-table(data, "orders/api")` | "No threat was identified for this element." |
| `threat-details` | P | The details of all threats, or of those `filter` selects | "No threats were identified.", or "No threat matches the filter." |
| `control-table` | | The controls | "The model has no controls." |
| `lint-summary` | | The number of findings per level, as a sentence | "No lint finding." |
| `lint-table` | | Every lint with its level and number of findings | |
| `lint-findings` | P | The findings, those at level `deny` first | "Every lint that was evaluated found nothing." |
| `eliminated-table` | | The eliminated threats | "No threat was eliminated." |
| `orphan-table` | | The assessment entries that name no threat | "Every assessment entry names a threat." |
| `rule-table` | | The rules with the number of their threats | "The model has no rules." |

- `status-chart`, `treatment-chart` and `risk-chart` say below the table what a
  full bar stands for. `legend: false` leaves that out, e.g. to say it once for
  several charts.
- The `filter` of `threat-details` is a function. It gets a threat as it is in
  `threats` of the report data and returns whether to show it. For the most
  common filter, each threat says whether it is `open`: neither complete
  (verified or accepted) nor closed by triage, as `statistics.open` counts them.
  This is version 8 of the report data format.
- `threat-table` fails for an element ID the model doesn't have, and the
  `ReportError` names it. Calling it in a loop over all elements is slow for a
  large model, since Typst hashes the arguments of every call, and a block gets
  the data of the whole report. `threats-by-element` sorts the threats once.
- The charts always cover all threats. Their numbers come from the statistics of
  the core.
- The names in the table, the sections, `report-style` and the palettes are the
  interface of the package. Everything else in it is internal and not exported.

### Other Typst packages

A template can import the bundled packages only, since a report never downloads
anything. To use another package, e.g. lilaq for plots, copy it and every
package it imports into the template directory, and change their `@preview/...`
imports to paths in that directory (`/vendor/zero/src/zero.typ`). WebAssembly
modules inside a package work the same way. No plotting package is bundled
(decision 7 of the [v1 milestone](../milestones/v1/README.md#decisions)).

## 8.10 Python/Rust Boundary

- The Python front end holds no analysis logic. It builds the IR and calls the
  core **once** per analysis. The core keeps the result and returns an opaque
  handle (`Analysis`). Reports and other follow-up calls pass only this handle
  and don't send the model again. Python reads results through read-only views.
- Python object references are resolved to IDs during lowering. The IR is
  versioned so the two sides can be checked for compatibility.
- The core releases the Python interpreter lock during analysis and report
  generation. Rule evaluation can be parallelized (e.g. with rayon).
- The native module's API is small and has hand-written type stubs. The public
  API lives entirely in the typed Python front end.
- `threatweaver.analyze(model, assessment=None)` lowers the model and the
  assessment into one IR document, passes it as a JSON string to
  `_core.analyze` and wraps the returned handle. The core parses and validates
  the IR, evaluates the rules, merges the assessment and keeps the result.
  Python reads it through read-only views (`Analysis.threats`, `eliminated`,
  `orphans`, see 8.5). The GIL is released during parsing, validation,
  evaluation and the merge, and the handle reads release it as well.
- If the core finds problems, `_core.analyze` raises `ValidationError` with the
  list of problems as `args[0]`, and `analyze` raises them as `ModelError`.
- `analyze(model, assessment=None, *, lints=None, raise_on_deny=True)` also
  takes the lint levels for this call (8.8). The core runs the lints after the
  merge and keeps the findings on the handle. If any finding has the level
  `deny`, `analyze` raises `LintError` (`findings`, `analysis`), unless
  `raise_on_deny` is false. Raising is the only thing the front end does with
  the findings. It doesn't check anything itself.

### Lowering and the IR

`threatweaver._lower.lower(model, assessment=None, lints=None)` converts a
model, its profile, the assessment and the lint levels into the IR (version 7),
a JSON-compatible dict. Everything that needs Python object identity happens
here, so the core only sees IDs.

Lowering collects what the model reaches, builds the full IDs from the
component instances, and reports as `ModelError` (all problems at once):

- two different objects with the same ID in the same kind (element or
  component, asset, boundary, control, assumption, manual threat, rule). Using
  the same object twice is fine;
- two different classes with the same type ID, and IDs that aren't strings;
- a control or an asset that two components own, and a `/` in the local ID of
  an owned one (the front end adds the component path, 8.3);
- a control or asset that belongs to a component which isn't part of the model,
  a control that no element of the model has, and an `of_type` class that isn't
  an `Asset` subclass;
- flow endpoints that aren't exposed as ports, that are flows themselves, or
  that aren't elements at all (`flow 'f-order': endpoint 'orders' is a
  component, not a DFD element (connect the flow to one of its ports)`,
  `flow 'f-order': endpoint 'api' is not a DFD element`);
- texts that aren't strings: names, titles, descriptions, justifications,
  rationales, change references and who verified a treatment (`'orders/api':
  the name must be a string, got 5`);
- a rule condition, or the predicate of `any`, `all` or `where`, that isn't an
  expression (`rule 'X': expected a rule expression, got True`), and something
  else than a list in `in_`, also a string (`rule 'X': in_ takes a list of
  values, got 'https'`);
- an element in boundaries that don't contain each other, flows or boundaries
  in the wrong place, a boundary with two parents;
- an element whose properties aren't exactly of the schema bound to its type
  (a built-in type can't carry an extended schema);
- an element type whose schema doesn't derive from the schema of its parent
  type, e.g. `class OddFlow(Flow[Unrelated])`. Type checkers catch this, Python
  doesn't;
- properties that the schema of an element or the class of an asset doesn't
  declare, with the nearest declared name (8.2);
- values that don't match the declared type of their property, and floats that
  aren't finite (`inf`, `nan` can't be written as JSON);
- a rule that uses a property, relation or derived value its target type
  doesn't have ([ADR-0023](../adr/0023-rules-target-the-type-declaring-their-properties.md));
- a string where a list of strings is expected, e.g.
  `Rule(references="CWE-319")`. Such parameters stay typed `Sequence[str]`,
  which accepts a `str`, because a string is a sequence of one-character
  strings. pyright can't catch it, so lowering does;
- a string where a list of objects is expected, e.g. `controls="tls"`. pyright
  rejects it. At runtime the string is one wrong item, not one per character,
  so it is reported once (`'orders/api': 'tls' is not a control`). This holds
  for `controls` and `assets` of elements, components and `Model`, `controls`
  of `Mitigate`, `assumptions` of treatments and of `Model`, `relates_to`, the
  children of a boundary, `data` of flows and data stores, the rules of a
  profile, the manual threats of `Model` and the lists of `Model`;
- items of the wrong type in `data` and `assets` (`'f-order': 3 is not an
  asset`), in the `kinds` of a control and the `addressed_by` of a rule (not
  members of an enum) and in the rules of a profile (`profile 'p': 3 is not a
  rule`). A `Component` checks its `elements`, `flows` and `components` when it
  is created and raises `ModelError` with all its problems, like its other
  checks (`component 'c': 3 is not an element`);
- the assessment problems that need the Python objects (8.5): an assessment of
  another model, rule and element objects that aren't part of it, a method
  called twice on an entry, a rating class of another
  scheme, a factor value from another scale, a control that isn't attached to
  any element, an assumption the model doesn't have, a string instead of a
  list of strings, and a scale whose member values aren't integers;
- assumptions: something in `Model(assumptions=...)` that isn't an
  `Assumption`, a status that isn't an `AssumptionStatus`, and a related
  object that isn't part of the model or isn't a model element
  (`assumption 'vpn-only': element 'backend' is not part of the model`);
- manual threats: something in `Model(threats=...)` that isn't a
  `ManualThreat` (`3 is not a manual threat`), a target that isn't an element
  or isn't part of the model (`manual threat 'X': element 'api' is not part of
  the model`), and references that aren't a list of strings;
- the lint configuration: a level that isn't a `LintLevel`, a risk level
  that isn't a member of a `Scale`, and a profile's `untreated_risk_above`
  that isn't on the level scale of the profile's own scheme (8.8);
- the rating scheme: for `matrix(...)` the rows and cells, for
  `composed_scheme(...)` the rating and residual classes and the step objects
  (8.6), and a `rating_scheme` that isn't a `RatingScheme`;
- CVSS vector strings. These problems aren't collected at lowering: they are
  raised by `from_vector` and `residual_from_vector` as `ModelError` when they
  are called (8.6).

Everything else is up to the core. It first parses the document, and stops at
the first problem there: a document that isn't valid JSON, an IR version it
doesn't understand, unknown keys and values of the wrong type. Then it collects
these problems and reports them together (8.11 says which checks it skips):

- the syntax of element, component, control, asset, assumption, manual threat
  and rule IDs, and elements, controls and assets whose ID doesn't match their
  component (an owned one has the path of its component in front, one without
  an owner has none);
- duplicate IDs per kind, a manual threat with the ID of a rule, and references
  to unknown elements, assets, boundaries, components, controls, assumptions,
  schemas and enums (a manual threat's element too);
- the status of assumptions and empty evidence entries, an empty title of a
  manual threat and its category, which must be an enum value like that of a
  rule;
- property values that don't match their schema (type, enum variant, reference
  target), properties a schema doesn't have, and defaults of the wrong type;
- flows that end at flows, pairs that aren't mutual, boundary cycles;
- rule conditions with unknown relations, derived values or properties, `pair`
  on something other than a flow or nested inside a `pair`, an `of_type` schema
  that isn't an asset schema, wrong argument counts, categories, `kinds` and
  `addressed_by` entries that aren't enum values, and
  properties that don't belong to the schema of the rule or, inside `any` and
  `all`, of the related objects;
- the types of conditions: every operand is checked against the types of the
  properties and literals (`str == bool`, ordering enums of different types,
  `and` over an `int` are problems). This depends neither on the data nor on
  the elements a rule matches, so a rule that matches nothing is checked too;
- the rules against the elements they apply to: the schema of each matching
  element must derive from the schema of the rule, and a relation or derived
  value (`Flow.data`, `Flow.crosses_boundary`) needs a target that has that
  type. Each problem is reported once per rule, with the first element;
- the rating scheme (its kind, level scale, factors and combination steps, as
  listed in 8.6) and the assessment entries: the checks listed in 8.5 that
  don't need the generated threats;
- the lint configuration (8.8): unknown lint IDs and levels, a risk level from
  the model or the call that isn't a variant of the scheme's level scale (one
  from the profile makes `untreated-risk-above` not run instead), and
  `untreated-risk-above` enabled without a risk level.

Evaluation of a validated IR doesn't fail. The errors the engine still has are a
safety net. After evaluation, the core adds the manual threats (6.1), then
merges the assessment: statuses, residual risks, control states, eliminations,
orphans, and which treatments rely on an invalid assumption. The only problem
the merge can report on a validated IR is a duplicate of a duplicate (8.5). The
lints run last, on the validated model and the merged result (8.8).

Required properties are not checked here. That is the lint
`missing-required-property`.

| Key | Content |
|-----|---------|
| `ir_version` | The IR version, so the core can reject IR it doesn't understand |
| `model`, `profile` | ID, name and description of the model, ID of the profile |
| `enums` | Enums used by schemas or expressions: `id` and `variants` (`name`, numeric `value`) |
| `schemas` | Property schemas: `id`, `mro` (the schema and its bases in Python's method resolution order, nearest first) and own `fields` (`name`, `type`, `required`, optional `default`). Inherited fields are looked up in the `mro`, so the nearest declaration wins, including its default. |
| `components` | Component instances by full ID: `parent` and `ports` (name to element ID) |
| `boundaries` | `id`, `name`, `parent` |
| `assets` | Assets: full `id`, `component` (the ID of the owning component, or `null`), `types`, `schema`, `props` |
| `controls` | Full `id`, `name`, `description`, `component` (as for assets), `kinds` (enum values, sorted) and `evidence` (in the user's order) |
| `assumptions` | `id`, `name`, `description`, `status` (`unvalidated`, `validated` or `invalid`, a string checked by validation), the IDs it relates to split by namespace (`elements` with components, `boundaries`, `assets`, `controls`) and `evidence` |
| `elements` | DFD elements and flows: full `id`, `types` (the type chain from `Element` down to the element's class), `schema`, `props` (only the values that are set), `component`, innermost `boundary`, `controls` and `assets` (IDs, the named assets only). Flows add `flow`: `source`, `destination`, `data` and `pair`. Data stores add `store`: `data`. |
| `rules` | `id`, `category` (an enum value), `target` (type ID), `schema`, `when` (expression tree or `null`), `title`, `description`, `addressed_by` (enum values, sorted, with the STRIDE default filled in by the front end, 8.4), `references` |
| `manual_threats` | Manual threats: `id` (the full ID, with the component path), `element` (the full ID of its target), `title`, `description` (both plain text), `category` (an enum value or `null`), `addressed_by` (as for rules) and `references`, sorted by ID |
| `rating_scheme` | `id`, `kind` (`composed`, `cvss-3.1` or `cvss-4.0`), `levels` (the enum ID of the level scale), `factors` (`name` and `scale`, an enum ID, in the order of the rating class's fields), `level` and `value` (combination steps, or `null`). Never `null`: a model without a scheme of its own rates with the simple scheme. |
| `assessment` | Assessment entries: `threat` (the threat ID), `triage`, `rating`, `treatment`, `verification` |
| `lints` | The lint levels (8.8): `levels` (lint ID to `allow`, `warn` or `deny`, only the ones the profile, the model or the call set, sorted by ID) and `untreated_risk_above` (`null`, or `id` and `variant` of a member of the level scale, and `layer`: `profile`, `model` or `call`, the layer that set it) |

- A `composed` scheme has a `level` step and, if it has a risk value, a `value`
  step. The simple scheme is `{"kind": "composed", "factors": [{"name":
  "level", "scale": <RiskLevel>}], "level": {"op": "factor", "name": "level"},
  "value": null}`, a matrix has a `matrix` step over its two factors. A step
  is tagged by `op`: `factor` (`name`), `sum`, `max` and `min` (`args`),
  `lookup` (`arg`, `table`: a list of `variant` and `result`), `matrix`
  (`row`, `column`, `cells`: a list of rows, each with the row `variant` and
  the `results` in the order of the column variants by weight) and
  `thresholds` (`arg`, `below`, `bounds`: a list of `at_least` and `result`).
  A result is `{"type": "int", "value": 3}` or an enum value (`{"type":
  "enum", "id": ..., "variant": ...}`), as values are elsewhere in the IR.
- A CVSS scheme has `level` and `value` set to `null`. Its `factors` must be
  the core's fixed list for the version, with the generated scales.
- Version 2 added `controls`, `rating_scheme` and `assessment`. Like the other
  keys, they are always present (`[]` or `null`), so a model analyzed without
  an assessment has `"assessment": []`. Front end and core ship in one wheel,
  so a version bump costs nothing, and a core that doesn't know the new keys
  says so instead of failing on them.
- Version 3 added `lints`. Like the other keys, it is always present
  (`{"levels": {}, "untreated_risk_above": null}` if nothing is configured).
  The defaults of the lints live in the core only.
- Version 4 added `assumptions` and the `assumptions` of every treatment kind.
  Both are always present (`[]` if there are none).
- Version 5 added `manual_threats`, always present (`[]` if there are none).
- Version 6 replaced the kind `simple` by `composed` with `factors`, `level`
  and `value`, added the kinds `cvss-3.1` and `cvss-4.0`, made
  `rating_scheme` always present, and added `layer` to
  `untreated_risk_above`.
- Version 7 made `assets` hold all assets (there is no separate data asset
  schema), added `component` to assets and controls, `kinds` and `evidence` to
  controls, `assets` to elements (always present, `[]` if the element names
  none), `addressed_by` to rules, the expression nodes `pair` and `of_type`,
  `rel` over `Element.assets` and `Element.affected_assets`, `is_set` over `rel`
  for `Flow.pair`, and `addressed_by` to manual threats. `kinds`, `evidence` and
  `addressed_by` are always present (`[]` if there are none).
- IDs of types and schemas are `module.QualName` of the Python class. Lists are
  sorted by ID, so the IR is deterministic. A script run as `python model.py`
  has the module name `__main__`. Its classes get the module name of the file
  (`model`), or the module of `python -m`, so IDs don't depend on how the file
  is started. Classes defined inside functions have `<locals>` in their ID. That
  works if the names are unique, which lowering checks, but module-level classes
  are the supported way. Annotations of schema classes are resolved by name, so
  they must be defined at module level anyway.
- The number of an enum variant (`value`) is what ordering comparisons (`>=`)
  use. If every member value of the enum is an `int`, the values are the
  numbers. Otherwise the numbers are the positions of the members in the
  definition.
- A value is a tagged object: `{"type": "bool", "value": true}`, and likewise
  for `int`, `float`, `str`, `none`, `ref` (an element or asset ID, with the
  `kind` `element` or `asset`, because the two have separate ID namespaces),
  `enum` (`id` and `variant`) and `list` (`items`). References are only used
  as property values, not in conditions. A field type is `{"type": "bool"}`,
  `enum` with an `id`, `list` and `optional` with an `item`, or `ref` with a
  `target` type ID.
- Scales are lowered into `enums` like any other enum. Their member values are
  the weights.
- In an assessment entry, `triage`, `rating`, `treatment` and `verification` are
  `null` if not recorded. `triage` is `{"kind": "not_applicable",
  "justification": ...}` or `{"kind": "duplicate", "of": <threat ID>,
  "justification": ...}`. A rating is `{"factors": {<name>: {"value": <enum
  value>, "rationale": <string or null>}}}`. A residual has the same form, but
  only with the factors it changes. `treatment` is tagged by `kind`: `accept`
  (`rationale`, `references`), `mitigate` (`rationale`, `residual`, `controls`,
  `references`), `transfer` (`rationale`, `residual` or `null`, `references`)
  and `eliminate` (`rationale`, `change_reference`, `residual` or `null`,
  `references`). Each kind also has `assumptions` (IDs). `verification` has
  `evidence`, `date` (`YYYY-MM-DD` or `null`) and `by` (a string or `null`).
- Entries are sorted by threat ID, and control and assumption lists by ID, as
  are the related IDs of an assumption. Evidence and
  references keep the user's order, because the order is part of their content.
  The IR therefore depends neither on the order of the `a.threat` calls nor on
  how an entry names its threat.
- An expression is `{"op": ..., "args": [...]}`. The leaves are `lit` (a
  value), `prop` (`schema` and `name`), `rel` and `derived` (`owner` and
  `name`). `any` and `all` have a `relation` and a `predicate` instead of
  `args`. A relation is a `rel` or an `of_type` (`relation` and the `schema`
  ID of the asset class). `pair` has the `owner` `Flow` and a `predicate`
  that is evaluated on the counterpart. `Flow.pair.is_set()` is the existing
  `is_set` over the `rel` `Flow.pair`.
- The core derives `Flow.crosses_boundary` from the innermost boundaries of the
  flow's endpoints: a flow crosses if they differ. A flow between a boundary and
  a boundary nested in it crosses, too. Evaluation of `any` and `all` over
  `Flow.data`, `DataStore.data`, `Element.assets` and `Element.affected_assets`
  follows three-valued logic
  (8.2): unknown items only decide the result if nothing else does. `of_type`
  skips assets whose type chain lacks the class. `pair` with a predicate is
  unknown for an unpaired flow and the truth of the predicate on the
  counterpart otherwise. `is_set` over `Flow.pair` is true or false, never
  unknown.
- Threats are sorted by element ID, then rule ID (the ID of the manual threat
  for a manual threat). A threat carries `manual`, true for a manual threat
  (never undecided), and `undecided`
  if its condition was *unknown* because a value is missing: a property is
  unset, or an optional one is `none` and the rule compares it by order (`>=`).
  Reviewers can find threats that exist only because data is missing. Equality
  with `none` is decided. `is_set` is `true` for a property that has a value or
  default, including `none` of an optional one. `x in []` is `false` even if `x`
  is unset.
  The title and the description are rendered for the element.
- A threat also carries its `status`, the `controls` of its element (`id`,
  `name`, `description`, `kinds`, `evidence`, `state`), `relevant_controls`
  (the same views of those whose kinds meet the `addressed_by` of its rule or
  manual threat, sorted by ID like `controls`; empty when its `addressed_by` is
  empty), and `triage`, `rating`,
  `treatment`, `residual` and `verification` (8.5), and
  `relies_on_invalid_assumption`. The `treatment` has `kind`, `rationale`,
  `references`, `controls` (the ones it references, with their state),
  `assumptions` (the sorted IDs of the ones it relies on, which
  `assumptions_json` describes) and
  `change_reference`, but not the residual, which is its own field. The residual
  of an `Eliminate` without a residual of its own has no factors, the lowest
  level and no value (8.6). In the result, a rating lists its `factors` as an
  array in the order of the scheme (not alphabetical), each with `name`,
  `scale`, `variant`, `weight`, `rationale` and `changed` (always `false`
  outside a residual), the risk `level` with `scale`, `variant` and `weight`,
  the risk `value` as a decimal string (`"8.7"` for CVSS, `"12"` for a composed
  value, `null` without one) and the `vector` (the CVSS vector string, otherwise
  `null`). A string keeps the value exact and its decimals (`"7.0"`); the front
  end turns it into a `decimal.Decimal`. The front end turns enum IDs back into
  the Python members it lowered (of scales, categories and control kinds), which
  is a lookup, not analysis logic.
- An eliminated threat has `id`, `rule_id`, `element_id`, `rating`,
  `treatment`, `residual`, `verification` and
  `relies_on_invalid_assumption`. An orphan has `threat_id`,
  `reason`, `message` and `suggestions`.
- Eliminated threats and orphans are sorted like threats, by element ID and
  then rule ID, both taken from the threat ID. Suggestions are sorted by edit
  distance, then in the same order. The handle has one read per list:
  `threats_json`, `eliminated_json`, `orphans_json`, `assumptions_json` and
  `lints_json`.
- An assumption in the result has the fields of the IR, with the status as a
  string, plus the `threats` whose surviving treatment relies on it (threats
  and eliminated threats, sorted like threats). Assumptions are sorted by
  ID.
- A golden file of the web shop fixture
  (`tests/data/webshop.md`), including its assessment, is checked in as
  `tests/data/webshop.ir.json` and tested against the front end. The core
  can use it as input.

## 8.11 Error Handling and Diagnostics

ThreatWeaver tells apart what is wrong with the input, which stops an analysis,
and what the analysis found out, which is part of its result:

- A **problem** makes the model, the assessment or a report option unusable.
  It is raised as an exception, together with the other problems of its stage.
- A **lint finding** is a result (8.8). It only raises if its lint has the level
  `deny`.
- **Undecided threats** (8.4) and **orphaned entries** (8.5) are results, too.
  They are no errors, and lints can report them.

### Exceptions

| Exception | Raised by | Carries |
|-----------|-----------|---------|
| `ModelError` | `analyze`, and some constructors and functions (below) | `problems`, a list of strings |
| `ReportError` | `Analysis.report` | `problems`, a list of strings |
| `LintError` | `analyze`, unless `raise_on_deny=False` | `findings` (those at level `deny`) and `analysis` (the complete result) |

They derive from `ThreatWeaverError`, so a script or a CI job catches all three
with one `except`. The base class is never raised itself. The text of the
exception lists every problem or finding on a line of its own.

A problem is a plain string without a code. It names the ID of the object it is
about where there is one, mostly with its kind (`assessment entry 'X': records
nothing`), and doesn't name the place in the Python source. IDs are unique
within their kind (8.3), so kind and ID together identify the object. A message
that gives only an ID is about an element. Lint findings are structured: they
have a stable lint ID and list the IDs they concern.

The core has two exceptions of its own, `ValidationError` and `ReportError` in
`threatweaver._core`, which hold the list of problems as `args[0]`.
`threatweaver.analysis` translates them into the public ones and hides the
originals from the traceback.

### Stages of an analysis

`analyze` stops after the first stage that finds problems. Later stages rely on
what earlier ones checked (5.3), so their messages would be follow-ups.

| Stage | Reports |
|-------|---------|
| Lowering | The problems that need the Python objects ([8.10](#lowering-and-the-ir), [8.5](#problems)) |
| Parsing the IR | One problem: invalid JSON, another IR version, or the first place where the document doesn't have the expected shape |
| Validation | The problems of the model, rules, scheme, assessment and lint levels ([8.10](#lowering-and-the-ir), [8.5](#problems)). Rule templates are only rendered if the model and the rules have no other problem; a syntax error in one is always reported. |
| Rule evaluation | Nothing on a validated model. Its errors are a safety net. |
| Merge | Duplicates of duplicates ([8.5](#problems)). A rating that can't be computed is an `engine error`, also a safety net. |
| Lints | Findings, no problems |

Lowering and validation collect every problem they can check independently. A
check whose precondition failed is skipped, since its messages would be
follow-ups: without a valid rating scheme, for example, the factors of the
ratings aren't checked. Fixing a problem can therefore reveal others, in the
same stage or in the next. In particular, a problem in lowering hides everything
the core checks, such as the syntax of IDs, a manual threat with the ID of a
rule, or two entries for one threat. This is accepted: a later run shows them.

Lowering meets some mistakes several times, since several passes or repeated
items lead to them. It reports these once: an ID of a component that isn't a
string is one problem, not another one for each element whose path contains it.
A wrong item that is listed twice is one problem, too, also in the constructor
of `Component`.

### Mistakes that raise at once

Constructors mostly store what they are given, and lowering reports what is
wrong with it, so that one run shows as many mistakes as possible. These raise
when they are called. The ones that raise `ModelError` collect the problems of
that call in the same way, except `Flow.pair_with`, which stops at the first:

| Call | Raises |
|------|--------|
| `Component(...)` with wrong items, members that belong to another component, or ports that aren't part of it, aren't elements or have a name that isn't a string | `ModelError` |
| `Flow(pair=...)` and `Flow.pair_with` with something that isn't a flow, with the flow itself or if one of the two is already paired with another flow | `ModelError` |
| `Profile(template=...)` with something that isn't a path, `Profile.derive` with rules that don't fit | `ModelError` |
| `from_vector` and `residual_from_vector` of the CVSS ratings | `ModelError` |
| A `Prop` declared on a class that is neither a property schema nor an asset | `TypeError` when the class is defined |
| A rule expression used as a truth value (`and`, `not`, `if`) | `TypeError` |
| `Assessment.threat` with anything but a threat ID string, a manual threat, or a rule and an element, and `Entry.duplicate_of` with anything else before the justification. Whether the threat exists isn't checked here (8.5). | `TypeError` |
| Reading a property that is unset and has no default, or a value only the core derives (`flow.crosses_boundary`) | `AttributeError` |
| Setting `affected_assets` or `pair` | `AttributeError` |
| `Props.is_set` with a property the schema doesn't declare | `AttributeError` |
| `Component.port` and `Analysis.threat` with an unknown name or ID | `KeyError` |

`matrix(...)` and `composed_scheme(...)` don't raise. They keep their problems
on the scheme, and lowering reports them (8.6).

A wrong type for an ID, a text, a condition, an endpoint or an item of a list is
a problem that names its object. The checks don't cover every wrong type, since
type checkers find those before the model runs. The rest raises the error Python
gives for it, an `AttributeError` or a `TypeError`: a number where a list is
expected (`controls=5`), for example, or something else than a `Profile` or a
`LintConfig` as the profile or the lint levels of a model.

### Reports

Report generation (8.9) checks the language, the template directory and the
fonts first and raises all their problems together. Then it runs the template.
Every error Typst gives comes as `file:line:column: message` if it has a
location, with the hints of Typst in parentheses. The file is relative to the
template directory, or starts with the name of the package. Typst warnings are
dropped.

The core returns the PDF, and `Analysis.report` writes it. An error while
writing is therefore the `OSError` of Python and not a `ReportError`.

### Panics

A panic in the core is a bug in ThreatWeaver or in a library it uses, never the
answer to wrong input. The `expect` calls in the core state what they assume:

- validation has checked a value: the status of an assumption, and the treatment
  of an elimination;
- something built into the core exists: the lint `untreated-risk-above`, and a
  valid path for the entry point of a template;
- results and report data can be written as JSON;
- no thread panicked while it held the lock on the sources of a report.

Panics unwind, and PyO3 turns them into a `PanicException` in the calling
thread, also if they started in a worker thread of the rule engine. The process
goes on. `PanicException` derives from `BaseException`, so `except Exception`
doesn't catch it. ThreatWeaver doesn't translate it.

## 8.12 Testing

Each layer is tested where it lives:

| Layer | Tool | Scope |
|-------|------|-------|
| Native core | `cargo test` | Unit tests per module (IR, validation, engine, ...) |
| Python front end and boundary | `pytest` | Runs against the native module built with `maturin develop`, so the tests cover lowering and the call into the core |
| Wheels | `pytest` | The same suite against each built wheel, installed into a fresh environment, on every platform of the matrix (7.2) |
| Static typing | `pyright` (strict) | Checks the package, the tests and the example models. The typed API (8.2) is part of the contract. |

Linting is part of the same pipeline: `cargo fmt --check` and `clippy` with
warnings denied for Rust, `ruff check` and `ruff format --check` for Python.

- Only pyright is checked. A spike confirmed the descriptor typing (8.2) with
  pyright in strict mode
  ([ADR-0004](../adr/0004-typed-extensible-property-schemas.md)). mypy and
  pyrefly are best effort and don't run in CI (8.6,
  [risk R3](11_risks_and_technical_debt.md)).
- The recipes live in the `justfile`. CI calls the same recipes (see 7.2).
- Rules and the assessment are tested on three levels:
  - The core has unit tests per module and one binary of integration tests,
    `tests/integration/`, whose files share the helpers in `common.rs`:
    `rules.rs` tests every operator on a small hand-written model, `webshop.rs`
    the golden IR and the validation of the model, `assessment_problems.rs` the
    validation of the assessment and `assessment.rs` the merge. All but
    `rules.rs` start from the golden IR and edit it, one variation each.
  - The front end has lowering tests, including the problems only it can find
    (object identity, plain strings for lists). `tests/data/webshop.ir.json`
    is the golden IR, rewritten with `UPDATE_GOLDEN=1 pytest`.
  - `tests/python/test_assessment.py` runs every variation of the web shop
    fixture end to end and compares the statuses, the views and the exact
    `text()`.
    Static misuse is tested in `test_typing.py`, where a wrong call carries a
    rule-specific `# pyright: ignore[...]`. An ignore that has no error to
    suppress fails the check.
- `tests/python/test_readme.py` runs the example of the README and compares its
  output with the one in the README.
- Lints are tested on three levels:
  - `tests/integration/lints.rs` edits the golden IR, one variation per lint.
    For each lint it checks the registry and the default level, what it finds
    and the IDs it names (also in the message), that levels `allow`, `warn` and
    `deny` can be set (and that `allow` finds nothing), the edge cases (defaults
    of required properties, eliminations, the computed residual, `Accept`), the
    validation problems of the configuration, that all findings are collected
    and sorted, and that the findings don't depend on the order of the IR.
  - `tests/python/test_lints.py` runs a model for each lint through the public
    API: levels per layer (profile, model, call), `LintError` with all
    findings and the analysis, `raise_on_deny=False`, and the lowering of the
    configuration.
  - The report tests (below) cover the lint summary with no findings, with
    warnings, with a denied finding and in singular and plural.
  - Each lint test was checked by mutation: it fails if the lint is removed or
    its condition is broken, and the sorting, the check for `allow` and the
    layer order were checked the same way.
- Manual threats are tested on the same levels. In `tests/integration/`,
  `manual_threats.rs` edits the golden IR (every validation problem, the threats
  they produce, the sort order, the order of the IR) and covers the merge
  (statuses, duplicates in both directions, orphans with their reasons,
  eliminations), and `lints.rs` tests the findings on them.
  `tests/python/test_manual_threats.py` runs a small model through lowering and
  the public API (also an element inside a component and the three ways to name
  a threat), and `test_manual_threat_lints.py` the lints. The report tests build
  the report with and without manual threats, since Typst only reports errors in
  the branches that run. Each test was checked by mutation.
- Rating schemes are tested on the same levels, along the worked example
  ([docs/milestones/v1/rating-schemes.md](../milestones/v1/rating-schemes.md)):
  - The combination vocabulary has unit tests in the core per step (results,
    boundaries of `Thresholds`, `Max` and `Min` over members and over numbers)
    and per validation problem, and `tests/integration/rating_schemes.rs` edits
    the golden IR (matrix, custom scheme, CVSS kinds, eliminations, values in
    the result).
  - CVSS tests cover our integration of the `cvss` crate, not its formulas: the
    mapping of every generated member to the crate's value (the drift test of
    the generated modules), typed fields and vector strings giving the same
    rating, rationales by abbreviation, partial residual vectors, the problems
    of vector strings, the score-to-level mapping at its boundaries (0.0, 0.1,
    3.9, 4.0, 6.9, 7.0, 8.9, 9.0; a unit test of the mapping, since not every
    score comes from a vector) and value and vector in the views and the report.
    One or two examples per version from FIRST's examples page check the whole
    path.
  - `tests/python/test_rating.py` runs the variations of the worked example
    through the public API, `test_typing.py` the static checks of 8.6, and the
    report tests the scheme block, the matrix, values, vectors and the marked
    factor changes (scenarios E2 and A1).
- Reports are tested on four levels:
  - The report data model and the DOT are unit tests of the core against the
    golden IR (`src/report/data.rs`, `src/report/dot.rs`). The DOT is compared as
    exact strings (the web shop, nested and empty boundaries, shapes, and the
    limit at 100 and 101 elements and at 200 and 201 flows), and so is the
    colored DOT, with a level where a color belongs. Both are
    compared for the IR in reverse order, and the size limit, the sorting and
    the escaping were checked by mutation (the test fails without them).
  - `src/report/tests.rs` compiles real reports. It reads the text of the laid
    out pages (so it covers everything but the text inside the diagram) and
    checks the sections, the PDF header, byte-identical output across
    compiles and threads, PDF/UA-1 for the default template (and that a
    template without a title fails it), custom templates, collected template
    errors with file and line, reads outside the template directory, extra
    fonts, and the options. Hostile names (`a*b_c #x $`, `#panic("injected")`,
    `$#panic("x")$`) are checked as the name of an element, a boundary and a
    flow and in a rule title. A model with 100 elements and 200 flows across
    64 boundaries three levels deep must lay out, also with a colored level on
    each of them, and the diagram's
    `fail-on: "error"` and the DOT's `newrank=true` were checked by mutation.
  - The colors and charts are tested there, too: a Typst test template asserts
    for both palettes and for scales of 1 to 30 levels that the ramp gets darker
    and that text and lines have enough contrast. The other tests read the
    filled shapes of the laid out pages (the colors by rank, the lengths of the
    bars, no hue with the gray palette, no text that leaves its cell in a heat
    map) and the SVG of the diagram. The heat maps are checked cell by cell for
    the locker shop, and for 6 by 6 and 10 by 10 matrices and long names.
  - The building blocks are tested in `src/report/tests/blocks.rs`: each one
    alone below a heading (its content, no other heading, no page break and
    PDF/UA-1), its sentence without data, its palette, and all of them together.
    The table of one element is compared with the same table among all elements,
    text run by text run with its position. The names in the table of 8.9 are
    compared with the ones the package exports. `test_v1_examples.py` renders
    the template in `examples/templates/`.
  - `tests/python/test_report.py` runs the public entry point end to end and
    reads the PDF with `pypdf`, which also covers the text in the diagram: the
    text of the PDF, the tags and the language, `path`, determinism, the
    date, threads and the released interpreter lock, hostile names, the size
    limit, templates, fonts and `ReportError`.
  - The wheel check of a release (7.2) runs the whole Python test suite, the
    report tests included, against every built wheel, installed outside the
    source tree: on Linux with glibc and musl, macOS and Windows, x86_64 and
    arm64, with Python 3.12 and 3.15 (`just test-wheel`,
    `just test-wheel-manylinux`, `just test-wheel-musl`).
  - Debug builds compile the WebAssembly interpreter with `opt-level = 3`
    (`Cargo.toml`), since the layout of the largest diagram otherwise takes
    minutes. The report tests take about a minute.

## 8.13 Dependency Audit and SBOM

Third-party code is checked and inventoried in CI. The checks run on every pull
request, so a broken audit or SBOM build shows up before merging.

- `cargo deny` checks the Rust dependencies for known vulnerabilities
  (RustSec), unmaintained or yanked crates, licenses, and unknown registries or
  git sources. The license allow list in `deny.toml` contains permissive
  licenses only, since bundled third-party code must be Apache-2.0-compatible
  ([ADR-0016](../adr/0016-apache-2-0-license.md)).
- `pip-audit` checks the pinned Python development dependencies in `uv.lock`,
  so it needs no build of the native module. The only Python runtime
  dependency is `typing_extensions` (PSF-2.0, permissive and compatible with
  Apache-2.0).
- A single CycloneDX 1.7 SBOM (`cargo cyclonedx --spec-version 1.7`, which needs
  version 0.5.10 or newer) lists the Rust dependencies that end up in the
  wheel. Development tools aren't part of it. The Python runtime dependency
  (`typing_extensions`) isn't in it either: it isn't bundled in the wheel, but
  installed next to it by the package installer.
- There are no scheduled audits. The SBOM is uploaded to a Dependency-Track
  server, which watches for newly published vulnerabilities. It tracks two
  things: the current `main` branch (one version per commit) and the latest
  release (a new version below a parent project per release, named after the
  tag). The release SBOM is generated by `release.yaml`, attached to the GitHub
  release and uploaded after the PyPI upload (7.2). Uploads from other branches
  are not allowed, also not for manual runs.
- Typst's dependency tree has advisories without a fix in the pinned Typst
  version. They are accepted and ignored in `deny.toml`, each with its reason,
  and are expected to go away with a Typst upgrade (risk R10):
  - unmaintained crates: `yaml-rust`, `bincode` and `unsafe-libyaml` (syntax
    highlighting and bibliography data), `paste` (a proc macro, build time
    only), `ttf-parser` and `rustybuzz` (font parsing and shaping);
  - two denial-of-service advisories in `quick-xml` 0.38 (RUSTSEC-2026-0194,
    RUSTSEC-2026-0195): quadratic run time and unbounded allocation on
    crafted XML. Typst uses this version only to parse CSL citation styles,
    i.e. when a template passes its own style file or bytes to
    `bibliography` or `cite`. The built-in styles don't reach it, the default
    template has no bibliography, and the report data never goes through an
    XML parser. A custom template that loads a crafted CSL file can make
    report generation hang or run out of memory. Templates are code, so only
    templates from trusted sources should be used.
- Bundled non-crate resources are compiled into the native module: the diagraph
  Typst package with its WebAssembly module (Graphviz, expat and emscripten's
  runtime inside), the fonts, the default template and its package. They're
  inventoried in the repository, in the SBOM and in the license notices:
  - `resources/packages/diagraph-0.3.8/SOURCE.md` has the source URL and the
    checksums of the archive and the WebAssembly module (the published build,
    unmodified), `resources/fonts/FONTS.md` the version and SHA-256 of every
    font file.
  - `resources/sbom-components.json` lists diagraph (with Graphviz, expat and
    emscripten as parts of it) and the three font families as CycloneDX
    components. `just sbom` runs `cargo cyclonedx` and then
    `scripts/merge_sbom.py`, which appends them to the SBOM and makes them
    dependencies of the root component. Before it merges, it checks the list
    against the repository: the SHA-256 of the files it names, that every font
    file is listed, the diagraph version against its `typst.toml`, the versions
    of what is inside the module against `SOURCE.md` (as whole versions, `2.7`
    doesn't match `2.7.5`), and the font versions against `FONTS.md`. The
    version of a component must also be the same in its `bom-ref`, `purl` and
    CPE, since Dependency-Track matches on those. Upgrading a font or diagraph
    without updating the list fails `just sbom`, which CI runs on every pull
    request.
  - The WebAssembly module records no versions but Graphviz's. The expat version
    (2.7.5) comes from the diagraph build recipe, as noted in its `SOURCE.md`.
    The emscripten version (3.1.46) is the one the README of diagraph names. The
    wasm was rebuilt after that README was written, so it is an assumption, and
    the component says so.
  - `THIRD-PARTY-NOTICES.md` says what is bundled, with its license.
    `THIRD-PARTY-LICENSES.md` has the license texts: those of the Rust crates,
    rendered by cargo-about (`about.toml`, `about.hbs`), followed by every file
    in `licenses/`. `scripts/notices.py` generates it (`just notices`). The CI
    job `notices` runs `just notices-check`, which fails if the file is stale or
    if the licenses accepted by `about.toml` and allowed by `deny.toml` differ.
    The wheel ships both files and `licenses/`.
  - Some crates ship no license file (the Typst crates, wasmi and a few others).
    cargo-about then uses the canonical text of their license, which has no
    copyright line. Each of them was reviewed by hand and is recorded in
    `REVIEWED` in `scripts/notices.py`, by name. The review holds for every
    version, so an update doesn't put the crate back on the list. Most of their
    upstream repositories use the default texts without a copyright line, and
    the default text is what the generated file has. For wasmi, the license
    files of the upstream repository (MIT with its copyright line, and
    Apache-2.0) are in `licenses/wasmi-*.txt`. The Typst crates are covered by
    the Apache-2.0 text and `licenses/typst-NOTICE.txt`. The script warns about
    every crate without a license file that isn't reviewed (never an error, and
    an annotation in GitHub Actions), and that list is for a human to review.
    Crates that offer a license without an attribution requirement (`0BSD OR
    CC0-1.0`, the Unlicense) aren't listed, and the file doesn't reproduce those
    texts.
