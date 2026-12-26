# 8.4 Rules and Threat Generation

A rule consists of:

- a stable **ID**;
- a **target** element type (matches the whole subtree of the type chain);
- an optional **condition** over the target's type, properties, boundary
  crossings, affected assets and the counterpart of a paired flow (see
  "Relations and the counterpart"). Without one, every target matches;
- an optional **category** (e.g. STRIDE category or a profile-defined taxonomy);
- a **title** and an optional **description** (empty by default). Both are
  minijinja templates rendered in Rust, with access to the target, its
  endpoints (for flows), its assets and its controls. A plain string is a
  template without placeholders;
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
    title="Data on {{ target.name }} can be disclosed",
    description=(
        "An attacker may read sensitive data in transit."
        " Data carried by {{ target.name }}: "
        "{{ data | map(attribute='name') | join(', ') }}."
    ),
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

- The front end lowers expressions to trees. The core evaluates rule–element
  pairs in parallel without Python callbacks
  ([ADR-0005](../adr/0005-declarative-rules-without-python-callables.md)).
- `&` and `|` evaluate the right side only if the left one doesn't decide the
  result (false for `&`, true for `|`; unknown decides neither). `any` and `all`
  stop at the item that decides in the same way. The result is the same either
  way, so a cheap and selective test is best written first.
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

## Relations and the counterpart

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
  counterpart flow or `None`. `Flow.pair.where(predicate)` evaluates a predicate
  on the counterpart of a paired flow. The predicate may use the properties of
  `FlowProps`, but not those of a subtype's schema, since the type of the
  counterpart isn't known when the rule is written. Every leaf inside `where`
  refers to the counterpart, also derived values and relations:
  `Flow.pair.where(Flow.crosses_boundary)` asks whether the counterpart crosses
  a boundary, and `Flow.pair.where(Flow.data.any(...))` about the assets it
  carries. A nested `pair` inside `where`, `where` or `is_set()`, is a problem,
  since the counterpart of the counterpart is the flow itself. For an unpaired
  flow the result is unknown, so by ADR-0005 the rule still produces a threat
  unless the rest of its condition is false. `Flow.pair.is_set()` tells whether
  the flow is paired, and is never unknown. Write the guard in front of every
  `where`:

  ```python
  when=Flow.pair.is_set() & ~FlowProps.encrypted
       & Flow.pair.where(FlowProps.encrypted)
  ```

  `pair` is only available on `Flow` (a problem for another target, like any
  relation).

## Control kinds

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

## Manual threats

A manual threat becomes a threat after the rules were evaluated (06), one per
`ManualThreat`, on its element. The user gives it a local ID; the front end puts
the component path of its element in front (`supply-chain` on `ota-eu/api`
becomes `ota-eu/supply-chain`), as for elements, so the same function can create
it in two components. The core checks that the prefix matches the element. The
threat has the ID `<manual-id>@<full-element-id>`, its title and description as
written (no template is rendered), its category and references, an optional
`addressed_by` (8.4, "Control kinds"), and the assets of its element as affected
assets (the data of a flow or a data store and the named assets, like the
threats of rules). It is never *undecided*. The threat view marks it with
`manual`. Its `rule_id` is the ID of the manual threat, since rules and manual
threats share one namespace of IDs (8.3). Like all threats, they are sorted by
element ID and then by that ID.

## Expression syntax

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
- `Flow.pair` and relations such as `Flow.data` have no value of their own. They
  raise a `TypeError` in `and`, `or`, `not` and `if`, too, and also in `==` and
  `!=`, which would be plain `False` and `True` otherwise. The message names the
  methods to use: `is_set()` and `where()`, or `any()` and `all()`.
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
- An unset boolean and its negation are *unknown*. A rule produces a threat
  unless its condition is false (8.2). `~FlowProps.encrypted` therefore matches
  a flow whose `encrypted` is unset. `is_set()` tests for a value explicitly.
  `x.in_([])` is false even when `x` is unset, and `~x.in_([])` is true.
- An optional bool that is `None` is unknown as a condition, like an unset one,
  but `== None` and `.is_set()` are true for it. A literal `None` in place of a
  condition (`expr | None`) is a problem.
- The type checker doesn't know which schema an expression belongs to. A
  property of another element type in a rule is found when the rule is lowered
  ([ADR-0023](../adr/0023-rules-target-the-type-declaring-their-properties.md)),
  not in the editor.
