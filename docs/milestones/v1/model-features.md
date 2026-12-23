# v1 Work Package 2: Model and Rule Features

This document carries the worked example of work package 2 of the
[v1 milestone](README.md): one `Asset` class and assets outside the diagram,
control kinds and `addressed_by`, component ownership of controls and assets,
and request/response pairs. The specification is chapter
[8.1](../../design/08_crosscutting_concepts.md#81-domain-model) to
[8.4](../../design/08_crosscutting_concepts.md#84-rules-and-threat-generation),
with the changes to 8.5 and 8.8 to 8.10. As for work package 1
([rating-schemes.md](rating-schemes.md)), the variations below are the
acceptance tests, and the code is a sketch of the API designed there.

> **The rule IDs in this document are those of the web shop fixture.** The
> fixture uses copies of three rules of `generic` under the IDs of work
> package 1 (`STRIDE.T.flow-tampering`, ...). Work package 3 renames the rules
> of the built-in profiles ([profiles.md](profiles.md)), and the copies keep
> the old IDs, so the IDs below stay correct. The Python identifiers in the
> sketches (`generic.flow_tampering`, `simple.profile`) are those of the time
> and are sketches: the code uses `three_rules.flow_tampering` and
> `three_rules.profile`, and the built-in rules get the names of
> [profiles.md](profiles.md).

## Decisions

Decided by the maintainer on 2026-12-20:

1. **One `Asset` class.** `DataAsset` goes away. `Asset` has the optional
   properties `confidentiality`, `integrity` and `availability` (a `Level`
   each), so the model is symmetric. Only `confidentiality` is read by profile
   rules so far. Flows carry assets (`data=`) and data stores
   store them. Any element names the assets it affects with `assets=`.
2. **No safety asset in the core.** A subclass with typed properties is the
   mechanism. The profiles for ISO/SAE 21434 and IEC 62443 ship their own,
   because the standards define different scales. This example has one.
3. **Component ownership of controls and assets is explicit**
   (`Component(controls=[...], assets=[...])`). The ID prefix never comes from
   the elements that use the object.
4. **Control kinds are coarse**: the six security properties that STRIDE threats
   violate. A control has free-form name, description and `evidence`. A rule
   with a STRIDE category addresses the matching kind unless it names its own
   `addressed_by`. Rules with other categories have none without it, since
   STRIDE isn't always used.
5. **`Flow.pair.where(predicate)`** navigates to the counterpart. An unpaired
   flow gives unknown.
6. **`request_response(...)`** creates both flows, with the IDs
   `<id>-request` and `<id>-response`.
7. **One lint for pairs**, `paired-flows-not-opposite`. No lint for pairs across
   components or with different data.
8. **One IR bump for the package**, to version 7, and report data format
   version 6.

Added after the design review of this document, 2026-12-20:

9. **A control is attached to elements, always.** There are no unattached
   controls: ADR-0010, the glossary and 8.1 define it that way, and a planned
   control is attached to the element it will protect. A component owns
   controls only to give them a namespace. An owned control that no element of
   the model has is a problem, and so is one whose component isn't part of the
   model (it doesn't pull the component in). There is no `Model(controls=)`.
   Assets are different: an asset may be named by no element
   (`Model(assets=)`, owned by a component).
10. **`Element.affected_assets`** is a relation in rules (carried, stored and
    named assets), and `affected_assets` the list in templates, as on a threat.
    `Element.assets` and `elements[].assets` are the named assets only.
11. **Manual threats** take an optional `addressed_by` and get the same STRIDE
    default from their category as rules.
12. **`is_set` over `Flow.pair`** instead of a second form of the `pair` node.
    Inside `where`, every leaf refers to the counterpart, and a nested `pair`
    is a problem.
13. **Templates guard `pair`** with `{% if pair %}`, since every template is
    rendered for every element its rule targets.

## The example

The example adds to the web shop fixture
([model elements and rules](../../../tests/data/webshop.md#model-elements)). Its
elements and rules keep their IDs, and their four threats don't change, except
that `card-data` and `order-data` are plain `Asset`s now. One new rule happens
to match the flow `f-order` of the web shop as well.

New elements: a pickup locker, a component that is used twice, in a new
boundary `field`. Each locker has a controller and a lock. The controller
unlocks the door with `f-unlock`. A wrongly accepted unlock command can injure a
person, which is the reason for the safety asset.

```python
class Severity(Enum):
    NEGLIGIBLE = 1
    MODERATE = 2
    MAJOR = 3
    SEVERE = 4

class SafetyAsset(Asset):
    severity: Prop[Severity] = prop()

def locker(id: str, *, authenticated: bool | None = None) -> Component:
    controller = Process("controller", "Locker controller")
    lock = Process("lock", "Door lock")
    command = Asset("command", "Unlock command",
                    confidentiality=Level.MEDIUM, integrity=Level.HIGH)
    injury = SafetyAsset("injury", "Injury to a person at the locker",
                         severity=Severity.SEVERE)
    lock_auth = Control("lock-auth", "Lock checks the controller's identity",
                        kinds=[ControlKind.AUTHENTICATION, ControlKind.AUTHORIZATION],
                        evidence=["DOC-31"])
    lock_signing = Control("lock-signing", "Commands carry a MAC",
                           kinds=[ControlKind.INTEGRITY])
    unlock = Flow("f-unlock", "Unlock door", controller, lock,
                  data=[command], assets=[injury],
                  props=FlowProps(encrypted=True, authenticated=authenticated),
                  controls=[lock_auth, lock_signing])
    return Component(id, "Pickup locker", flows=[unlock],
                     controls=[lock_auth, lock_signing],
                     assets=[command, injury],
                     ports={"controller": controller})

berlin = locker("locker-berlin", authenticated=True)
paris = locker("locker-paris")            # authenticated is not set

sync_berlin = request_response(
    "sync-berlin", "Locker sync", shop.port("api"), berlin.port("controller"),
    data=[order_data], response_data=[order_data],
    props=FlowProps(encrypted=True), response_props=FlowProps(encrypted=False),
)
sync_paris = request_response(
    "sync-paris", "Locker sync", shop.port("api"), paris.port("controller"),
    data=[order_data], response_data=[order_data],
    props=FlowProps(encrypted=True), response_props=FlowProps(encrypted=True),
)

reputation = Asset("reputation", "Trust in the shop's brand")   # named by no element
brand_trust = Assumption("brand-trust", "Customers trust the shop",
                         relates_to=[reputation])
field = Boundary("field", "Field", [berlin, paris])

model = Model(
    "shop", "Web shop",
    profile=simple.profile.derive("shop", add=[no_audit_logging,
                                               unauthenticated_safety_flow,
                                               flow_weaker_than_counterpart]),
    flows=[f_order, f_confirm, *sync_berlin, *sync_paris],
    components=[berlin, paris],
    boundaries=[internet, cloud, field],
    assets=[reputation],
    assumptions=[brand_trust],
)
```

IDs: `locker-berlin/controller`, `locker-berlin/lock-auth`,
`locker-berlin/injury` and so on, `sync-berlin-request`, `sync-berlin-response`.
`reputation` has no prefix, since no component owns it.

Two rules. The first one uses a safety asset, the second the counterpart. Both
are written like the profile rules. The category `SPOOFING` on a flow is for
the demonstration: the `generic` profile of work package 3 puts spoofing on
external entities and processes, and should not copy this.

```python
unauthenticated_safety_flow = Rule(
    id="SAFETY.unauthenticated-safety-flow",
    category=Stride.SPOOFING,
    target=Flow,
    when=~FlowProps.authenticated
         & Flow.affected_assets.of_type(SafetyAsset)
               .any(SafetyAsset.severity >= Severity.MAJOR),
    title="{{ target.name }} accepts commands from anyone",
)

flow_weaker_than_counterpart = Rule(
    id="EX.flow-weaker-than-counterpart",
    category=Stride.INFORMATION_DISCLOSURE,
    target=Flow,
    when=Flow.pair.is_set()
         & ~FlowProps.encrypted
         & Flow.pair.where(FlowProps.encrypted),
    title="{{ target.name }} is unencrypted, but its counterpart"
          "{% if pair %} {{ pair.name }}{% endif %} is encrypted",
)
```

### Expected threats

The four threats of the web shop stay. The new ones:

| Threat ID | Why |
|-----------|-----|
| `SAFETY.unauthenticated-safety-flow@locker-paris/f-unlock` | `authenticated` is unset (unknown, so *undecided*), and the flow affects `locker-paris/injury` (`SEVERE`) |
| `EX.flow-weaker-than-counterpart@sync-berlin-response` | Unencrypted, and the counterpart `sync-berlin-request` is encrypted |
| `EX.flow-weaker-than-counterpart@f-order` | The pair of the web shop: `f-order` is unencrypted and its counterpart `f-confirm` is encrypted |
| `STRIDE.T.flow-tampering@sync-berlin-response` | Unencrypted and crosses `cloud` → `field` |

Non-matches:

| Element | Rule it must not match | Reason |
|---------|------------------------|--------|
| `locker-berlin/f-unlock` | `SAFETY.unauthenticated-safety-flow` | `authenticated` is `True` |
| `sync-berlin-request` | `EX.flow-weaker-than-counterpart` | Encrypted |
| `sync-paris-request`, `sync-paris-response` | `EX.flow-weaker-than-counterpart`, `STRIDE.T.flow-tampering` | Both encrypted |
| `f-confirm` | `EX.flow-weaker-than-counterpart` | Encrypted |

So the example yields the four threats of the web shop and four new ones. The
title of `EX.flow-weaker-than-counterpart` needs the `{% if pair %}` guard:
the template is rendered for every flow, also for the unpaired
`orders/f-store` and the `f-unlock` flows, and `{{ pair.name }}` would be a
problem there.

### Expected lint findings

Without an assessment: one `unassessed-threat` that counts the eight threats,
and `unvalidated-assumption` for `brand-trust`. No other lint finds anything:
every element has a flow, every flow carries an asset (`response_data` gives the
responses theirs), and no required property is missing.

### Affected assets and relevant controls

| Threat | `affected_assets` | `controls` | `relevant_controls` |
|--------|-------------------|------------|---------------------|
| `SAFETY.unauthenticated-safety-flow@locker-paris/f-unlock` | `locker-paris/command`, `locker-paris/injury` | `locker-paris/lock-auth`, `locker-paris/lock-signing` | `locker-paris/lock-auth` (spoofing addresses `AUTHENTICATION`) |
| `STRIDE.T.flow-tampering@sync-berlin-response` | `order-data` | none | none |

`Threat.controls` is unchanged: all controls of the element.
`locker-paris/lock-signing` has the kind `INTEGRITY`, which no rule here
addresses, so it is only listed.

## Variations

Each is a test. Python tests build the model in the test, the IR and results
are checked exactly, and the lowering problems word for word.

### Assets

1. `Model.assets` holds `reputation`, and `brand_trust.relates_to` names it. The
   assumption view lists `assets == ("reputation",)`. Without
   `Model(assets=[reputation])` the model has the problem `assumption
   'brand-trust': asset 'reputation' is not part of the model`.
2. The same plain `Asset` object in `assets=` of two elements, and in
   `data=` of a flow: one asset in the IR, no problem. Two different objects
   with the ID `reputation`: `duplicate asset ID 'reputation'`.
3. `assets=[3]` on `f-order`: `'f-order': 3 is not an asset`. `assets="injury"`
   (a bare string): reported once, not per character.
4. A plain `Asset` named `injury` in `assets=` of `f-unlock`, instead of the
   `SafetyAsset`: the safety rule doesn't match (`of_type` skips it, so `any`
   is false). With a `SafetyAsset` of `MODERATE`: no match. With its `severity`
   unset: the threat is *undecided*.
5. A predicate with a property of an unrelated class, e.g.
   `Flow.affected_assets.of_type(SafetyAsset).any(WebAppProps.audit_logging)`,
   is a rule problem that names the property and `SafetyAsset`. A property of a
   base class (`Asset.confidentiality`) is fine.
6. `assets` and `affected_assets` work in rules of every DFD element type
   (`Process`, `ExternalEntity`, `DataStore`, `Flow`). `Flow.assets` holds only
   the named assets, `Flow.affected_assets` also the carried ones: a
   `SafetyAsset` in `data=` of a flow is found by the second only, and listed
   once if it is also named. On an instance, `flow.affected_assets` lists the
   carried, then the named assets, without duplicates, and `flow.assets` the
   named ones.
7. `of_type(Process)`: pyright rejects it (the parameter is bound to `Asset`).
   At runtime lowering reports `rule 'X': 'Process' is not an asset class`. The
   core rejects an `of_type` schema that isn't an asset schema in hand-written
   IR.

### Component ownership

8. Without `controls=[lock_auth, lock_signing]` and `assets=[command, injury]`
   on the `Component`, the second instance gives `duplicate control ID
   'lock-auth'`, `duplicate control ID 'lock-signing'`, `duplicate asset ID
   'command'` and `duplicate asset ID 'injury'`. With them, the IDs are
   `locker-berlin/lock-auth` and `locker-paris/lock-auth`.
9. A control that two components list: `control 'lock-auth' already belongs to
   component 'locker-berlin' and can't also belong to 'locker-paris'`. Raised by
   the second `Component(...)`, like the same problem for elements.
10. A control owned by component `c` that isn't part of the model, attached to
    a top-level element: `control 'lock-auth' belongs to component 'c', which
    isn't part of the model`. The component, its elements and its threats are
    not added silently. The same for an owned asset, also one passed directly
    in `Model(assets=[...])`.
11. A control that no element of the model has, owned or not, is a problem:
    `control 'lock-auth' of component 'locker-paris' is not attached to any
    element of the model` (unowned: `control 'tls' is not attached to any
    element of the model`). An owned asset that no element names is fine. A
    `Mitigate` referencing a control of another model: `assessment entry 'X':
    control 'tls' is not attached to any element of the model`, as today.
12. `Control("a/b", ...)` in a component: `control 'a/b': IDs consist of
    lowercase letters, digits and '-'`, with the user's text, not the prefixed
    ID. The same for assets. Another invalid character, as in `Control("Sig")`
    in component `web`, is found by the core and reported with the full ID
    (`control 'web/Sig': ...`).
13. Hand-written IR for the core: an owned control whose ID doesn't start with
    the path of its `component`, a `component` the model doesn't define, and an
    unowned control with a `/`: each a problem.
14. The two instances in reverse order and every list reversed: the same IR and
    the same threats and IDs, byte for byte.

### Control kinds

15. `Control(kinds=["integrity"])`: `control 'lock-auth': 'integrity' is not an
    enum member`. `kinds="integrity"`: reported once.
16. Without `addressed_by`, the category decides: `Stride.SPOOFING` gives
    `AUTHENTICATION`, `TAMPERING` `INTEGRITY`, `REPUDIATION` `NON_REPUDIATION`,
    `INFORMATION_DISCLOSURE` `CONFIDENTIALITY`, `DENIAL_OF_SERVICE`
    `AVAILABILITY`, `ELEVATION_OF_PRIVILEGE` `AUTHORIZATION`. The IR of the rule
    holds the kind. A category from another enum, or none, gives an empty
    `addressed_by`.
17. `addressed_by=[ControlKind.INTEGRITY]` on the safety rule: the relevant
    control is `locker-paris/lock-signing`. `addressed_by=[]`: none, although
    the category is `SPOOFING`.
18. A custom enum as kind and in `addressed_by` matches by class and member. A
    member of another enum with the same name doesn't match.
19. A manual threat on `locker-paris/f-unlock` with `category=Stride.SPOOFING`
    gets `AUTHENTICATION` like a rule, and `lock-auth` is relevant. With
    `addressed_by=[ControlKind.INTEGRITY]` it is `lock-signing`. Without a
    STRIDE category and without `addressed_by` it has none. `controls` lists
    all controls of the element in every case.
20. A `Mitigate` that references `lock-signing`, which isn't relevant to the
    threat, is accepted. Controls don't suppress threats: every threat above
    exists with all controls attached.

### Pairs

21. `request_response("a", "A", x, y)` gives `a-request` (x to y, "A (request)")
    and `a-response` (y to x, "A (response)"). They are paired both ways. Every
    keyword goes to the right flow: `data`, `response_data`, `props`,
    `response_props`, `controls`, `response_controls`, `description` to both.
    The result unpacks and has the fields `request` and `response`.
22. `Flow.pair.is_set()` is true for `f-order`, false for `orders/f-store`, and
    never unknown. `Flow.pair.where(...)` on an unpaired flow is unknown. A rule
    without the `is_set` guard, `~FlowProps.encrypted &
    Flow.pair.where(FlowProps.encrypted)`, produces an *undecided* threat for
    the unpaired, unencrypted `orders/f-store` (ADR-0005). With the guard it
    doesn't. `flow.pair` on an instance is still the counterpart or `None`.
23. A predicate on the counterpart with a property of a flow subtype's schema is
    a rule problem that names the property and `FlowProps`. A rule that targets
    `Process` can't use `Flow.pair` (`rule 'X': 'pair' of Flow is not available
    on Process`).
24. Templates: `{{ pair.name }}` is a template problem on a rule that targets
    flows, since it is undefined for an unpaired flow (`rule 'X': title:
    undefined value (on 'orders/f-store')`). With `{% if pair %}` it renders.
    `{{ pair }}` is `None` for an unpaired flow.
25. Inside `where`, leaves refer to the counterpart: `Flow.pair.where(
    Flow.crosses_boundary)` is true for `f-order` if `f-confirm` crosses, and
    `Flow.pair.where(Flow.data.any(Asset.confidentiality >= Level.HIGH))` looks
    at the assets of `f-confirm`. `Flow.pair.where(Flow.pair.where(...))` and
    `Flow.pair.where(Flow.pair.is_set())` are rule problems.
26. Lint `paired-flows-not-opposite`: `Flow("f-a", ..., x, y)` and
    `Flow("f-b", ..., x, y, pair=f_a)` give one warn finding that lists and names
    both flows. The pairs of the example give none. At `allow`, none runs. At
    `deny`, `analyze` raises `LintError`.
27. A flow paired across two components, with different data: no finding and no
    problem.

### Report

28. The report of the example shows the two flows of a pair one after the other,
    each naming its counterpart, `relevant_controls` next to the threat, the
    other controls of the element after them, the affected assets of every
    threat, and the controls section with kinds and evidence. A model with none
    of these renders as before. Both builds pass the PDF/UA loop and give the
    same bytes twice.
29. The report data has `format_version` 6, and the controls and assets have
    their `component`.

## Order of the implementation

The changes of the bookmark `model-features`, each with its tests, written
first:

1. This document and the amendments to chapter 8 and to the ADRs 0006, 0010,
   0017 and 0019. Reviewed before any code.
2. Pairs: IR version 7, the `pair` node, `is_set` over `Flow.pair`, the helper,
   the lint, templates, and `Flow.pair` as a descriptor. The registry grows to
   15 lints, which changes `tests/lints.rs`
   (`the_registry_has_stable_ids_and_the_documented_default_levels`), the
   `by_lint` tests in `src/report/data.rs` and the report tests that list every
   lint.
3. Assets: `Asset` replaces `DataAsset`, `assets=`, `Model(assets=)`,
   `Element.assets` and `Element.affected_assets`, `of_type`, affected assets,
   references. For the typing of `SafetyAsset("id", "name", severity=...)`,
   `dataclass_transform` goes on a base class above `Asset`, and `prop` is not
   a field specifier, as for `Props`. `id` and `name` are positional through a
   private field specifier that only the type checker sees (the decorated base
   class itself isn't a dataclass, so `Asset` declares them). pyright then
   accepts the positional ID and name and the typed keyword properties, and
   rejects a wrong enum. `required` isn't checked statically, as for `Props`
   today.
4. Component ownership of controls and assets.
5. Control kinds, `evidence`, `addressed_by` (rules and manual threats) and
   `relevant_controls`.
6. Report: pairs, relevant controls, affected assets.
7. The trace in the README (SR-CHK-03 counts 15 lints then), the roadmap and
   `AGENTS.md`.
