# 8.1 Domain Model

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

## Building a model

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

## Components

A component is a namespaced group of elements and flows, usually returned by an
ordinary Python function. Ports expose selected inner elements so outer flows
can connect to them.

```python
def ota_backend(id: str) -> Component:
    api = Process("api", "OTA API")
    signing_key = Asset("signing-key", "Signing key")
    keys = KeyStore("keys", "Signing keys", data=[signing_key],
                    props=KeyStoreProps(hsm_backed=True, key_types=[KeyType.ECDSA_P256]))
    image = Asset("image", "Firmware image")
    signing = Control("signing", "Image signing", kinds=[ControlKind.INTEGRITY])
    sign = Flow("f-sign", "Sign image", api, keys, data=[image], controls=[signing])
    return Component(id, "OTA backend",
                     flows=[sign],
                     controls=[signing], assets=[signing_key, image],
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

## Assets

`Asset(id, name, *, confidentiality=None, integrity=None, availability=None,
description="")` is a plain class. The three levels say how much the security
property matters for the asset. They are optional, and an unset one is unknown
in rules (ADR-0005). The rules of the `generic` profile read all three (8.7). A
subclass adds typed properties, as a property schema does (8.2), and rules read
them with `of_type` (8.4):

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

## Request/response pairs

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
