# M0 Example: Web Shop Vertical Slice

This is the reference model for milestone M0 of the
[roadmap](../../roadmap.md). It is deliberately small: six DFD elements, two
data assets and four rules, chosen so that each part of the pipeline has
something to prove. Each rule matches at least one element, and most also have
an element they must not match.

> The model is written in Python in `tests/python/m0_web_shop.py`, and its
> lowered form is checked in as `tests/data/m0_web_shop.ir.json`
> ([lowering and the IR](../../design/08_crosscutting_concepts.md)). Boundary
> crossings are exposed as the derived value `Flow.crosses_boundary`. The code
> is not a final API.

## Data flow diagram

```text
┌─ boundary: internet ──────────────────────────┐
│                                               │
│   ┌──────────────────────┐                    │
│   │ customer             │                    │
│   │ ExternalEntity       │                    │
│   └──────────────────────┘                    │
│                                               │
└───────────┬───────────────────────▲───────────┘
            │ f-order               │ f-confirm
            │ https, unencrypted    │ https, encrypted
            │ carries: card-data,   │ carries: order-data
            │   order-data          │
┌───────────▼───────────────────────┼───────────┐
│ boundary: cloud                               │
│                                               │
│   ┌─ component: orders ───────────────────┐   │
│   │                                       │   │
│   │   ┌─────────────────────────────┐     │   │
│   │   │ orders/api   WebApp         │     │   │
│   │   │ audit_logging = False       │     │   │
│   │   └──────────────┬──────────────┘     │   │
│   │                  │ orders/f-store     │   │
│   │                  │ unencrypted        │   │
│   │                  │ carries: order-data│   │
│   │                  ▼                    │   │
│   │   ╔═════════════════════════════╗     │   │
│   │   ║ orders/db   DataStore       ║     │   │
│   │   ╚═════════════════════════════╝     │   │
│   │                                       │   │
│   └───────────────────────────────────────┘   │
│                                               │
└───────────────────────────────────────────────┘
```

`f-order` and `f-confirm` are a request/response pair. The component `orders`
doesn't imply a boundary. `cloud` lists it as a child, which puts `orders/api`
and `orders/db` into the boundary.

## Model elements

| ID | Type | Notes |
|----|------|-------|
| `customer` | `ExternalEntity` | In boundary `internet` |
| `orders/api` | `WebApp` (specialized `Process`) | Extended schema with `audit_logging: bool`, set to `False` |
| `orders/db` | `DataStore` | Stores `order-data` |
| `f-order` | `Flow` customer → `orders/api` | `https`, `encrypted=False`, carries `card-data` and `order-data`, crosses `internet` → `cloud` |
| `f-confirm` | `Flow` `orders/api` → customer | `https`, `encrypted=True`, carries `order-data`, paired with `f-order` |
| `orders/f-store` | `Flow` `orders/api` → `orders/db` | `encrypted=False`, carries `order-data`, stays inside `cloud` |
| `card-data`, `order-data` | `DataAsset` | Confidentiality `HIGH` and `MEDIUM` |

What this covers: element types and a type chain (`WebApp` → `Process`), a
component with namespaced IDs, two boundaries, a flow pair, data assets carried
by flows and stored in a data store, and an extended property schema (ADR-0004,
ADR-0023). Nested boundaries are covered by the lowering unit tests.

## Rules

All rules are written like the `generic` profile rules. M0 needs only this
subset of the STRIDE set.

| Rule ID | Target | Condition | Tests |
|---------|--------|-----------|-------|
| `STRIDE.S.external-entity` | `ExternalEntity` | none (type only) | Type matching without properties |
| `STRIDE.T.flow-tampering` | `Flow` | `FlowProps.encrypted` is `False` and the flow crosses a boundary | Property comparison and boundary derivation |
| `STRIDE.I.unencrypted-confidential-flow` | `Flow` | `FlowProps.encrypted` is `False` and a carried asset has `confidentiality >= HIGH` | Property comparison and navigation to data assets |
| `STRIDE.R.no-audit-logging` | `WebApp` | `WebAppProps.audit_logging` is `False` | Extended schema, specialized target type |

### Expected threats

| Threat ID | Why |
|-----------|-----|
| `STRIDE.S.external-entity@customer` | Type match |
| `STRIDE.T.flow-tampering@f-order` | Unencrypted and crosses `internet` → `cloud` |
| `STRIDE.I.unencrypted-confidential-flow@f-order` | Unencrypted and carries `card-data` (`HIGH`) |
| `STRIDE.R.no-audit-logging@orders/api` | `audit_logging` is `False` |

Exactly these four threats must be produced, in a deterministic order, and
again on every run. The negative cases matter as much:

| Element | Rule it must not match | Reason |
|---------|------------------------|--------|
| `f-confirm` | `T`, `I` | Encrypted |
| `orders/f-store` | `T` | Unencrypted, but doesn't cross a boundary |
| `orders/f-store` | `I` | Unencrypted, but only carries `MEDIUM` data |
| `orders/db` | all | No rule targets `DataStore` |

Variations for the tests:

- Remove `encrypted` from `f-confirm`. The property is unset, so the condition
  of `STRIDE.T.flow-tampering` is unknown (ADR-0005) and the rule produces
  `STRIDE.T.flow-tampering@f-confirm`, since the flow crosses a boundary.
  `STRIDE.I.unencrypted-confidential-flow` still doesn't match, because
  `f-confirm` carries no `HIGH` data. No validation error is raised.
- Leave `audit_logging` unset on `orders/api`. The threat
  `STRIDE.R.no-audit-logging@orders/api` is still produced.
- Rename `orders/api` to `orders/web`. The threat IDs change.

## Assessment

One small assessment produces four of the six derived statuses and the orphaned
flag. (`treated` and `eliminated` are left to later tests.)

| Entry | Expected status |
|-------|-----------------|
| `STRIDE.T.flow-tampering@f-order`: rated, `Mitigate` with a control, verified | verified |
| `STRIDE.I.unencrypted-confidential-flow@f-order`: rated only | rated |
| `STRIDE.S.external-entity@customer`: `not_applicable` | triaged |
| `STRIDE.R.no-audit-logging@orders/api`: no entry | identified |
| `STRIDE.T.flow-tampering@orders/f-store`: entry for a threat that isn't generated | orphaned |

Ratings use one simple scheme with an `enum.Enum` scale and a rationale per
value (ADR-0024). The Mitigate entry also checks that the residual rating is
recomputed by the core.

## What M0 should settle

- Does the typed property API read well and type-check under pyright?
- Does the expression vocabulary cover these four rules without Python
  callables?
- How are boundary crossings and carried assets exposed to expressions?
- Is the IR plus one `analyze` call plus an opaque `Analysis` handle enough to
  read threats, statuses and ratings?
- Do namespaced IDs and the component port mechanism behave as designed?
  (Settled in the front end, see the lowering tests.)
- Does three-valued evaluation (ADR-0005) work as specified: an unset property
  is *unknown*, and a rule produces a threat unless its condition is false?
  (Yes. The core's tests cover the variations above. Threats that exist only
  because of an unset property are flagged as `undecided`.)
