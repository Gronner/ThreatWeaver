# The web shop fixture

The small reference model of the tests. It has six DFD elements, two data
assets, one control, four rules and an assessment with four entries. Each rule
matches at least one element, and most also have an element they must not
match. Many tests start from it: the golden IR
(`tests/data/webshop.ir.json`) is the input of the core's integration tests,
and the reports of `tests/data/report/webshop*.txt` are made from it.

The model and its assessment are written in `tests/python/webshop.py`.
`test_assessment.py` and `tests/assessment.rs` run the variations at the end of
this file. The fixture is a test fixture, not an example for users, and it
doesn't use the rule set of a built-in profile: its profile `shop` lists the
three rule objects of `generic` that it needs, and one rule of its own. The
IDs below are those of these objects. The work package 3 design
(`docs/milestones/v1/profiles.md`, order of the implementation) gives the
fixture copies of the three rules, so that it doesn't follow the rule set of
`generic` when that is renamed.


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
            │ control:              │
            │   order-signing       │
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
| `f-order` | `Flow` customer → `orders/api` | `https`, `encrypted=False`, carries `card-data` and `order-data`, crosses `internet` → `cloud`, has the control `order-signing` |
| `f-confirm` | `Flow` `orders/api` → customer | `https`, `encrypted=True`, carries `order-data`, paired with `f-order` |
| `orders/f-store` | `Flow` `orders/api` → `orders/db` | `encrypted=False`, carries `order-data`, stays inside `cloud` |
| `card-data`, `order-data` | `Asset` | Confidentiality `HIGH` and `MEDIUM` |
| `order-signing` | `Control` | The client signs each order, and the API checks the signature |

What this covers: element types and a type chain (`WebApp` → `Process`), a
component with namespaced IDs, two boundaries, a flow pair, data assets carried
by flows and stored in a data store, an extended property schema (ADR-0004,
ADR-0023) and a control that a treatment references. Nested boundaries are
covered by the lowering unit tests.

## Rules

The profile `shop` holds these four rules. The first three are the rule objects
`generic.spoofing`, `generic.flow_tampering` and
`generic.unencrypted_confidential_flow`, the fourth is defined in the fixture.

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

The assessment uses the simple rating scheme. It is written in
`tests/python/webshop.py`.

### Expected statuses

| Threat ID | Entry | Status | Risk |
|-----------|-------|--------|------|
| `STRIDE.S.external-entity@customer` | Not applicable | triaged | No rating |
| `STRIDE.I.unencrypted-confidential-flow@f-order` | Rated `HIGH` | rated | `HIGH` |
| `STRIDE.T.flow-tampering@f-order` | Rated `HIGH`, `Mitigate` with `order-signing` and residual `LOW`, verified | verified | `HIGH`, residual `LOW` |
| `STRIDE.R.no-audit-logging@orders/api` | None | identified | No rating |

- The threats keep their order. Statuses don't change it.
- The residual `LOW` is computed by the core from the factor change, and its
  factor `level` is marked as changed. The verification keeps its evidence,
  date and author.
- Both threats on `f-order` list the control `order-signing` as
  *implemented*, because the `Mitigate` that references it is verified. The
  information disclosure threat is still only *rated*: a control on the
  element doesn't treat it (ADR-0010).
- No threat is undecided, and nothing is eliminated.

### Expected orphans

| Entry | Reason | Message | Suggestions |
|-------|--------|---------|-------------|
| `STRIDE.T.flow-tampering@orders/f-store` | `no_match` | `the condition of rule 'STRIDE.T.flow-tampering' is false for 'orders/f-store'` | None |

The orphan doesn't stop the analysis, and there are no problems.

### Expected text output

```text
STRIDE.S.external-entity@customer: triaged, not applicable
STRIDE.I.unencrypted-confidential-flow@f-order: rated, risk HIGH
STRIDE.T.flow-tampering@f-order: verified, mitigate, risk HIGH -> LOW
STRIDE.R.no-audit-logging@orders/api: identified
orphaned STRIDE.T.flow-tampering@orders/f-store: the condition of rule 'STRIDE.T.flow-tampering' is false for 'orders/f-store'
```

### Variations

Each variation changes the example above and is expected to give exactly this:

| Variation | Expected |
|-----------|----------|
| `analyze(model)` without an assessment | All four threats *identified*, no orphans, `"assessment": []` in the IR |
| Entries written in another order, or by string instead of objects | The same IR and the same result |
| Rate `STRIDE.R.no-audit-logging@orders/api` `MEDIUM`, then rename `orders/api` to `orders/web` | The entry is orphaned (`unknown_element`, `there is no element 'orders/api'`) with the suggestion `STRIDE.R.no-audit-logging@orders/web`, which is *identified* |
| Add an entry for `STRIDE.T.flow-tampering@f-ordr` | Orphaned (`unknown_element`), suggestion `STRIDE.T.flow-tampering@f-order` |
| Add an entry for `STRIDE.T.flow-tamper@f-order` | Orphaned (`unknown_rule`), suggestions `STRIDE.T.flow-tampering@f-order`, then `STRIDE.I.unencrypted-confidential-flow@f-order` |
| Add an entry for `STRIDE.T.flow-tampering@orders/db` | Orphaned (`no_match`): `rule 'STRIDE.T.flow-tampering' targets Flow, but 'orders/db' is a DataStore` |
| Leave out the `.verify(...)` of the `Mitigate` entry | `STRIDE.T.flow-tampering@f-order` is *treated*, and both threats on `f-order` list `order-signing` as *planned* |
| Replace the rating of `STRIDE.I.unencrypted-confidential-flow@f-order` with `.duplicate_of("STRIDE.T.flow-tampering@f-ordr", "...")` | Orphaned (`unknown_duplicate_target`): `duplicate of 'STRIDE.T.flow-tampering@f-ordr', which is not a threat of the model: there is no element 'f-ordr'`, suggestion `STRIDE.T.flow-tampering@f-order`. The threat is *identified* |
| As before, with the correct target `STRIDE.T.flow-tampering@f-order` | *triaged*, no orphan |
| Add `.treat(Accept("..."))` to a `MEDIUM` rating of `STRIDE.R.no-audit-logging@orders/api` | *treated*, residual `MEDIUM`. Adding `.verify(...)` is a problem |
| Add `.treat(Eliminate("Orders go over TLS.", change_reference="ADR-12"))` to the information disclosure entry | *treated* (the threat is still generated), residual `NONE` |
| As before, and set `encrypted=True` on `f-order` | `STRIDE.I.unencrypted-confidential-flow@f-order` is *eliminated* and listed in `analysis.eliminated`. The verified `Mitigate` entry of `STRIDE.T.flow-tampering@f-order` is orphaned (`no_match`), because only eliminations survive their threat |
| Remove `encrypted` from `f-confirm` and rate `STRIDE.T.flow-tampering@f-confirm` | *rated* and still undecided. With `encrypted=True` again, the entry is orphaned (`no_match`) |
| `SimpleRating(level=Level.HIGH)` | pyright rejects it. At runtime: `ModelError` with `assessment entry 'STRIDE.T.flow-tampering@f-order', rating, factor 'level': expected RiskLevel, got <Level.HIGH: 3>` |
| `assessment.threat("STRIDE.T.flow-tampering")` with a rating | `ModelError` with `assessment entry 'STRIDE.T.flow-tampering': not a threat ID, expected '<rule-id>@<element-id>'` |
