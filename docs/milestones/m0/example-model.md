# M0 Example: Web Shop Vertical Slice

This is the reference model for milestone M0 of the
[roadmap](../../roadmap.md). It is deliberately small: six DFD elements, two
data assets, one control, four rules and an assessment with four entries,
chosen so that each part of the pipeline has something to prove. Each rule
matches at least one element, and most also have an element they must not
match.

> The model and its assessment are written in Python in
> `tests/python/m0_web_shop.py`, and their lowered form is checked in as
> `tests/data/m0_web_shop.ir.json`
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
| `card-data`, `order-data` | `DataAsset` | Confidentiality `HIGH` and `MEDIUM` |
| `order-signing` | `Control` | The client signs each order, and the API checks the signature |

What this covers: element types and a type chain (`WebApp` → `Process`), a
component with namespaced IDs, two boundaries, a flow pair, data assets carried
by flows and stored in a data store, an extended property schema (ADR-0004,
ADR-0023) and a control that a treatment references. Nested boundaries are
covered by the lowering unit tests.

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

The assessment is written next to the model in `tests/python/m0_web_shop.py` and
lowered into the same golden IR. It uses the simple rating scheme of the
`generic` profile, since v1 that of the `simple` profile, which has the same
rules ([assessment and rating
schemes](../../design/08_crosscutting_concepts.md)). The code is a sketch of the
API designed there.

```python
assessment = Assessment(model)

assessment.threat(generic.flow_tampering, f_order).rate(
    SimpleRating(level=RiskLevel.HIGH.because("Orders cross the internet unencrypted."))
).treat(
    Mitigate(
        "The client signs every order. The API rejects orders with a bad signature.",
        controls=[order_signing],
        residual=SimpleRating.residual(
            level=RiskLevel.LOW.because("Changing an order needs the signing key."),
        ),
    )
).verify(Verification(evidence=["TEST-117"], date=date(2027, 1, 15), by="QA"))

assessment.threat(generic.unencrypted_confidential_flow, f_order).rate(
    SimpleRating(level=RiskLevel.HIGH.because("Card data is readable on the way."))
)

assessment.threat(generic.spoofing, customer).not_applicable(
    "The shop has no customer accounts. Posing as a customer gains nothing."
)

# No threat: orders/f-store doesn't cross a boundary.
assessment.threat("STRIDE.T.flow-tampering@orders/f-store").rate(
    SimpleRating(level=RiskLevel.MEDIUM.because("The database link is unencrypted."))
)

analysis = analyze(model, assessment)
```

The first three entries use rule and element objects. The last one needs the
ID string, because `orders/f-store` is inside the component and isn't a port.
`STRIDE.R.no-audit-logging@orders/api` has no entry. An entry for it would
need the string as well, since `shop.port("api")` is typed `Element[Any]`, not
`WebApp`.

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

### API alternatives

Three ways to write the assessment were compared:

| | A: chained entries | B: entry values | C: mapping by threat ID |
|-|--------------------|-----------------|-------------------------|
| Example | `a.threat(rule, element).rate(...).treat(...)` | `Assessment(model, [Entry(rule, element, rating=..., treatment=...)])` | `Assessment(model, {"rule@element": Rated(...)})` |
| Reads like | The decisions, in the order they are made | One record per threat | A lookup table |
| Typed threat reference | Overloads of `threat` | Overloads of `Entry` | Keys are strings. Tuple keys `(rule, element)` can't type-check the pair |
| Typed content | Each method checks its argument | Keyword arguments check their values. Invalid combinations can be ruled out by separate classes (`Triaged`, `Rated`) | Like B |
| Two entries for one threat | Reported as a problem | Reported as a problem | A dict literal keeps the last value silently. ruff (F601) only catches literal duplicate keys |
| Existing documents | The sketch in chapter 8.5, ADR-0009 | Like `Model(...)` | None |

A is the recommendation. It matches chapter 8.5 and ADR-0009, reads naturally,
and keeps the typed threat reference in one place. Its weakness: invalid
sequences such as verifying an `Accept` are problems at analysis time, not type
errors. Overloads that make `treat(Accept(...))` return an entry without
`verify` could catch that one, but add API surface for little gain. B is the
fallback if chaining turns out awkward under pyright or ruff format.

Threat IDs as strings or as objects: objects turn typos into unknown names and
let pyright check the element against the rule's target type, so they are the
recommended form. Strings stay necessary for ports, elements inside components
and removed elements. A typo in a string isn't silent: the entry is reported as
an orphan with suggestions.

### Tests

- **Golden IR**: `tests/data/m0_web_shop.ir.json` moves to `ir_version` 2 with
  `controls`, `rating_scheme` and `assessment` (`UPDATE_GOLDEN=1 pytest`
  rewrites it). The hand-written IR in `tests/m0.rs`, `tests/rules.rs` and the
  schema unit tests gains the new keys.
- **Rust unit tests**: threat ID parsing in `ids` (valid, no `@`, invalid rule
  or element part, component paths). The simple scheme in `rating` (the level is
  the factor, a residual replaces only the factors it gives and marks them
  changed, tested on factor maps with two factors as well, since the simple
  scheme has only one, `Accept` and `Transfer` default to the rating,
  `Eliminate` to the lowest level by weight, not by name or position). Status
  derivation in `assessment`, table-driven over every valid entry shape with the
  threat generated or not, including a duplicate whose target isn't generated.
  Control states (no treatment, only unverified, one verified, only orphaned, no
  assessment, referenced from another element). Orphan reasons and their order,
  suggestions (ranking, ties, at most three, none for `no_match`, computed on
  the target for `unknown_duplicate_target`) and the edit distance. Every core
  problem listed in chapter 8.5 in `validate`.
- **Rust integration tests** (`tests/m0.rs` for the IR version,
  `tests/assessment.rs` for the rest): the golden IR gives the expected
  statuses, residual and orphan. Shuffled entries give the same JSON. IR
  version 1 is rejected. The variations above as edited IR. Assessment
  problems are collected together with model problems, and a duplicate of a
  duplicate only appears when everything else is valid.
- **Python end-to-end tests** (`tests/python/test_assessment.py`): the
  expected statuses, orphans and exact `text()` of the example. The views:
  `rating.level is RiskLevel.HIGH`, factor rationales, `changed` in the
  residual, the verification date as `datetime.date`, `controls`. The
  variations above. Every lowering problem listed in chapter 8.5, including a
  hand-written `Rating` subclass that isn't the scheme's class, a wrong enum
  passed at runtime, a scale with non-integer values, a plain string for
  `evidence` and for `Rule(references=...)`, and rule and element objects that
  aren't part of the model. One core problem to show that it
  arrives as `ModelError`.
- **pyright** (`tests/python/test_typing.py`): `assert_type` for
  `a.threat(generic.flow_tampering, f_order)` and each chained call,
  `RiskLevel.HIGH.because("...")` as `Rated[RiskLevel]`, `Threat.status` as
  `Status` and `Threat.rating.level` as `RiskLevel`. Misuse marked with
  `# pyright: ignore[...]` (the exact rules are found when implementing):
  `SimpleRating(level=Level.HIGH)`, `because(3)`,
  `a.threat(generic.flow_tampering, customer)` (wrong element type),
  `a.threat(generic.flow_tampering)`, `Mitigate("...")` without residual,
  `Accept("...", residual=...)`, `rate(RiskLevel.HIGH)` (a scale member, not a
  rating), and a `str` as verification date.

### Review decisions

- A `duplicate_of` entry whose target isn't generated is an orphan
  (`unknown_duplicate_target`), not a problem. Re-keying is expected to be
  rare, and the analysis must still run after a rename.
- A misspelled `Eliminate` entry can't be detected. That's for review and spell
  checkers, not for ThreatWeaver.
- `RiskLevel` is fixed for M0. Further rating schemes will need a refactoring
  anyway.
- A residual above the rating and a `Mitigate` without a control are allowed.
  The lints `residual-above-rating` and `mitigation-without-control` (default
  `warn`) report them. A higher residual can be intended, e.g. when a
  treatment increases the attack surface.
- Suggestions may name threats that already have an entry.
- References, change references and evidence are plain strings, since it's
  hard to anticipate what they will be.
- A control referenced by `Mitigate` entries is *planned* until one of them is
  verified, then *implemented*.
- `Transfer` has no field for the party taking the risk. The transfer happens
  outside the threat model, and the rationale names the party.
- Scales of data-based schemes such as `RiskLevel` are written in Python. Only
  formula-based schemes (CVSS) generate their enums from the core. ADR-0024 is
  amended accordingly.
- List parameters stay typed `Sequence[str]`. Lowering rejects a plain string
  for them, in the assessment as well as in `Rule(references=...)`.
- An entry that records nothing (`a.threat(...)` without any further call) is a
  problem, because it's almost always an unfinished edit. Threats still to be
  assessed are found through their status *identified* and the lint
  `unassessed-threat`.
- Eliminations get no rename detection, in M0 or in the v1 design. After a
  rename, the old `Eliminate` entry counts as eliminated. Reporting this is on
  the roadmap.
- M0 requires every variation above, not only the example's statuses. The
  variations are the acceptance tests of this design.
- `Model.profile` stays optional for ergonomic minimal models. ADR-0013 and
  SR-PRF-04 say *at most one* profile.

## What M0 should settle

- Does the typed property API read well and type-check under pyright? (Yes.
  `test_typing.py` holds the checks and pyright runs in strict mode without
  errors.)
- Does the expression vocabulary cover these four rules without Python
  callables? (Yes. The four rules use only the vocabulary of ch. 8.4.)
- How are boundary crossings and carried assets exposed to expressions? (As
  derived values of the target, such as `Flow.crosses_boundary`, computed by
  the core from the model. Rules don't navigate the boundary tree.)
- Is the IR plus one `analyze` call plus an opaque `Analysis` handle enough to
  read threats, statuses and ratings? (Yes. The core returns three JSON
  documents, and the views map them to Python objects. The front end holds no
  analysis logic.)
- Does the chained assessment API with typed threat references read well and
  type-check under pyright, in particular the check of the element against the
  rule's target type? (Yes. It type-checks, and the maintainer chose the
  chained API, alternative A, after trying it.)
- Do orphan reasons and suggestions make renames and typos easy to fix before
  lints exist? (Yes, for now. Every rename and typo variation gives the
  expected reason and suggestion. The maintainer accepts orphans as they are.)
- Do namespaced IDs and the component port mechanism behave as designed?
  (Settled in the front end, see the lowering tests.)
- Does three-valued evaluation (ADR-0005) work as specified: an unset property
  is *unknown*, and a rule produces a threat unless its condition is false?
  (Yes. The core's tests cover the variations above. Threats that exist only
  because of an unset property are flagged as `undecided`.)

## What M0 showed

The design held and nothing had to be redesigned. What the implementation
settled or added:

- The assessment API needed no change. The element check against the rule's
  target type works through the invariant `Rule[E]`.
- A residual has its own input type, `Residual`, so that `rate()` can't be
  given a residual by mistake. The core computes the residual of `Accept` and
  `Eliminate`.
- A duplicate counts only if the target's own entry is generated. Otherwise
  the entry is an orphan with the reason `unknown_duplicate_target`.
- The core validates what it can, and the front end only what needs object
  identity. Both collect all problems. The messages that the tables in 8.5
  didn't list are added there.
- The result views and their class names are fixed in 8.5 (Results).
- `analysis.text()` starts every threat line with its status, also for a
  threat without an assessment (`id: identified`).
- The wheel builds (`cp312-abi3`, with the `_core.pyi` stubs and `py.typed`)
  and runs the example outside the source tree.

What is left is listed under "Parts of v1 that M0 leaves out" in the
[roadmap](../../roadmap.md).
