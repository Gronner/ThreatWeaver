# 8.5 Assessment and Threat Lifecycle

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

## Referencing threats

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
- **By ID string**: `a.threat("STRIDE.T.flow@orders/f-store")`. It's needed
  where no suitable Python object is at hand: elements inside a component that
  aren't exposed as ports, ports (`Component.port()` returns `Element[Any]`,
  which doesn't match a rule's target type), and threats of elements that were
  removed. Only the syntax of the string is checked. A string that names no
  threat is reported as an orphan with suggestions, or as eliminated if its
  treatment is `Eliminate` (see below).

Neither form can check that the rule actually produces the threat. That's only
known after evaluation, and it's what orphan detection reports.

## Entries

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
  plain strings). A treatment and a verification copy the lists they are given,
  also from an iterator. `controls` are `Control` objects attached to elements
  of the model, and the list may be empty. A control referenced by `Mitigate`
  entries counts as *planned* until one of them is verified, and as
  *implemented* from then on. A control no treatment references is
  *implemented*: it describes what already exists.
  - Orphaned entries count, too, since the state is about the control and not
    about the threat. Otherwise renaming an element would turn a planned
    control into an implemented one. If the threat is gone for good, the
    control stays planned until the user removes the orphaned entry.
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
  the control states, the flag is derived during the analysis. Unlike for
  them, only entries that survive the merge count.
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

## Derived status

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
  is assessed like any other and keeps its marker. Once the condition is
  decided, the threat stays without the marker or disappears. In the latter
  case its entry is orphaned unless it documents an elimination.
- Only threats have a status. Orphaned entries are reported separately.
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

## Orphans and eliminations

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
target ID, without the threat of the entry itself. `no_match` has no
suggestions, and neither has `unknown_duplicate_target` if the target fails with
`no_match`. After renaming `orders/api` to `orders/web`, the entry
`STRIDE.R.no-audit-logging@orders/api` is orphaned (`unknown_element`) with the
suggestion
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

## Results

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
  and `verification`. An absent triage, rating, treatment or verification is
  `None`. The treatment lists its `assumptions` sorted by ID. A rating view
  lists its factors (name, value as a member of the Python scale, rationale),
  the risk level as a member of the level scale, the risk `value` (a
  `decimal.Decimal`, `None` if the scheme has none) and the `vector` (the CVSS
  vector string, otherwise `None`). The core computes `residual` for every
  treatment. It marks explicitly supplied factors, even if the value is the
  same. Without a treatment, `residual` is `None`. For `Accept` it equals the
  rating. An `Eliminate` without an explicit residual has a result too (no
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
  follows the level: `risk HIGH (8.7) -> MEDIUM (5.9)`. For an `Eliminate`
  without a rating, a current threat shows the lowest level, e.g. `residual
  risk NONE`. A removed threat shows the change reference. An orphan with
  suggestions ends with `(did you mean '<id>', ...?)`. Undecided threats keep
  the suffix `(undecided: information is missing)`, and threats and eliminated
  threats whose treatment relies on an invalid assumption end with `(relies on
  an invalid assumption)`.

## Problems

Problems in the assessment are collected with all other problems and raised
together as `ModelError` (8.10).

A threat referenced by rule and element can't go stale through a rename, because
the objects carry their current IDs. A rule or element object that doesn't
resolve is therefore always a mistake. The same threat written as a string is an
orphan, or an eliminated threat if its treatment is `Eliminate`.

Lowering reports the problems that need the Python objects:

- an assessment that was created for another model, also for another object with
  the same ID (a model that was built twice);
- a rule, element or manual threat object, a control or an assumption that isn't
  part of the model;
- a rule object that isn't in the model's profile, also if the model has none;
- a method called twice on one entry;
- a rating or residual class of another scheme (for a matrix: with a factor
  scale that differs from the scheme's), and a factor value from another scale.
  pyright reports the value, too;
- something of the wrong type: a treatment, rating or verification the front end
  doesn't know, an item that isn't a `Control` or an `Assumption`, a date that
  is neither a `datetime.date` nor a string, a string or anything else where a
  list is expected;
- a scale whose member values aren't integers, since they are the weights.

The core reports the rest before the rules are evaluated:

- a string that isn't a threat ID, also as the target of a duplicate, a
  duplicate of itself, and two entries for one threat;
- a combination that isn't a valid entry (see "Entries" above): an entry that
  records nothing, a triage with anything else, a treatment or residual that
  needs a rating and has none, a verification without a treatment, without
  evidence or of `Accept`;
- an empty text: a rationale, justification, change reference or evidence entry;
- a date that isn't one;
- factors that don't fit the scheme: unknown or missing ones, and unknown
  variants or values of another scale;
- an unknown control or assumption, and an assumption that one treatment lists
  twice.

The checks of the rating scheme are in 8.6, those of controls, assumptions and
manual threats in 8.10.

A duplicate of a duplicate needs the generated threats. It is only checked for
entries whose threat and target are generated. The target counts as a duplicate
if its own target is generated, too. Otherwise its entry is orphaned and its
threat is *identified*. As with the model, problems found before evaluation stop
the analysis there, so this check only runs if nothing was found before.

### Messages

The tests hold the exact texts. These are the usual conventions, and a message
may differ where another form reads better (8.11 has what holds for all
problems):

- It starts with the entry it is about, by its threat ID: `assessment entry 'X':
  ...`. The part of the entry follows, if there is one: `, rating`, `, residual`
  or `, verification`, and then `, factor 'level'`.
- It names what was given, and what was expected if that isn't obvious.
- It shows a wrong Python object as Python does. For a rating of another scheme,
  the name of its class is enough.
- It says why, if the reason isn't obvious.

| Problem | Message |
|---------|---------|
| Two entries for one threat | `duplicate assessment entry 'X'` |
| A treatment without a rating | `assessment entry 'X': 'mitigate' needs a rating` |
| Verification of `Accept` | `assessment entry 'X': 'accept' can't be verified, there is nothing to implement` |
| A factor value from another scale | `assessment entry 'X', rating, factor 'level': expected RiskLevel, got <Level.HIGH: 3>` |
| Something that isn't a treatment | `assessment entry 'X': 3 is not a treatment` |
| A date of the wrong type | `assessment entry 'X', verification: the date must be a datetime.date, got 3` |

Bulk assessment via selectors and rule versioning with a "needs re-review" flag
are postponed (see the [roadmap](../roadmap.md)).
