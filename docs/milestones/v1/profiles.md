# Work package 3: the generic profile and the v1 example

The `generic` profile gets the STRIDE-per-element rule set (SR-GEN-05), a
`Profile` carries a report template (SR-PRF-02), and a profile is derived from
another by adding, replacing and removing rules (SR-PRF-03). Two worked
examples end the package: the first is the acceptance test of v1 and the
running example of the user guide, the second rates with CVSS. The
specification is chapter
[8.7](../../design/08_crosscutting_concepts.md#87-profiles) with small changes
to 8.4, 8.8 and 8.9, [ADR-0013](../../adr/0013-profiles-on-a-standard-agnostic-core.md)
(amended) and [ADR-0029](../../adr/0029-derived-profiles-and-the-generic-rule-set.md)
(new). As for work packages 1 and 2, the variations below are the acceptance
tests, and the code is a sketch of the API designed there. The IR and the
report data format don't change (IR 7, report format 6).

The rules and both examples were built as a throwaway prototype and run
through `analyze` before this document was written, so the counts and
statuses below are results, not estimates.

## Decisions

Decided by the maintainer on 2026-12-21:

1. **STRIDE per element, after Shostack.** External entity: S, R. Process: S,
   T, R, I, D, E. Data store: T, R, I, D. Data flow: T, I, D. The chart is from
   Hernan, Lambert, Ostwald and Shostack, "Uncover Security Design Flaws Using
   the STRIDE Approach" (MSDN Magazine, 2006), and from Shostack, "Threat
   Modeling: Designing for Security" (Wiley, 2014), Appendix B, Table B-0. Both
   list a data store as T, I, D. The book marks repudiation of a data store
   with a question mark and a note that it matters when the store holds logs.
   `generic` has the rule anyway, as a reminder whose description says that it
   applies only if the store holds logs. A store that doesn't is triaged
   `not_applicable`, or the rule is removed in a derived profile. No new
   treatment is needed.
2. **Reminders and conditions.** A rule without a condition is a reminder: it
   produces one threat per element of its type, since nothing in the model can
   rule it out. The rules for processes, for external entities and the
   repudiation rule for data stores are reminders (9 rules). The rules for
   data stores and flows have conditions over the assets they carry and over
   the properties flows already have (6 rules). An unset value is unknown, so
   a condition never hides a threat, it lets the user rule one out by saying
   something about the model (ADR-0005).
3. **No new properties in v1.** `ProcessProps`, `DataStoreProps` and
   `ExternalEntityProps` stay empty. Properties such as `authenticated` or
   `logging` on processes, `stores_logs` or `encrypted` on data stores would
   turn reminders into conditions, but they change the built-in schemas and
   every golden. They are a possible later addition, not a plan.
4. **Rule IDs follow `STRIDE.<letter>.<element-type>`.** The three rules of
   work package 1 are renamed for consistency: `STRIDE.T.flow-tampering`
   becomes `STRIDE.T.flow` and `STRIDE.I.unencrypted-confidential-flow`
   becomes `STRIDE.I.flow`. The Python names are `<category>_<element_type>`
   (`tampering_flow`, `disclosure_flow`). The old names and IDs go away before
   1.0. An entry that still uses an old ID is an orphan.
5. **What a user can rely on from 1.0** (ADR-0029): the ID, target type and
   category of a rule of `generic` never change, and no rule is removed before
   2.0. A minor version may add rules and change conditions, titles and
   descriptions. Both change which threats a model has, so the changelog lists
   them. A patch version changes none. A user who needs a fixed behavior
   replaces the rule in a derived profile.
6. **A profile carries a `template`**, a directory. `Analysis.report` uses it
   when it is given no `template=`, and an explicit one wins. `derive` can keep
   it, replace it or clear it (back to the default template). Element types,
   property schemas and asset types stay classes that the profile's package
   exports.
7. **`Profile.derive`** with `add`, `replace`, `remove`, `rating_scheme`,
   `lints` and `template`, and `extended` stays as the short form of
   `derive(add=...)`. A mistake is a `ModelError` raised by `derive`, listing
   all problems. The IR doesn't change, since a derived profile is a profile.
8. **Both built-in profiles set `untreated-risk-above` to `warn`**, with the
   threshold `RiskLevel.HIGH`. CVSS v4.0 and the simple scheme share the scale
   `RiskLevel`, so the threshold fits both.
9. **Two examples.** The first uses the `generic` profile derived, a component
   used twice, a request/response pair, assets outside the diagram, a control
   with a kind, an assumption, a manual threat and an assessment with a matrix
   scheme (`Model(rating_scheme=)`). It also shows `lint-config-not-applicable`
   as an expected finding. The second is the plain `generic` profile with CVSS
   v4.0.
10. **Tests that need exactly three rules get their own rules and profile.**
    The web shop fixture has its own profile since the `retire-m0` change
    (`webshop.md`). `tests/python/three_rules.py` holds copies of the three
    first rules of `generic` with their old IDs, and the fixture and the
    other tests use them. So the rename of the rule IDs touches the tests of
    `generic` only, and the fixture's golden IR and reports stay as they are.
    It changes no API.
11. **One new ADR**, ADR-0029, for `derive`, the rule naming scheme and the
    stability of the rule set. ADR-0013 is amended in place.

## 1. The rule set of `generic`

The 15 rules, in this order in `generic.profile.rules`. Titles are templates
(8.4); every rule also has a description. `Level` is `threatweaver.props.Level`
(`LOW`, `MEDIUM`, `HIGH`).

| Rule ID | Python name | Target | Condition | Title |
|---------|-------------|--------|-----------|-------|
| `STRIDE.S.external-entity` | `spoofing_external_entity` | `ExternalEntity` | none | `{{ target.name }} can be spoofed` |
| `STRIDE.R.external-entity` | `repudiation_external_entity` | `ExternalEntity` | none | `{{ target.name }} can deny its actions` |
| `STRIDE.S.process` | `spoofing_process` | `Process` | none | `{{ target.name }} can be spoofed` |
| `STRIDE.T.process` | `tampering_process` | `Process` | none | `{{ target.name }} can be tampered with` |
| `STRIDE.R.process` | `repudiation_process` | `Process` | none | `Actions of {{ target.name }} can be denied` |
| `STRIDE.I.process` | `disclosure_process` | `Process` | none | `{{ target.name }} can disclose information` |
| `STRIDE.D.process` | `denial_of_service_process` | `Process` | none | `{{ target.name }} can be made unavailable` |
| `STRIDE.E.process` | `elevation_of_privilege_process` | `Process` | none | `{{ target.name }} can be made to do more than intended` |
| `STRIDE.T.data-store` | `tampering_data_store` | `DataStore` | `data.any(integrity >= MEDIUM)` | `Data in {{ target.name }} can be tampered with` |
| `STRIDE.R.data-store` | `repudiation_data_store` | `DataStore` | none | `Actions on {{ target.name }} can be denied` |
| `STRIDE.I.data-store` | `disclosure_data_store` | `DataStore` | `data.any(confidentiality >= HIGH)` | `Data in {{ target.name }} can be disclosed` |
| `STRIDE.D.data-store` | `denial_of_service_data_store` | `DataStore` | `data.any(availability >= MEDIUM)` | `{{ target.name }} can be made unavailable` |
| `STRIDE.T.flow` | `tampering_flow` | `Flow` | `~encrypted & crosses_boundary` | `Data on {{ target.name }} can be tampered with` |
| `STRIDE.I.flow` | `disclosure_flow` | `Flow` | `~encrypted & data.any(confidentiality >= HIGH)` | `Confidential data sent unencrypted over {{ target.name }}` |
| `STRIDE.D.flow` | `denial_of_service_flow` | `Flow` | `data.any(availability >= MEDIUM)` | `{{ target.name }} can be disrupted` |

- `encrypted` is `FlowProps.encrypted`. `data` is `DataStore.data` or
  `Flow.data`, the assets the element holds or carries (8.4), and
  `integrity`, `confidentiality` and `availability` are the properties of
  `Asset`.
- `any` over no assets is false, so a data store or flow without assets has no
  threat from these rules (`flow-without-data` finds the flow). Over assets
  with the level unset it is unknown, and the threat is *undecided* (8.10).
- The description of `STRIDE.R.data-store` says that the threat applies only
  if the store holds logs. The description of every other reminder says what
  it reminds of in a sentence.
- The rules have no `addressed_by`: the STRIDE default of their category
  applies (8.4), so `STRIDE.T.flow` lists a control of kind `INTEGRITY` as a
  relevant control, `STRIDE.S.process` one of kind `AUTHENTICATION`, and so
  on.
- The thresholds are the maintainer's: confidentiality from `HIGH` (as the
  rule of work package 1 had it), integrity and availability from `MEDIUM`.
- What the set doesn't cover, on purpose: elevation of privilege on data
  stores and flows (not in the chart), threats of a trust boundary itself
  (Shostack's essay mentions them, the model has no element for them), and
  the repudiation of a store that holds no logs, which is the user's call.
- `simple.profile` holds the same rule objects as `generic.profile`, as
  before, with the simple scheme.

## 2. What a profile is

```python
KEEP = Keep.KEEP          # "unchanged" in derive; None means "none/default"

class Profile[R]:
    def __init__(self, id: str, *, rules=(), rating_scheme=None, lints=None,
                 template: str | os.PathLike[str] | None = None): ...

    def derive(self, id: str, *, add=(), replace=(), remove=(),
               rating_scheme=KEEP, lints=None, template=KEEP) -> Profile: ...

    def extended(self, id: str, *rules: Rule[Any]) -> Profile[R]:
        return self.derive(id, add=rules)
```

- **`derive`** returns a new profile and leaves the parent alone. The steps
  are `remove`, `replace`, `add`, in this order.
  - `remove` takes rules or rule IDs. The rule has to be one of the parent
    (the same object), a string has to be an ID of the parent.
  - `replace` takes rules whose ID is the ID of a rule of the parent. The new
    rule takes the old one's place in the list. It may have another target,
    category and condition; the ID is what entries refer to.
  - `add` takes rules whose ID the parent doesn't have. An ID that exists is a
    problem that points to `replace`.
  - A rule ID named twice in `add`, `replace` and `remove` is a problem, and so
    is an item that isn't a rule (or an ID for `remove`).
  - All problems of one call are collected in one `ModelError`, as for
    `Component`.
- **`rating_scheme`**: `KEEP` keeps the parent's scheme, `None` is the simple
  scheme, as for `Profile(...)`. The result is typed with the new rating class
  (overloads, as the constructor has). The parent's `untreated_risk_above`
  stays if it is a member of the new scheme's level scale. Otherwise it's
  dropped, and so is the level the parent gave `untreated-risk-above`: the
  lint goes back to `allow`, since its threshold was written for the old
  scale. The user turns it on again with a level and a threshold in `lints=`,
  or on the model. (Leaving it at `warn` would make `generic.profile.derive(...,
  rating_scheme=acme)` fail at `analyze`, while `Model(rating_scheme=acme)`
  only warns.)
- **`lints`** merges over the parent's configuration: a level that is given
  wins for its lint, the others stay, and `untreated_risk_above` replaces the
  parent's if given. A level can't be removed again, only set.
- **`template`**: `KEEP`, `None` (no template, the default one is used) or a
  directory.
- **A profile package** ships its template as package data inside the wheel,
  and gives `Profile(template=Path(__file__).parent / "template")`. The
  directory isn't checked when the profile is made: `Analysis.report` reports
  a missing directory as it does for `template=`. A relative path is relative
  to the working directory at the time of the report, so a profile package
  uses `Path(__file__).parent`.
- **Entries and replaced rules.** An entry that names a rule by object needs
  the object that is in the model's profile (8.5). After `replace`, the old
  rule object is no longer in it. Using it is the existing problem `rule
  'STRIDE.T.flow' is not in the profile 'pickup'`. A string ID keeps working.
- **`Analysis.report(template=None)`**: `analyze` hands the template of the
  model's profile to the `Analysis`, which uses it when `template` is `None`.
  There is no change in the core, which gets a directory or none as before.
- **A custom scale and the lint defaults.** A model that sets
  `rating_scheme=` to a scheme with its own level scale gets
  `lint-config-not-applicable` from a built-in profile, since the profile's
  threshold is `RiskLevel.HIGH`. This is intended and example A shows it; the
  user guide shows the fix next to it:
  `Model(lints=LintConfig(untreated_risk_above=AcmeLevel.HIGH))`.
- **Lint defaults of the built-in profiles.** `generic.profile` and
  `simple.profile` set `LintConfig({Lint.UNTREATED_RISK_ABOVE: LintLevel.WARN},
  untreated_risk_above=RiskLevel.HIGH)`. A model with a scheme of another scale
  gets `lint-config-not-applicable` once (8.8), as before; `RiskLevel` is the
  scale of `simple` and CVSS (8.6).

## 3. Example A: the pickup shop

The web shop fixture (`tests/data/webshop.md`) plus pickup lockers. It is
the acceptance test of v1 and the running example of the user guide:
`examples/locker_shop.py` (its `build(...)` makes the model and assessment, and
`python examples/locker_shop.py` writes a PDF), with the golden IR
`tests/data/locker_shop.ir.json` and the report goldens
`tests/data/report/locker-shop.txt` and `locker-shop-assessed.txt`. The details
of `f-order`, `f-confirm` and `orders` are those of the fixture, with the
levels below.

```python
profile = generic.profile.derive(
    "pickup",
    add=[no_audit_logging, unauthenticated_safety_flow, flow_weaker_than_counterpart],
    replace=[tampering_unencrypted_flow],     # STRIDE.T.flow without the boundary
    remove=[generic.repudiation_data_store],  # the database holds no logs
)

card_data = Asset("card-data", "Card data",
                  confidentiality=Level.HIGH, integrity=Level.HIGH)
order_data = Asset("order-data", "Order data", confidentiality=Level.MEDIUM,
                   integrity=Level.HIGH, availability=Level.LOW)

def locker(id: str, *, authenticated: bool | None = None) -> Component:
    controller = Process("controller", "Locker controller")
    lock = ExternalEntity("lock", "Door lock")
    command = Asset("command", "Unlock command", confidentiality=Level.MEDIUM,
                    integrity=Level.HIGH, availability=Level.HIGH)
    injury = SafetyAsset("injury", "Injury to a person at the locker",
                         severity=Severity.SEVERE)
    lock_auth = Control("lock-auth", "Lock checks the controller's identity",
                        kinds=[ControlKind.AUTHENTICATION,
                               ControlKind.AUTHORIZATION], evidence=["DOC-31"])
    lock_signing = Control("lock-signing", "Commands carry a MAC",
                           kinds=[ControlKind.INTEGRITY])
    props = (FlowProps(encrypted=True) if authenticated is None
             else FlowProps(encrypted=True, authenticated=authenticated))
    unlock = Flow("f-unlock", "Unlock door", controller, lock, data=[command],
                  assets=[injury], props=props, controls=[lock_auth, lock_signing])
    return Component(id, "Pickup locker", flows=[unlock],
                     controls=[lock_auth, lock_signing],
                     assets=[command, injury],
                     ports={"controller": controller, "lock": lock})

berlin = locker("locker-berlin", authenticated=True)
paris = locker("locker-paris")            # authenticated is not set
# sync-berlin and sync-paris are request_response(...) as in model-features.md:
# the request is encrypted, the response of berlin isn't.
reputation = Asset("reputation", "Trust in the shop's brand")  # no element names it
brand_trust = Assumption("brand-trust", "Customers trust the shop",
                         relates_to=[reputation])
door_forced = ManualThreat("door-forced", "Door forced open by hand",
                           element=berlin.port("lock"),
                           category=Stride.TAMPERING)

model = Model("pickup", "Pickup shop", profile=profile, rating_scheme=acme_risk,
              flows=[...], components=[berlin, paris], boundaries=[internet,
              cloud, field], assets=[reputation], assumptions=[brand_trust],
              threats=[door_forced])
```

The lock is an `ExternalEntity` (a device outside the software), which keeps
the processes at three. `FlowProps(encrypted=True, authenticated=None)` of
the sketch in `model-features.md` is a lowering problem (`expected bool, got
None`): a property that isn't set is left out, as above.

This example supersedes the one of `model-features.md`: it builds on it, but
the IDs and the profile differ (`SHOP.` and `SAFETY.` instead of `EX.`, the
generic rule set instead of the three rules). Its own rules are
`no_audit_logging`
(`SHOP.no-audit-logging`, `WebApp`, `~WebAppProps.audit_logging`),
`unauthenticated_safety_flow` (`SAFETY.unauthenticated-safety-flow`, category
`ELEVATION_OF_PRIVILEGE`, condition as there), `flow_weaker_than_counterpart`
(`SHOP.flow-weaker-than-counterpart`, the guard `{% if pair %}` in the title).
`tampering_unencrypted_flow` has the ID `STRIDE.T.flow`, the category
`TAMPERING`, the target `Flow` and the condition `~FlowProps.encrypted`. The
scheme is the 4×4 matrix of
[rating-schemes.md](rating-schemes.md#1-a-matrix-with-the-organizations-own-levels)
(`acme.risk-4x4`, `AcmeLevel`).

### Expected threats

37 threats: 36 from 15 rules and one manual threat (the IDs are
`<rule>@<element>`):

| Rule | Elements | Count |
|------|----------|-------|
| `STRIDE.S.external-entity`, `STRIDE.R.external-entity` | `customer`, `locker-berlin/lock`, `locker-paris/lock` | 3 + 3 |
| `STRIDE.S.process`, `.T.`, `.R.`, `.I.`, `.D.`, `.E.` | `orders/api`, `locker-berlin/controller`, `locker-paris/controller` | 6 × 3 |
| `STRIDE.T.data-store` | `orders/db` | 1 |
| `STRIDE.T.flow` (the replaced rule) | `f-order`, `orders/f-store`, `sync-berlin-response` | 3 |
| `STRIDE.I.flow` | `f-order` | 1 |
| `STRIDE.D.flow` | `f-order` (undecided), `locker-berlin/f-unlock`, `locker-paris/f-unlock` | 3 |
| `SHOP.no-audit-logging` | `orders/api` | 1 |
| `SAFETY.unauthenticated-safety-flow` | `locker-paris/f-unlock` (undecided) | 1 |
| `SHOP.flow-weaker-than-counterpart` | `f-order`, `sync-berlin-response` | 2 |
| `locker-berlin/door-forced` (manual) | `locker-berlin/lock` | 1 |

Reasons that need saying:

- `STRIDE.D.flow@f-order` is undecided: `card-data` has no `availability`
  (unknown) and `order-data` has `LOW`, so `any` is unknown.
- `STRIDE.T.flow@orders/f-store` exists only because the rule is replaced: the
  flow is unencrypted and doesn't cross a boundary.
- `SAFETY.unauthenticated-safety-flow@locker-paris/f-unlock` is undecided:
  `authenticated` isn't set, and the flow affects `locker-paris/injury`
  (`SEVERE`).

Non-matches:

| Element | Rule it must not match | Reason |
|---------|------------------------|--------|
| `orders/db` | `STRIDE.I.data-store`, `STRIDE.D.data-store` | `order-data` is `MEDIUM` confidential and `LOW` available |
| `orders/db` | `STRIDE.R.data-store` | The rule is removed |
| `f-confirm`, `sync-berlin-request`, `sync-paris-request`, `sync-paris-response` | `STRIDE.T.flow`, `STRIDE.I.flow`, `SHOP.flow-weaker-than-counterpart` | Encrypted |
| `f-confirm`, `sync-*`, `orders/f-store` | `STRIDE.D.flow` | `order-data` is `LOW` available |
| `orders/f-store` | `STRIDE.I.flow`, `SHOP.flow-weaker-than-counterpart` | Only `MEDIUM` confidential data. The flow has no counterpart |
| `locker-berlin/f-unlock` | `SAFETY.unauthenticated-safety-flow` | `authenticated` is `True` |

### Affected assets and relevant controls

| Threat | `affected_assets` | `relevant_controls` |
|--------|-------------------|---------------------|
| `STRIDE.T.flow@f-order` | `card-data`, `order-data` | `order-signing` (`INTEGRITY`) |
| `SAFETY.unauthenticated-safety-flow@locker-paris/f-unlock` | `locker-paris/command`, `locker-paris/injury` | `locker-paris/lock-auth` (`AUTHORIZATION`). `lock-signing` is `INTEGRITY`, which the category doesn't address |
| `STRIDE.D.flow@locker-berlin/f-unlock` | `locker-berlin/command`, `locker-berlin/injury` | none (`AVAILABILITY`: no control has it) |

### The assessment

Five entries, with the matrix of the rating-schemes example:

| Entry | Result |
|-------|--------|
| `STRIDE.T.flow@f-order`: `LIKELY` × `MAJOR` = `CRITICAL`, `Mitigate` with `order-signing`, residual `UNLIKELY` × `MAJOR` = `MEDIUM`, verified | verified |
| `STRIDE.I.flow@f-order`: `POSSIBLE` × `MAJOR` = `HIGH` | rated |
| `STRIDE.S.external-entity@customer`: `not_applicable` | triaged |
| `STRIDE.R.process@orders/api`: `UNLIKELY` × `MODERATE` = `MEDIUM`, `Accept` | treated |
| the manual threat `door-forced`: `POSSIBLE` × `SEVERE` = `CRITICAL`, `Transfer` | treated |

The other 32 threats are *identified*. `text()` lists every threat, sorted
by element and then by rule. These are its lines for the five assessed
threats, in output order (the others are in between):

```text
STRIDE.S.external-entity@customer: triaged, not applicable
STRIDE.I.flow@f-order: rated, risk HIGH
STRIDE.T.flow@f-order: verified, mitigate, risk CRITICAL -> MEDIUM
locker-berlin/door-forced@locker-berlin/lock: treated, transfer, risk CRITICAL
STRIDE.R.process@orders/api: treated, accept, risk MEDIUM
```

### Expected lint findings

- `unassessed-threat`: 32, one for each threat that is identified.
- `unvalidated-assumption`: `brand-trust`.
- `lint-config-not-applicable`: one. `untreated-risk-above doesn't run: its
  threshold 'threatweaver.rating.RiskLevel.HIGH' from the profile 'pickup'
  isn't on the level scale 'locker_shop.AcmeLevel' of the scheme
  'acme.risk-4x4'`.
- Nothing else: every element has a flow and every flow carries an asset,
  every rating has rationales, and no required property is missing.

Without an assessment, the 37 threats are *identified* and the findings are 37
`unassessed-threat`, the assumption and the not-applicable lint.

### Report

The golden report text of the model with and without the assessment
(`tests/data/report/locker-shop*.txt`, written like the web shop's) shows: the
37 threats, the matrix in the scope section, the pair columns, relevant
controls first, the kinds and evidence of `lock-auth`, `reputation` under the
assets that no element names, the assumption, the manual threat marked as
added manually and the lint findings. The PDF check (`pypdf`) finds the 37
threat titles.

## 4. Example B: the web shop with CVSS

The plain `generic` profile and no `Model(rating_scheme=)`, so the model rates
with CVSS v4.0. It has the elements of the web shop fixture, with `api` a
plain `Process`: `customer`, `api`, `db` (a `DataStore` with `order-data`),
the flows `f-order`, `f-confirm` (paired with it) and `f-store`, and the
boundaries `internet` and `cloud`. The assets are
`card-data` (`HIGH` confidentiality and integrity, no availability) and
`order-data` (`MEDIUM`, `HIGH`, `LOW`). The code is
`examples/web_shop_cvss.py` with the golden IR `tests/data/web_shop_cvss.ir.json`
and the report golden `tests/data/report/web-shop-cvss-assessed.txt`.

13 threats, one per rule except the ones that don't match: `S` and `R` for
`customer`; `S`, `T`, `R`, `I`, `D`, `E` for `api`; `STRIDE.T.data-store@db`
and `STRIDE.R.data-store@db`; `STRIDE.T.flow@f-order` (`f-store` doesn't
cross a boundary), `STRIDE.I.flow@f-order` (`card-data`) and
`STRIDE.D.flow@f-order` (undecided, as above). `STRIDE.I.data-store` and
`STRIDE.D.data-store` don't match `db`.

Assessment, three entries: `STRIDE.T.flow@f-order` rated with the vector of
rating-schemes.md section 2 (8.7, `HIGH`), `Mitigate` with `order-signing` and
the residual `AT:P`, `PR:H` (5.9, `MEDIUM`), verified; `STRIDE.I.flow@f-order`
rated `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` (8.7,
`HIGH`), no treatment; `STRIDE.S.external-entity@customer` `not_applicable`.

The lines of the three assessed threats, in output order:

```text
STRIDE.S.external-entity@customer: triaged, not applicable
STRIDE.I.flow@f-order: rated, risk HIGH (8.7)
STRIDE.T.flow@f-order: verified, mitigate, risk HIGH (8.7) -> MEDIUM (5.9)
```

Findings: `unassessed-threat` 10 and one `untreated-risk-above` (`threat
'STRIDE.I.flow@f-order' is rated HIGH and has no treatment (reported from
HIGH)`), because the profile's `warn` and `HIGH` apply to the CVSS scale.
No `lint-config-not-applicable`.

## Variations

Each is a test. Python tests build the model in the test, results are checked
exactly and problems word for word.

### The rule set

1. `generic.profile.rules` has the 15 rules of the table, with these IDs,
   targets, categories and Python names, in this order. Every ID is
   `STRIDE.<value of the category>.<element-type>`.
2. `simple.profile.rules` are the same objects as `generic.profile.rules`
   (identity), its scheme is the simple scheme and its lint defaults those of
   `generic`.
3. One element of each type of the web shop (example B) gives exactly the 13
   threats above, and none is *undecided* except `STRIDE.D.flow@f-order`.
4. `STRIDE.T.data-store`: a store with an asset of integrity `LOW` has no
   threat, `MEDIUM` and `HIGH` have, an asset without `integrity` gives an
   undecided threat, a store without assets has none. Two assets, one `LOW`
   and one `HIGH`, give one threat.
5. `STRIDE.I.data-store` and `STRIDE.D.data-store`: the same with
   confidentiality from `HIGH` and availability from `MEDIUM`.
6. `STRIDE.T.flow`: unencrypted and crossing: a threat. Encrypted: none.
   Unencrypted and inside one boundary: none. `encrypted` unset and crossing:
   an undecided threat. Nested boundaries count as crossings, as before.
7. `STRIDE.I.flow`: unencrypted with `HIGH` confidential data: a threat; with
   `MEDIUM`: none; with an unset confidentiality: undecided; encrypted: none.
8. `STRIDE.D.flow`: availability `LOW` and no assets: none; `MEDIUM`: a
   threat; unset: undecided.
9. Every rule is targeted at the type that declares what its condition uses
   (ADR-0023): the model of variation 3 lowers without problems.
10. A threat of `STRIDE.R.data-store` for a store with no assets, and its
    description contains `holds logs`. Triaged with `not_applicable` it has
    the status *triaged*.
11. An entry with the old ID `STRIDE.T.flow-tampering@f-order` is an orphan
    (`unknown_rule`), and so is
    `STRIDE.I.unencrypted-confidential-flow@f-order`.
12. Relevant controls follow the category: a control of kind `INTEGRITY` on
    `f-order` is relevant for `STRIDE.T.flow`, not for `STRIDE.I.flow`.
13. Every title and description of `generic` renders for every element its
    rule targets, also for an element without assets, properties or a
    counterpart: the model of variation 3 plus an empty data store, an
    unpaired flow and a flow without data analyzes without a problem.

### Deriving profiles

14. `derive("x", add=[r])` has the rules of the parent and `r` last;
    `extended("x", r)` gives an equal profile. The parent is unchanged.
15. `replace=[r]` puts `r` where the rule with its ID was. The model's
    threats use `r`. The parent's object in an entry is the problem `...:
    rule 'STRIDE.T.flow' is not in the profile 'pickup'`, its string ID works.
16. `remove=[rule]` and `remove=["STRIDE.R.data-store"]` give the same
    profile. The removed rule has no threats.
17. Problems, all in one `ModelError`, in the order remove, replace, add, then
    the IDs named twice (each once, in the order they repeat):
    `profile 'x': remove: the profile 'generic' has no rule 'NOPE'`, the same
    for `replace`, `profile 'x': add: the profile 'generic' already has a rule
    'STRIDE.S.process', use replace`, `profile 'x': the rule ID
    'STRIDE.S.process' is given twice`, `profile 'x': add: 1 is not a rule`,
    `profile 'x': remove: 2.5 is not a rule or a rule ID`, `profile 'x':
    remove: the rule 'A' is not the rule of that ID in the profile 'generic'`
    (a rule object that isn't the parent's) and `profile 'x': the template 3
    is not a path`.
18. `derive` of a derived profile keeps the rules, the scheme, the lint
    configuration and the template of the first.
19. `rating_scheme=KEEP` keeps the scheme and its type; a scheme of another
    class gives `Profile[NewRating]` (pyright, `test_typing.py`); `None` gives
    the simple scheme.
20. With `rating_scheme=acme_risk` and no `lints=`, the threshold
    `RiskLevel.HIGH` of `generic` is dropped and `untreated-risk-above` is
    `allow` (the level of the parent is dropped with it): the model analyzes
    without a finding of that lint and without a problem. With
    `lints=LintConfig({Lint.UNTREATED_RISK_ABOVE: LintLevel.WARN},
    untreated_risk_above=AcmeLevel.HIGH)` the lint runs on the new scale and
    there is no `lint-config-not-applicable`. A `lints=` that sets the level
    `WARN` but no threshold is the problem of 8.8. With
    `rating_scheme=cvss40.scheme` the threshold and the level stay.
21. `lints=` merges: the level of one lint is set and the others of the
    parent stay. Giving a level for a lint the parent has replaces it.
22. `template=KEEP` keeps, `None` clears, a path sets it.

### Template

23. A profile with `template=` a directory whose `main.typ` writes a marker
    gives a report that has the marker. `report(template=other)` has the other
    marker. `derive(template=None)` has the default report again.
24. A model without a profile, or with a profile without a template, is
    reported with the default template, byte for byte as before (the report
    goldens don't change).
25. A missing template directory of a profile is a `ReportError` when the
    report is made, with the same message as for `template=`, and
    `analyze` works.
26. The IR of a model whose profile has a template equals the IR of the same
    model without it, and the report data (`format`) is the same.

### Lints

27. `generic.profile.lints` and `simple.profile.lints` set
    `untreated-risk-above` to `warn` with `RiskLevel.HIGH`. A model rated
    `HIGH` and untreated has the finding. `Model(lints=...)` and
    `analyze(lints=...)` still win over the profile.
28. `Model(profile=generic.profile, rating_scheme=simple)` has no
    `lint-config-not-applicable`: `RiskLevel` is on both.

### The examples

29. Example A without an assessment: 37 *identified* threats with the IDs of
    the tables, `undecided` for the two that are, and the 37 findings of
    `unassessed-threat` plus `unvalidated-assumption` and
    `lint-config-not-applicable` (word for word).
30. Example A with the assessment: the statuses of the table, the text output
    above, the 32 `unassessed-threat` findings, `unvalidated-assumption` and
    `lint-config-not-applicable`.
31. Every non-match of the table, and the affected assets and relevant
    controls of the table.
32. Example A: the golden IR (`UPDATE_GOLDEN=1`), the golden reports, and the
    numbers of the scope section and the lint summary and the matrix in the
    scope section (the report data isn't reachable from Python, so the PDF text
    is what is checked).
33. Example B: the 13 threats, the statuses, the text output, the scores 8.7,
    8.7 and 5.9, and the findings above.
34. Changing example A: `authenticated=True` on `locker-paris` removes
    `SAFETY.unauthenticated-safety-flow@locker-paris/f-unlock`; setting
    `availability=Level.LOW` on `card-data` makes `STRIDE.D.flow@f-order`
    disappear; removing `replace=` brings back the default `STRIDE.T.flow`
    (two threats, `orders/f-store` is gone).
35. The wheel check (`just test-wheel`) runs the examples as part of the whole
    suite, as for the web shop fixture.

## Order of the implementation

Each step is green on its own (`just lint`, `just test`).

1. **`profile-design`** (this document, 8.7, 8.4, 8.8, 8.9, ADR-0013,
   ADR-0029, glossary, trace). Reviewed before any code.
2. **`profile-test-profile`**: `tests/python/three_rules.py` holds copies of
   the three current rules (`spoofing`, `flow_tampering`,
   `unencrypted_confidential_flow`, with their old IDs) and profiles with them
   (`profile` with the simple scheme, and one with CVSS). `webshop.py` and the
   tests that rely on exactly these rules or on no lint defaults use them
   instead of `generic.profile`, `simple.profile` and `generic.<rule>` (96
   references in 14 test files; `test_lints.py` has 23, `test_typing.py` 16
   and `test_assessment.py` 15). `webshop.md` says that the fixture has its
   own rules. No behavior changes. The only golden change is the profile line
   of `tests/data/report/plain.txt`, since the report prints the profile ID.
3. **`profile-derive`**: `Profile.derive`, `extended` on top of it, `Keep`,
   `template` on `Profile`, the merge of lints, `test_profiles.py` (variations
   14 to 22) and the typing checks (`test_typing.py`).
   Files: `profiles/__init__.py`, `lints.py` (`LintConfig.on_scale`),
   `_fields.py` (`StrPath`), `test_profiles.py`, `test_typing.py`.
4. **`profile-rules`**: the 15 rules in `profiles/generic.py` with the new
   names and IDs, `simple.py`, the lint defaults, the rule tests of variations 1
   to 13, 27 and 28. Files: `profiles/generic.py`, `profiles/simple.py`,
   `test_generic_profile.py`. The old IDs (`STRIDE.T.flow-tampering`,
   `STRIDE.I.unencrypted-confidential-flow`, `generic.flow_tampering`,
   `generic.unencrypted_confidential_flow`) are renamed in
   `docs/design/08_crosscutting_concepts.md` (16 places, where the examples
   mean the built-in rules), `docs/design/06_runtime_view.md`,
   `docs/adr/0007-...` and `docs/design/12_glossary.md` (examples of the ID
   format). They stay in `tests/data/webshop.md`, `tests/python/three_rules.py`
   and its users, the Rust tests and the golden IR of the fixture, and in
   `rating-schemes.md`
   and `model-features.md`, whose examples describe the web shop fixture:
   each of the two has a note at its top that says so, and that its Python
   identifiers are sketches. ADR-0029 names the old IDs on purpose.
5. **`profile-template`**: `analyze` passes the template, `Analysis.report`
   uses it; variations 23 to 26 with a template directory in `tests/data`.
   Files: `analysis.py`, `_lower.py` only if the template needs to travel with
   the lowering result, `test_report.py`, `_core.pyi` unchanged.
6. **`profile-example`**: examples A and B, their goldens and report texts,
   variations 29 to 35, the trace in the v1 README (SR-GEN-05, SR-PRF-02,
   SR-PRF-03 and the work package text). The examples live in `examples/`
   (decided with the maintainer: not shipped in the wheel or the sdist, found by
   users in the repository, imported by the tests through `pythonpath` in
   `pyproject.toml`). Files: `examples/locker_shop.py`,
   `examples/web_shop_cvss.py`, `examples/README.md`, `test_v1_examples.py`,
   `tests/data/*`, `pyproject.toml` (pytest and pyright paths), `.gitignore`
   (the PDFs), `wheels.yaml` (path filter), the README.

No Rust change is planned. If one turns up, it gets the mutation check of the
test-driven-development skill; the Python code (`derive`, the merge, the
template precedence) is checked with the same script.
