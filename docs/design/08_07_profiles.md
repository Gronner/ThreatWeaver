# 8.7 Profiles

A profile has two parts
([ADR-0013](../adr/0013-profiles-on-a-standard-agnostic-core.md)):

- the **`Profile` object** has the rules, the rating scheme, the lint defaults
  and the report template. A model gets it with `Model(..., profile=...)`;
- the **package of the profile** is the Python package that exports this object.
  It can also export element types, property schemas and asset types, which a
  model imports and uses like its own. The `Profile` object doesn't list them.

In `examples/`, the quickstart uses `simple`, and the larger models use
`generic`, one of them with a profile derived from it.

- The core is standard-agnostic. Two built-in profiles share the same STRIDE
  rules: `generic` (`threatweaver.profiles.generic`) rates with CVSS v4.0, and
  `simple` (`threatweaver.profiles.simple`) with the simple scheme (8.6). The
  rule objects live in `threatweaver.profiles.generic`
  (`generic.tampering_flow`, ...), and `simple.profile` holds the same objects,
  so an entry names a threat with them under either profile.
- A package for a standard can use the same extension points as any user.
- A model uses at most one profile. Profiles can't be combined. Without a
  profile a model has no rules. It uses the simple scheme unless the model
  specifies a scheme of its own.
- A profile has an `id`, its `rules`, a `rating_scheme` (the simple scheme if
  none is given), `lints` (a `LintConfig`, 8.8) and a `template`, a directory
  with a report template (8.9) or none.
- A profile prescribes a rating scheme (`Profile(..., rating_scheme=...)`). A
  model replaces it with `Model(..., rating_scheme=...)`, with or without a
  profile
  ([ADR-0012](../adr/0012-pluggable-rating-schemes-with-factor-based-residual-risk.md)).
  The profile's lint threshold `untreated_risk_above` then may not fit the
  model's level scale (8.8).

## The rule set of `generic`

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
| `Flow` | `STRIDE.T.flow` | not authenticated, and the flow crosses a boundary |
| `Flow` | `STRIDE.I.flow` | not encrypted, and an asset in `data` has `confidentiality >= HIGH` |
| `Flow` | `STRIDE.D.flow` | an asset in `data` with `availability >= MEDIUM` |

- A rule without a condition is a **reminder**: one threat per element of its
  type, since nothing in the model can rule it out. The user triages it
  (`not_applicable`, with the reason) or removes the rule in a derived profile.
  The description of `STRIDE.R.data-store` says that it applies only if the
  store holds logs.
- An unset property can leave a threat undecided (ADR-0005). For example, a
  flow carrying one asset with no availability level gets an undecided
  `STRIDE.D.flow`. If another carried asset has `availability=Level.HIGH`,
  the threat is definite. A built-in condition over `data` does not match an
  empty data list. This does not affect reminders or rules that do not read
  `data`.
- These conditions are choices of the built-in profiles, not requirements
  of STRIDE. Flow tampering checks message protection at a trust boundary,
  even when no data is listed. Disclosure and denial of service can also
  matter within one trust zone. Data-store tampering depends on the integrity
  requirement of the stored data.
- The profiles check confidentiality from `HIGH` and integrity and
  availability from `MEDIUM`. They check carried or stored data, not assets
  that an element only affects. A profile that needs other thresholds or
  considers all affected assets can replace the rules.
- The IDs are `STRIDE.<letter of the category>.<element type>`, the Python
  names `<category>_<element_type>` (`spoofing_process`, `tampering_flow`,
  `disclosure_data_store`, `denial_of_service_flow`,
  `elevation_of_privilege_process`). They have no `addressed_by`, so the
  STRIDE default of 8.4 gives each threat its relevant controls.
- The set leaves out some threats on purpose: elevation of privilege on data
  stores and flows, which isn't in the chart, and threats of a trust boundary
  itself, since threats belong to DFD elements.
- The built-in profiles need no properties besides those of `FlowProps`
  (`encrypted` and `authenticated`), the assets and the derived
  `crosses_boundary`. Other element types keep empty property schemas.
- **What a user can rely on**
  ([ADR-0029](../adr/0029-derived-profiles-and-the-generic-rule-set.md)): from
  1.0 the ID, target type and category of a rule of `generic` never change, and
  no rule is added or removed before 2.0. Users can add their own to a derived
  profile, also with IDs that start with `STRIDE.`. New built-in rules come in a
  new profile. A minor version may change conditions, titles and descriptions. A
  patch version changes none. A changed condition can add or remove threats or
  change whether they are undecided. Check the changelog and review the
  assessment after an update. Replace a rule to keep its behavior, or pin the
  package version to keep the whole rule set.
- The built-in profiles set the lint `untreated-risk-above` to `warn` with the
  threshold `RiskLevel.HIGH`. `RiskLevel` is the level scale of the simple
  scheme and of CVSS (8.6), so it fits both.

## Describing the protection of a flow

`encrypted` means that encryption protects the data from disclosure in transit
to the intended recipient. `authenticated` means message integrity in transit:
the receiver detects changes or forgeries, for example by verifying a MAC or a
signature. A signed message can be authenticated without being encrypted.

For HTTPS between a browser and an API, set `encrypted=True` and
`authenticated=True` on both the request and the response if the browser
verifies the server and TLS protects the whole connection. The API need not
require a client certificate. TLS protects the request in transit even when
the API does not know who sent it. A client opening its own connection and
sending an unauthorized command is a separate threat.

Neither property follows from `protocol="https"`. If TLS ends at a proxy,
describe the protection of each flow separately. On a boundary crossing,
`encrypted=True` alone leaves `STRIDE.T.flow` undecided. Set `authenticated`
when you know whether the flow protects message integrity.

A property describes the flow in the scenario being analyzed. A control
records a safeguard and does not set a property. When analyzing a threat
before a mitigation, describe that initial state in the properties and
record the mitigation in the assessment.

## Deriving and overriding

Users can create their own profiles, or start from an existing profile and
override parts of it:

```python
profile = generic.profile.derive(
    "shop",
    add=[no_audit_logging],                    # rules the parent doesn't have
    replace=[tampering_unauthenticated_flow],  # same ID as a rule of the parent
    remove=[generic.repudiation_data_store],   # rules, or rule IDs
    rating_scheme=acme_risk,                   # KEEP (the default), None or a scheme
    lints=LintConfig({Lint.UNTREATED_RISK_ABOVE: LintLevel.DENY}),
    template=Path(__file__).parent / "shop",   # KEEP, None or a directory
)
```

- The rules of a profile can't be changed: `Profile.rules` is a read-only tuple.
  A built-in profile is shared by all models of the process, so a change would
  silently add or hide threats in the others. `derive` is the way to other
  rules. Profiles share the rule objects, too, and nothing stops an assignment
  such as `rule.when = ...`. Don't change a rule: write a new one with the same
  ID and pass it to `derive(replace=[...])`. The attributes of a rule aren't
  read-only, since that would weaken the static check of `Assessment.threat`,
  and changing one takes a deliberate assignment.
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

## The template

A profile with a `template` has a report template that `Analysis.report` uses
when it is given no `template=` of its own. An explicit `template=` wins, so
customization stays possible, and `derive(template=None)` gives a profile that
uses the default template. A profile package ships the directory as package
data in its wheel and passes `Path(__file__).parent / "template"`. A relative
path is relative to the working directory when the report is made. The
directory is checked when the report is made, with the errors of 8.9. The
built-in profiles have none and use the bundled default template.
