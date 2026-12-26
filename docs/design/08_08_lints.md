# 8.8 Lints (Checks)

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
| `data-store-without-data` | warn | Data stores without an asset in `data`. An asset the store only names with `assets=` doesn't count, since the rules read `DataStore.data`. One finding per store |
| `factor-without-rationale` | warn | Rated factor values (original or residual) without a rationale: one finding per rating and one per residual, which lists all its factors without a rationale in the order of the scheme (`threat 'X': the rating factors 'attack_complexity', 'user_interaction' have no rationale`; with one: `threat 'X': the residual factor 'level' has no rationale`). A residual the core computes (the default of `Eliminate`, or of `Transfer`) isn't checked, since the user didn't write it |
| `unverified-treatment` | allow | `Mitigate`, `Transfer` and `Eliminate` treatments in status *treated*, i.e. not yet verified. `Accept` can't be verified and is never reported |
| `untreated-risk-above` | allow | Threats in status *rated* (rated, no treatment, no triage) whose risk level is at or above the configured level. Unrated threats are `unassessed-threat`'s business |
| `residual-above-rating` | warn | Residual risk above the original rating: a higher level, or the same level and a higher risk value if the scheme has one (a CVSS score of 7.5 after 7.3). It can be intended, e.g. when a treatment increases the attack surface, and is then explained in the rationale |
| `mitigation-without-control` | warn | `Mitigate` treatments that reference no control |
| `paired-flows-not-opposite` | warn | Request/response pairs whose flows don't run in opposite directions, i.e. the source of one isn't the destination of the other. One finding per pair, listing both flows in `elements` and naming both in the message |
| `no-threat-sources` | warn | A model with elements that has neither rules nor manual threats, so that no threat is possible, e.g. since `profile=` was forgotten. One finding, which names no IDs, since it concerns the whole model |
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

`no-threat-sources` says that nothing was checked. A model without a profile is
allowed (8.7), but its empty result looks like a safe system. Rules that match
nothing are a result, so they give no finding, and neither does a model without
elements.

`data-store-without-data` doesn't compare a store with its flows. A flow into a
store isn't always a write: a query can carry a password that the database
doesn't keep. So an asset that is missing in a list with other assets isn't
found.

SR-CHK-03.4 asks for unvalidated and invalid assumptions. An invalid
assumption is reported through the treatments that rely on it (SR-ASM-08.2).
One that no treatment references has no lint, since nothing depends on it.
The report shows the status of every assumption (8.9).

Manual threats are threats like any other for the lints: `unassessed-threat`,
`orphaned-assessment` and the others treat them the same way, and a finding
names the threat and its element as usual. No lint is specific to them.

## Levels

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
  built-in profile gets the finding until the model sets a threshold. The model
  or the call can set a threshold that fits. A threshold of the wrong scale set
  by the model or the call is a problem, since it was written for this model. So
  is a profile whose threshold doesn't fit its own scheme: lowering reports it,
  since it knows both (`profile 'acme': untreated_risk_above RiskLevel.HIGH is
  not on the level scale AcmeLevel of its scheme 'acme.risk-4x4'`).
- The front end merges the layers (a dictionary merge, no analysis) and lowers
  the result into the key `lints` of the IR (8.10), with the layer that set
  `untreated_risk_above`. The core finds unknown lint IDs, unknown levels, and a
  risk level from the model or the call that isn't a variant of the scheme's
  level scale, as validation problems. They come back as `ModelError` with the
  other problems. `untreated-risk-above` with a level other than `allow` and no
  risk level is a problem, too.

## Findings and deny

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
  gives a single finding. For the locker shop it reads `38 threats are
  identified: there is no assessment yet`. It names no IDs, since it concerns
  every threat of `Analysis.threats`.
  At level `deny` it fails like any other finding. A model without threats has
  none.
- `unvalidated-assumption` has one finding per assumption, which names only
  the assumption: `assumption 'vpn-only' is unvalidated`.
  `treatment-relies-on-invalid-assumption` has one finding per affected
  treatment. It names the threat, its element unless the threat is eliminated,
  and all the invalid assumptions it relies on: `threat 'X': the 'mitigate'
  treatment relies on the invalid assumption 'vpn-only'` (with two or more:
  `the invalid assumptions 'a', 'b'`).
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
