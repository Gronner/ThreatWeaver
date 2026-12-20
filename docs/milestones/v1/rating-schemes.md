# v1 Work Package 1: Rating Schemes

This document carries the worked example of work package 1 of the
[v1 milestone](README.md): the likelihood × impact matrix, custom schemes from
the combination vocabulary, CVSS v3.1 and v4.0, the numeric risk value, a
model that chooses its own scheme, and the generic typing of profiles, models
and assessments. The specification is chapter
[8.6](../../design/08_crosscutting_concepts.md#86-rating-schemes) with the
changes to 8.5, 8.7 to 8.10 and 8.12, and
[ADR-0028](../../adr/0028-cvss-scores-from-the-cvss-crate.md). As for M0
([example-model.md](../m0/example-model.md)), the variations below are the
acceptance tests, and the code is a sketch of the API designed there.

All examples use the M0 web shop
([model elements and rules](../m0/example-model.md#model-elements)): the
threats `STRIDE.T.flow-tampering@f-order`,
`STRIDE.I.unencrypted-confidential-flow@f-order`,
`STRIDE.S.external-entity@customer` and `STRIDE.R.no-audit-logging@orders/api`.

## Decisions

Decided by the maintainer on 2026-12-20:

1. **The lowest level stands for no risk, whatever its name.** An
   organization's scale may start at `LOW` (scenario E2). Python makes equal
   weights aliases, so the lowest member is unique. ADR-0012 is amended.
2. **The residual of an `Eliminate` without a residual of its own has no
   factors**, the lowest level and no risk value, for every scheme including
   the simple one. Setting the factors to their lowest members would leave
   many matrices with a residual above the lowest level, and CVSS has no
   lowest vector by intent.
3. **A model without a profile rates with the simple scheme.** The built-in
   `generic` profile rates with CVSS v4.0, and a new `simple` profile has the
   same STRIDE rules with the simple scheme. The M0 example switches to the
   `simple` profile.
4. **A model can replace its profile's scheme** (`Model(rating_scheme=...)`,
   also without a profile). If the profile's `untreated_risk_above` is then
   on another level scale, `untreated-risk-above` doesn't run and the new lint
   `lint-config-not-applicable` (warn) says so once.
5. **The matrix and the custom schemes are compositions of the combination
   vocabulary**, evaluated with integers only, in one data kind `composed`.
   The matrix's factors are `likelihood` and `impact`, and it has no risk
   value; anything else is a custom scheme.
6. **CVSS with the Base metrics only, computed by the `cvss` crate as it is.**
   The crate's v4.0 rounding differs from FIRST's web calculator for 522 of
   the 104,976 Base vectors (none changes the level); the documentation says
   so. Threat, Environmental and Supplemental metrics are on the roadmap. Our
   tests cover the integration, not the crate's formulas.
7. **CVSS takes typed fields and vector strings.** The level follows the
   severity scale of the specification (v3.1 Table 14, v4.0 Table 22), not
   configurable.
8. **Risk values are decimal strings in the result and `decimal.Decimal` in
   the views.**
9. **pyright is the type checker we test with; mypy and pyrefly are best
   effort** (decision 5 of the milestone). A switch to pyrefly is on the
   roadmap.
10. **No lint for a `Mitigate` whose residual changes nothing**: it can be
    intended.
11. **No tables of ISO/SAE 21434 or IEC 62443 in examples or tests.** Their
    concepts and methods may be used, their tables not reproduced. The custom
    scheme below is invented and only shaped like them.

Decided by the maintainer after the review of the design, on 2026-12-20:

12. **`factor-without-rationale` has one finding per rating or residual**,
    which lists all its factors without a rationale, instead of one finding
    per factor. A CVSS rating has eight or eleven factors; the old form gave
    up to eleven findings per threat, and as many for a residual. The
    information stays the same. The `generic` profile keeps the lint at `warn`
    (SR-RAT-11).
13. **SR-RAT-07.1 and SR-RAT-07.2 cover the Base metrics**, and the new
    SR-RAT-07.3 (Should, planned after v1) the Temporal/Threat, Environmental
    and Supplemental metrics, so the v1 trace can mark the two Musts done.
14. **`threatweaver.rating` becomes a package**: `rating/__init__.py` with the
    vocabulary and the simple and matrix schemes, `cvss31.py` and `cvss40.py`
    with the generated scales. Imports from `threatweaver.rating` keep working.
15. **CVSS vector strings are parsed in Python.** `from_vector` and
    `residual_from_vector` return the same rating and residual objects as the
    typed fields, so both inputs take one path: lowering, validation and
    scoring in the core. Parsing is a lookup in the generated table. The one
    difference is when mistakes surface: a bad vector raises `ModelError` when
    `from_vector` is called, as `Component` does when it is created, while a
    wrong field is reported by pyright and by lowering.

## 1. A matrix with the organization's own levels

Scenario E2: an organization rates with its own 4×4 matrix and a level scale
without `NONE`. Scenario A1: the report explains a residual risk by the
original factors, the factors the treatment changed and the recomputed level.
The model keeps the `simple` profile's rules and replaces its scheme
(SR-RAT-09).

```python
from threatweaver.profiles import generic, simple
from threatweaver.rating import Scale, matrix

class Likelihood(Scale):
    RARE = 1
    UNLIKELY = 2
    POSSIBLE = 3
    LIKELY = 4

class Impact(Scale):
    MINOR = 1
    MODERATE = 2
    MAJOR = 3
    SEVERE = 4

class AcmeLevel(Scale):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

L, M, H, C = AcmeLevel.LOW, AcmeLevel.MEDIUM, AcmeLevel.HIGH, AcmeLevel.CRITICAL

acme_risk = matrix(
    "acme.risk-4x4",
    likelihood=Likelihood,
    impact=Impact,
    levels=AcmeLevel,
    cells={
        #                    MINOR MODERATE MAJOR SEVERE
        Likelihood.RARE:     (L, L, M, M),
        Likelihood.UNLIKELY: (L, M, M, H),
        Likelihood.POSSIBLE: (M, M, H, C),
        Likelihood.LIKELY:   (M, H, C, C),
    },
)

model = Model("shop", "Web shop", profile=simple.profile, rating_scheme=acme_risk, ...)
assessment = Assessment(model)   # Assessment[MatrixRating[Likelihood, Impact]]

assessment.threat(generic.flow_tampering, f_order).rate(acme_risk.rating(
    likelihood=Likelihood.POSSIBLE.because("Orders cross the internet; tools to alter them are common."),
    impact=Impact.MAJOR.because("A changed order ships goods to the wrong address."),
)).treat(Mitigate(
    "The client signs every order. The API rejects orders with a bad signature.",
    controls=[order_signing],
    residual=acme_risk.residual(
        likelihood=Likelihood.RARE.because("Changing an order needs the signing key."),
    ),
)).verify(Verification(evidence=["TEST-117"], date=date(2027, 1, 15), by="QA"))

assessment.threat(generic.unencrypted_confidential_flow, f_order).rate(acme_risk.rating(
    likelihood=Likelihood.LIKELY.because("The flow is unencrypted on the internet."),
    impact=Impact.SEVERE.because("Card data of every customer is readable."),
))

assessment.threat(generic.spoofing, customer).not_applicable(
    "The shop has no customer accounts. Posing as a customer gains nothing."
)
```

### Expected results

| Threat ID | Status | Rating | Residual |
|-----------|--------|--------|----------|
| `STRIDE.T.flow-tampering@f-order` | verified | POSSIBLE × MAJOR = `HIGH` | RARE (changed) × MAJOR = `MEDIUM` |
| `STRIDE.I.unencrypted-confidential-flow@f-order` | rated | LIKELY × SEVERE = `CRITICAL` | |
| `STRIDE.S.external-entity@customer` | triaged | | |
| `STRIDE.R.no-audit-logging@orders/api` | identified | | |

```text
STRIDE.S.external-entity@customer: triaged, not applicable
STRIDE.I.unencrypted-confidential-flow@f-order: rated, risk CRITICAL
STRIDE.T.flow-tampering@f-order: verified, mitigate, risk HIGH -> MEDIUM
STRIDE.R.no-audit-logging@orders/api: identified
```

- The residual view of the first threat lists both factors: `likelihood`
  `RARE` with its rationale and `changed=True`, `impact` `MAJOR` with the
  original rationale and `changed=False`. Its level is `AcmeLevel.MEDIUM`,
  `value` and `vector` are `None`.
- The report statistics count the levels of `AcmeLevel`: `initial` HIGH 1,
  CRITICAL 1; `residual` MEDIUM 1, CRITICAL 1. There is no `NONE` row.
- The report data's `rating_scheme` has the kind `composed`, the factors
  `likelihood` and `impact` with their variants, `has_value: false` and the
  `matrix` with the 16 cells. The default template shows the matrix as a
  table in the scope section (E2). A custom template reads the same data.
- The details section shows, for the first threat, the original factors with
  their rationales, the treatment, the changed factor (marked) with its
  rationale and the recomputed level (A1).

The IR of the scheme (abbreviated; enum values as elsewhere in the IR):

```json
{"id": "acme.risk-4x4", "kind": "composed", "levels": "model.AcmeLevel",
 "factors": [{"name": "likelihood", "scale": "model.Likelihood"},
             {"name": "impact", "scale": "model.Impact"}],
 "level": {"op": "matrix",
           "row": {"op": "factor", "name": "likelihood"},
           "column": {"op": "factor", "name": "impact"},
           "cells": [{"variant": "RARE", "results": [<LOW>, <LOW>, <MEDIUM>, <MEDIUM>]}, ...]},
 "value": null}
```

## 2. CVSS v4.0 and v3.1

The same model with the `generic` profile rates with CVSS v4.0. The scores
below were computed with the `cvss` crate 3.0.0 and agree with FIRST's
calculators (v4.0: the reference implementation at commit `c5b0d40` of
`FIRSTdotorg/cvss-v4-calculator`, identical to the files of the calculator on
first.org; v3.1: `cvsscalc31.js` of first.org).

```python
from threatweaver.rating.cvss40 import (
    AttackComplexity, AttackRequirements, AttackVector, Cvss40Rating, Impact,
    PrivilegesRequired, UserInteraction,
)

model = Model("shop", "Web shop", profile=generic.profile, ...)   # Model[Cvss40Rating]

assessment.threat(generic.flow_tampering, f_order).rate(Cvss40Rating(
    attack_vector=AttackVector.NETWORK.because("Orders cross the internet."),
    attack_complexity=AttackComplexity.LOW.because("Altering unencrypted HTTP needs no special conditions."),
    attack_requirements=AttackRequirements.NONE.because("Any position on the path suffices."),
    privileges_required=PrivilegesRequired.NONE.because("No account is needed to place an order."),
    user_interaction=UserInteraction.NONE.because("The customer only sends the order."),
    vulnerable_confidentiality=Impact.NONE.because("Tampering reveals nothing new."),
    vulnerable_integrity=Impact.HIGH.because("An attacker can change any order."),
    vulnerable_availability=Impact.NONE.because("The API keeps serving."),
    subsequent_confidentiality=Impact.NONE.because("No other system is reached."),
    subsequent_integrity=Impact.NONE.because("Changed orders stay in the shop."),
    subsequent_availability=Impact.NONE.because("No other system is reached."),
)).treat(Mitigate(
    "The client signs every order. The API rejects orders with a bad signature.",
    controls=[order_signing],
    residual=Cvss40Rating.residual(
        privileges_required=PrivilegesRequired.HIGH.because("Changing an order needs the signing key."),
        attack_requirements=AttackRequirements.PRESENT.because("The order must be intercepted in transit."),
    ),
))
```

| Scheme | Rating vector | Score, level | Residual vector | Score, level |
|--------|---------------|--------------|-----------------|--------------|
| CVSS v4.0 | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N` | 8.7 `HIGH` | `CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N` | 5.9 `MEDIUM` |
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N` | 7.5 `HIGH` | `CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:H/A:N` | 4.4 `MEDIUM` |

The v3.1 row uses `Model(..., profile=generic.profile,
rating_scheme=cvss31.scheme)` and a residual that sets `privileges_required`
to `HIGH` and `attack_complexity` to `HIGH` (v3.1 has no Attack Requirements).

```text
STRIDE.T.flow-tampering@f-order: treated, mitigate, risk HIGH (8.7) -> MEDIUM (5.9)
```

- The rating view has `value == Decimal("8.7")` and the vector string above;
  the residual view `Decimal("5.9")`, its vector, and `changed=True` on
  `privileges_required` and `attack_requirements`.
- `Cvss40Rating.from_vector(...)` with the v4.0 rating vector of the table and
  the same rationales (`rationales={"AV": "Orders cross the internet.",
  ...}`) gives an equal rating, and
  `Cvss40Rating.residual_from_vector("PR:H/AT:P", rationales=...)` an equal
  residual.
- The report shows score and vector next to the level, and the scope section
  says that CVSS is owned by FIRST and used by permission.
- Every factor has a rationale, so `factor-without-rationale` has no finding.
  Without the rationales of the eight metrics other than `attack_vector`,
  `privileges_required` and `vulnerable_integrity`, it has one finding for the
  rating that lists the eight (variation 27).

## 3. A custom 5×5 scheme with a risk value

A scheme shaped like those of ISO/SAE 21434 and IEC 62443 (several impact
categories, a matrix that gives a risk value, levels from thresholds). Scales,
cells and thresholds are invented for this example (decision 11).

```python
class Exposure(Scale):
    REMOTE = 1
    LIMITED = 2
    MODERATE = 3
    LIKELY = 4
    CERTAIN = 5

class Harm(Scale):
    NEGLIGIBLE = 1
    NOTICEABLE = 2
    SERIOUS = 3
    GRAVE = 4
    DISASTROUS = 5

class AcmeRating(Rating):
    exposure: Factor[Exposure]
    safety: Factor[Harm]
    financial: Factor[Harm]

class AcmeResidual(Residual[AcmeRating]):
    exposure: Factor[Exposure] | None = None
    safety: Factor[Harm] | None = None
    financial: Factor[Harm] | None = None

risk_value = Matrix("exposure", Max("safety", "financial"), cells={
    #                  NEGLIGIBLE NOTICEABLE SERIOUS GRAVE DISASTROUS
    Exposure.REMOTE:   (1, 1, 1, 2, 2),
    Exposure.LIMITED:  (1, 1, 2, 2, 3),
    Exposure.MODERATE: (1, 2, 2, 3, 4),
    Exposure.LIKELY:   (1, 2, 3, 4, 5),
    Exposure.CERTAIN:  (2, 3, 4, 5, 5),
})

acme_5x5 = custom_scheme(
    "acme.risk-5x5",
    rating=AcmeRating,
    residual=AcmeResidual,
    levels=RiskLevel,
    level=Thresholds(risk_value, below=RiskLevel.NONE,
                     at_least={1: RiskLevel.LOW, 3: RiskLevel.MEDIUM, 5: RiskLevel.HIGH}),
    value=risk_value,
)

model = Model("shop", "Web shop", profile=simple.profile, rating_scheme=acme_5x5, ...)

assessment.threat(generic.flow_tampering, f_order).rate(acme_5x5.rating(
    exposure=Exposure.LIKELY.because("The flow is on the internet."),
    safety=Harm.NOTICEABLE.because("A wrong delivery harms nobody."),
    financial=Harm.SERIOUS.because("Changed orders cost refunds."),
)).treat(Mitigate(
    "The client signs every order.",
    controls=[order_signing],
    residual=acme_5x5.residual(exposure=Exposure.REMOTE.because("Changing an order needs the signing key.")),
))
```

- `below=RiskLevel.NONE` is unreachable, since every cell is at least 1, but
  `Thresholds` requires it (8.6).
- Rating: `Max(NOTICEABLE, SERIOUS)` is `SERIOUS`, the cell `LIKELY` ×
  `SERIOUS` is 3, so the value is 3 and the level `MEDIUM` (3 is at least 3,
  under 5). Residual: `REMOTE` × `SERIOUS` is 1, level `LOW`.
- Text: `STRIDE.T.flow-tampering@f-order: treated, mitigate, risk MEDIUM (3) ->
  LOW (1)`. The views have `value == Decimal("3")` and `Decimal("1")`.
- The report data's `rating_scheme.matrix` is `null`, since the level is a
  `Thresholds` step, not a matrix of two factors. `has_value` is `true`.

## 4. Which scheme a model uses

| Model | Scheme | Type |
|-------|--------|------|
| `Model("m")` | simple | `Model[SimpleRating]` |
| `Model("m", profile=simple.profile)` | simple | `Model[SimpleRating]` |
| `Model("m", profile=generic.profile)` | CVSS v4.0 | `Model[Cvss40Rating]` |
| `Model("m", profile=generic.profile, rating_scheme=cvss31.scheme)` | CVSS v3.1 | `Model[Cvss31Rating]` |
| `Model("m", profile=simple.profile, rating_scheme=acme_risk)` | the matrix | `Model[MatrixRating[Likelihood, Impact]]` |
| `Model("m", rating_scheme=acme_5x5)` | the custom scheme | `Model[AcmeRating]` |

## Variations

Each variation starts from the example of its section. Messages follow the
forms of chapter 8.5 and 8.6; their exact wording is settled in the
implementation.

| # | Change | Expected |
|---|--------|----------|
| 1 | Section 1, the `Eliminate` of a model change: `audit_logging=True` on `orders/api` and `assessment.threat("STRIDE.R.no-audit-logging@orders/api").treat(Eliminate("Audit logging is on.", change_reference="ADR-12"))` | `eliminated`; residual without factors, level `AcmeLevel.LOW` (the lowest level, not `NONE`), no value; text `eliminated STRIDE.R.no-audit-logging@orders/api: ADR-12` |
| 2 | Variation 1 with a rating `LIKELY` × `MINOR` (`MEDIUM`) and no residual | Residual as in variation 1; `residual-above-rating` has no finding |
| 3 | Variation 1 with a rating and `residual=acme_risk.residual(likelihood=Likelihood.UNLIKELY)` | Residual computed: `UNLIKELY` × the rated impact, `likelihood` changed |
| 4 | Section 1 with the simple scheme (`Model(..., profile=simple.profile)`, `SimpleRating`) and variation 1 | Residual without factors, level `RiskLevel.NONE`. The `level` factor is no longer listed as changed (M0 listed it) |
| 5 | Section 1, a row with three cells in `matrix(...)` | Lowering problem: `rating scheme 'acme.risk-4x4': the row of Likelihood.RARE has 3 cells, Impact has 4 members` |
| 6 | Section 1 without the row of `Likelihood.LIKELY` | Lowering problem naming the missing row |
| 7 | Section 1, `.rate(SimpleRating(level=RiskLevel.HIGH))` | pyright error (`test_typing.py`); lowering problem `SimpleRating is not a rating of the scheme 'acme.risk-4x4'` |
| 8 | Section 1, `acme_risk.rating(likelihood=Impact.MINOR, impact=Impact.MINOR)` | pyright error; lowering problem for the factor of the wrong scale |
| 9 | Section 2, `residual=Cvss31Rating.residual(...)` in the v4.0 model | pyright error; lowering problem `Cvss31Residual is not a residual of the scheme 'threatweaver.rating.cvss40'` |
| 10 | Section 2, rating `.../PR:H/.../VI:L/...` (5.1 `MEDIUM`) and a residual that sets `privileges_required=NONE` (6.9 `MEDIUM`) | `residual-above-rating`: same level, higher value |
| 11 | Section 2, `from_vector` with the vector of the table and the same rationales | Equal to the typed rating (`==`), same IR |
| 12 | `from_vector` with `VA` missing, with v4.0 metrics out of order, with `AV:Q`, with `AV` twice, with `E:A`, and a rationale for `XX` | `ModelError` with one problem each; `E:X` is accepted |
| 13 | A v3.1 vector in another order; a vector starting with `CVSS:3.0/` | Accepted (v3.1 allows any order); rejected (wrong version) |
| 14 | Section 2, rating `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H` | Score 8.6 `HIGH` (the crate). FIRST's web calculator shows 8.5 (ADR-0028); the test documents this |
| 15 | Profile `Profile("acme", ..., rating_scheme=acme_risk, lints=LintConfig({Lint.UNTREATED_RISK_ABOVE: LintLevel.WARN}, untreated_risk_above=AcmeLevel.HIGH))`, model with `rating_scheme=simple` | `untreated-risk-above` doesn't run; one `lint-config-not-applicable` finding (warn) naming the threshold, the profile and the scheme |
| 16 | Variation 15, threshold given by `Model(lints=...)` instead | Validation problem, as before: the threshold isn't on the level scale |
| 17 | Section 1, `untreated_risk_above=AcmeLevel.HIGH` and `untreated-risk-above` at `warn` on the model | One finding for `STRIDE.I.unencrypted-confidential-flow@f-order` (`CRITICAL`) |
| 18 | Section 3, `custom_scheme` whose `level` doesn't use `financial` and `value=None` | Core problem: factor `financial` is used by neither the level nor the value |
| 19 | Section 3, `Lookup` missing a member; `Thresholds` with bounds 3, 1; `level=risk_value` (a number) | One core problem each |
| 20 | Section 3, a field `note: str` in `AcmeRating`; `AcmeResidual` without default on `exposure` | Lowering problems |
| 21 | Section 3, scales with weights near 2⁶² summed by `Sum` | Core problem: the sum could leave the 64-bit range |
| 22 | `Model("m")` with a `SimpleRating` | Accepted; `Model[SimpleRating]` in `test_typing.py` |
| 23 | Sections 1 to 3, `analysis.report()` with the default template, and section 1 with a custom template that prints `data.rating_scheme.matrix` | Reports build; texts contain the matrix, the values and vectors, the FIRST note (section 2 only) and the marked factor changes |
| 24 | Reports of variation 1 (a residual without factors) and of section 3 with an `Eliminate` without a residual (a `null` value in a scheme with `has_value: true`) | Reports build (Typst only reports errors in branches that run); the residual shows the lowest level without factors and without a value |
| 25 | Variation 15 with `untreated-risk-above` left at `allow` | No `lint-config-not-applicable` finding |
| 26 | Profile `acme` of variation 15 with `untreated_risk_above=RiskLevel.HIGH` (not on its own scale `AcmeLevel`), model without `rating_scheme` | Lowering problem `profile 'acme': untreated_risk_above RiskLevel.HIGH is not on the level scale AcmeLevel of its scheme 'acme.risk-4x4'` |
| 27 | Section 2 without the rationales of the eight metrics other than `attack_vector`, `privileges_required` and `vulnerable_integrity` | One `factor-without-rationale` finding for the rating, listing the eight factors in the order of the scheme; the residual, whose factors have rationales, has none |

## Tests

- Core: unit tests per combination step and validation problem
  (`src/rating.rs`, `src/validate/`), `tests/rating_schemes.rs` (golden IR
  edits for variations 1 to 6, 10, 14 to 21), the drift and parse tests of the
  generated CVSS modules, the level mapping at its boundaries.
- Python: `test_rating.py` (sections 1 to 4 and the variations through the
  public API), `test_typing.py` (variations 7 to 9 and 22, the types of
  section 4), `test_lints.py` (10, 15 to 17, 25 to 27), `test_report.py` (23,
  24).
- The M0 example (`m0_web_shop.py`) switches to the `simple` profile; its
  golden IR changes in the IR version, the profile ID and the shape of
  `rating_scheme`. Variation 4 changes one expectation of the M0 tests (the
  eliminated threat's residual has no factor).
- New failing tests start as `xfail(strict=True)` where a review adds them.

## Order of the implementation

On the bookmark `rating-schemes`, after this design is merged. Each change
passes `just lint` and `just test` on its own.

1. Typing and scheme selection: `Rating`, `Residual[R]`, `RatingScheme[R,
   X]`, generic `Profile`, `Model`, `Assessment`, treatments and `analyze`;
   `Model(rating_scheme=...)`; a model without a profile rates with the simple
   scheme; the `simple` profile; `test_typing.py`. No IR change yet.
2. IR version 6: the combination vocabulary in the core (validation,
   evaluation), the simple scheme as a composition, `matrix(...)` and
   `custom_scheme(...)` in Python, values in the result and the views, the
   elimination rule, the `layer` of `untreated_risk_above`, the golden IR and
   every hand-written IR in one go (AGENTS.md).
3. Lints: `residual-above-rating` with values, `lint-config-not-applicable`,
   `factor-without-rationale` with one finding per rating or residual. The
   last one changes the expectations of the merged lint: its findings and
   messages in `tests/lints.rs`, `test_lints.py` and the report data tests
   (`src/report/data.rs`), and its unit tests in `src/lint.rs`. The new lint
   raises the registry to 14 lints, which the registry tests count.
4. Report data format version 5 and the default template (scheme block,
   matrix, values, marked changes); scenarios E2 and A1.
5. CVSS v3.1: the `cvss` crate (`deny.toml` needs no new license; notices,
   SBOM), the table, the generated `cvss31.py` with its drift test, vector
   strings, the FIRST note in the report.
6. CVSS v4.0, the `generic` profile switches to it.
7. The v1 trace (RAT table and the rows that point at work package 1), and a
   release-profile wheel with `just check-dist` for the size.

## Open decisions

1. **The name of the builder for custom schemes.** Sketched as
   `custom_scheme(...)`, because `scheme` is taken by the scheme objects
   `cvss31.scheme` and `cvss40.scheme`. The other built-in builder is
   `matrix(...)`, a function named after what it returns, like `dataclass` or
   `field` in the standard library. Options:
   - (a) `custom_scheme(...)`: says who it is for, not what it builds.
   - (b) `composed_scheme(...)`: names what it builds, a scheme composed from
     the vocabulary, which is also the IR kind (`composed`) and the word 8.6
     uses. Pairs with `matrix(...)`.
   - (c) Class methods `RatingScheme.composed(...)` and
     `RatingScheme.matrix(...)`: the builder pattern in the class, one place
     to look. Changes the matrix call too and is longer to write.
   - (d) A verb, `build_scheme(...)`: the builder in the name, but in the
     front end nouns build objects (`Model`, `Rule`, `matrix`) and verbs run
     actions (`analyze`).

   Proposal: (b).
