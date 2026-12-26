# 8.6 Rating Schemes

Every rating scheme turns a set of **factors** into a **risk level** on an
ordered scale (e.g. none, low, medium, high, critical). The lowest level stands
for no risk. Its name is up to the scheme (`NONE` in `RiskLevel`, but it can be
`LOW` in an organization's matrix). The risk level is the only result required
of every scheme. At equal levels, `residual-above-rating` also compares the
numerical risk values if both are available (8.8).
Beyond that, a scheme provides what its standard or method defines: typically a
**likelihood** and an **impact** factor (possibly named differently), and
sometimes a numerical **risk value**, e.g. a CVSS score or a risk value from 1
to 5 in ISO/SAE 21434. The simple scheme has a single factor, the risk level
itself
([ADR-0012](../adr/0012-pluggable-rating-schemes-with-factor-based-residual-risk.md)).

- Schemes are **data**: factor scales (ordered values with numeric weights) and
  a tree of combination steps (`Sum`, `Max`, `Min`, `Lookup` tables, `Matrix`
  and `Thresholds` that map numbers to members of a scale) for the level and,
  optionally, the risk value. This vocabulary covers simple matrices as well as
  attack-potential-based feasibility and multi-category impact. Users define
  custom schemes in Python with the same vocabulary. The simple scheme and the
  matrix scheme are written in it, too.
- CVSS can't be expressed this way: v3.1 multiplies and rounds up, and v4.0
  looks up MacroVectors and interpolates between them. Both are built into the
  core and computed by the `cvss` crate
  ([ADR-0028](../adr/0028-cvss-scores-from-the-cvss-crate.md)).
- Built-in schemes in v1: *simple* (level assigned directly), configurable
  *likelihood × impact matrix*, and *CVSS* v3.1 and v4.0 (Base metrics). The
  `generic` profile uses CVSS v4.0, the `simple` profile the simple scheme
  (8.7). ISO/SAE 21434 and IEC 62443 follow as profiles (see the
  [roadmap](../roadmap.md)).
- **Residual risk** is expressed as changes to individual factors. The core
  recomputes the residual result with the same scheme. Results can't be
  overridden directly.
- A model uses exactly **one** scheme: the one passed as
  `Model(..., rating_scheme=...)`, otherwise its profile's, otherwise the
  simple scheme.
- Ratings in reports always show the input factors, with their rationales, next
  to the results.

## Scales, rating classes and rationale

Factor scales are real Python enums (subclasses of `enum.Enum`) defined in the
Python front end, for built-in and custom schemes alike. Scales of data-based
schemes (simple, matrix and custom) are written in Python. The scales of the
CVSS schemes are defined once in the core, and their Python enums are generated
from these definitions (see CVSS below). Each member carries its numeric weight.
The core receives only data: scale ID, member name and weight
([ADR-0024](../adr/0024-rating-scales-as-python-enums-with-rationale.md)).

```python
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
```

Each scheme provides a typed **rating class** with one field per factor, and a
**residual class** with the same fields, all optional. The scheme object holds
both as `rating` and `residual`, so the same call works for every scheme. Every
factor value can carry a rationale via `because(...)`:

```python
# risk is the matrix scheme configured below
a.threat("STRIDE.T.flow@f-store-order").rate(risk.rating(
    likelihood=Likelihood.POSSIBLE.because("Requires access to the service VLAN."),
    impact=Impact.MAJOR.because("Affects the order data of all customers."),
))

residual = risk.residual(
    likelihood=Likelihood.RARE.because("Tampering requires a valid client certificate."),
)
```

- `scheme.rating(...)` and `scheme.residual(...)` are the documented way for
  every scheme. Calling the classes directly (`AcmeRating(...)`,
  `AcmeResidual(...)`) is the same. The built-in rating classes add shortcuts:
  `SimpleRating.residual(...)`, `Cvss31Rating.residual(...)` and
  `Cvss40Rating.residual(...)`, and the vector-string constructors of CVSS.
  `MatrixRating` has no `residual` class method: it is generic over its two
  scales, and only the scheme object knows them, so the matrix residual is
  `risk.residual(...)`. A custom rating class has none either, because the base
  class can't type it per factor.
- pyright rejects factor values from the wrong scale and a rating or residual
  of another scheme (see Typing below). At runtime, lowering also rejects a
  rating or residual that doesn't belong to the model's scheme.
- `Scale.because(rationale)` returns a `Rated` holding the member and its
  rationale. A factor accepts the member alone or a `Rated` of the same scale
  (the type alias `Factor[S]` is `S | Rated[S]`). The rationale is optional
  ([ADR-0024](../adr/0024-rating-scales-as-python-enums-with-rationale.md)).
- A factor value without a rationale is allowed. The lint
  `factor-without-rationale` reports it.
- Weights are integers, because scales reuse the IR's enum format, whose
  variant numbers are integers. ADR-0012 speaks of numeric weights. Fractional
  weights would need the enum format extended, if a data-based scheme ever
  needs them. Equal values need no check: Python makes the second member an
  alias of the first. The core still reports two variants with the same weight
  in hand-written IR as a problem.
- PyO3's native enums are not `enum.Enum` subclasses and can't be defined at
  runtime, which custom schemes need. Defining the scales in Python avoids both
  problems and keeps them visible to type checkers without stubs.

## Levels

```python
class RiskLevel(Scale):
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4
```

- A scheme names its **level scale**. Levels are ordered by their weights (the
  member values), like enum values in rule conditions (8.10).
- The lowest member of the level scale stands for no risk, whatever its name.
  It's the level of an elimination without a residual (see Residuals below).
  Weights are unique (see above), so the lowest member is unique, too.
- `RiskLevel` is the level scale of the simple scheme, of both CVSS schemes and
  of a matrix configured without `levels`. Its members match
  the qualitative severity ratings of CVSS. It's written in Python and lowered
  like a custom scale.
- A model has exactly one scheme, so the statistics by level (8.9), the lints
  that compare levels (8.8) and the text output only ever deal with one level
  scale. Levels of different schemes are never compared.
- The rating views type `level` as `Scale`, because custom schemes bring their
  own level scales.

## The simple scheme

The `simple` profile uses the simple scheme (8.7). So does a model with neither
a profile nor an explicit scheme. Its single factor is the risk level itself:

```python
profile = Profile("simple", rules=[...], rating_scheme=simple)

a.threat(generic.tampering_flow, f_order).rate(
    SimpleRating(
        level=RiskLevel.HIGH.because("Orders can be altered in transit.")
    )
).treat(
    Mitigate(
        "The client signs every order. The API rejects orders with a bad signature.",
        controls=[order_signing],
        residual=SimpleRating.residual(
            level=RiskLevel.LOW.because("Changing an order needs the signing key."),
        ),
    )
)
```

- The scheme object `threatweaver.rating.simple` has the ID
  `threatweaver.rating.simple`, the level scale `RiskLevel`, the rating class
  `SimpleRating` and the residual class `SimpleResidual`.
  `SimpleRating.residual(...)` is a shortcut for `SimpleResidual(...)`.
- In the vocabulary below it's the scheme with one factor, `level` on
  `RiskLevel`, whose level is that factor (`level="level"`) and which has no
  risk value.

## The matrix scheme

A profile author, or a user, configures a likelihood × impact matrix with
`matrix(...)`:

```python
L, M, H, C = RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL

risk = matrix(
    "shop.risk-4x4",
    likelihood=Likelihood,
    impact=Impact,
    levels=RiskLevel,
    cells={
        #                    MINOR MODERATE MAJOR SEVERE
        Likelihood.RARE:     (L, L, M, M),
        Likelihood.UNLIKELY: (L, M, M, H),
        Likelihood.POSSIBLE: (M, M, H, C),
        Likelihood.LIKELY:   (M, H, C, C),
    },
)

profile = Profile("shop", rules=[...], rating_scheme=risk)
```

- `levels` is optional and defaults to `RiskLevel`.
- `cells` has one row per likelihood member. Each row has one cell per impact
  member, ordered by the impact weights, lowest first. A cell is a member of
  the level scale. The size follows the two scales, so a 5×5 matrix is two
  scales with five members each.
- The factors are named `likelihood` and `impact`. A scheme with other factor
  names, more factors or a risk value is a custom scheme (below).
- `matrix(...)` returns a `RatingScheme` whose `rating` is
  `MatrixRating[Likelihood, Impact]` and whose `residual` is
  `MatrixResidual[Likelihood, Impact]`. An entry calls `risk.rating(...)` and
  `risk.residual(...)` as in the example above.
- Lowering turns the rows into the `matrix` step of the vocabulary and reports
  a row of the wrong length, a row for a member of another scale and a missing
  row (`rating scheme 'shop.risk-4x4': the row of Likelihood.RARE has 3 cells,
  Impact has 4 members`). The core checks the step again like any other.

## Custom schemes and the combination vocabulary

A custom scheme is a rating class, a residual class, a level scale and a tree of
combination steps for the level and, optionally, the risk value:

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

risk_value = Matrix("exposure", Max("safety", "financial"), cells={...})

acme = composed_scheme(
    "acme.risk-5x5",
    rating=AcmeRating,
    residual=AcmeResidual,
    levels=RiskLevel,
    level=Thresholds(risk_value, below=RiskLevel.NONE,
                     at_least={1: RiskLevel.LOW, 3: RiskLevel.MEDIUM, 5: RiskLevel.HIGH}),
    value=risk_value,
)
```

- `Rating` and `Residual` are dataclass-transform bases: subclasses become
  frozen, keyword-only dataclasses. The factors are the fields of the rating
  class, read from their annotations (`Factor[S]`), so the classes must be
  defined at module level, like schema classes. The residual class has the same
  fields, each optional with the default `None`.
- The scheme ID is any string and has no syntax check, since it only names the
  scheme in messages and reports. Lowering checks that it is a string. A dotted
  name like `acme.risk-4x4` is the convention.
- `composed_scheme(...)` returns a `RatingScheme[AcmeRating, AcmeResidual]`.
  Like `matrix(...)`, it is named after what it builds, which is also its kind
  in the IR (`composed`). Lowering reports a rating class that isn't a `Rating`
  subclass, a field that isn't a `Factor[S]`, residual fields that differ from
  the rating's or have no default, a residual class that names another rating
  class (`Residual[OtherRating]`, also with the same fields), and a step that
  isn't part of the vocabulary. A subclass of a step counts as that step. The
  rating class in `Residual[...]` can be a class, a type parameter or a name in
  quotes, also a dotted one, which is looked up in the module of the residual
  class. An expression in quotes isn't evaluated. A residual class whose rating
  class can't be found is accepted.

The steps, evaluated in the core with integers only, so nothing is rounded:

| Step | Arguments | Result |
|------|-----------|--------|
| a factor name (`"exposure"`) | | The member of that factor's scale |
| `Sum(*steps)` | at least one step | A number: the sum of the arguments; a member counts as its weight |
| `Max(*steps)`, `Min(*steps)` | at least one step | A member if every argument is a member of the same scale (the highest or lowest by weight), otherwise a number |
| `Lookup(step, table)` | a step that gives a member, and a value for every member of its scale | The value: all values are numbers, or all are members of one scale |
| `Matrix(row, column, cells)` | two steps that give members, and one row per member of the row scale with one cell per member of the column scale, by weight | The cell: all cells are numbers, or all are members of one scale |
| `Thresholds(step, below, at_least)` | a step that gives a number (a member counts as its weight), the member for values under every bound, and bounds mapped to members of one scale | The member of the largest bound at or below the value, else `below`. Bounds are inclusive, so there are no gaps |

- `Thresholds` always needs `below`, even where no value can fall under the
  first bound, as in the example above, whose risk values are 1 to 5. The
  core doesn't report an unreachable `below`.
- The keys of a table are members of the scale that its step gives. The IR holds
  only their names, so lowering reports the member of another scale, also if the
  names are the same (`rating scheme 'acme.risk-5x5', value: the row Harm.GRAVE
  is not a member of Exposure, the scale of the step`).
- Steps that are nested too deeply for the JSON parser of the core (127 levels,
  about 60 `Max` or 120 `Lookup` inside each other) are a problem that names the
  scheme.
- `level` must give a member of the level scale. `value` must give a number;
  it is the risk value. Without `value`, the scheme has no risk value.
- Every factor of the rating class must be used by `level` or `value`.
- The core validates the tree before evaluation and reports, with the scheme
  ID: unknown factor names, unused factors, a step without arguments (or a
  `Thresholds` without bounds), a `Lookup` or `Matrix` that misses a member or
  has an unknown one, cells
  or values that mix numbers and members or members of different scales, an
  argument of the wrong kind (a number where a member is needed), bounds that
  aren't strictly increasing or map to different scales, a `level` that
  doesn't give a member of the level scale, a `value` that doesn't give a
  number, and sums that could leave the range of a 64-bit integer (computed
  from the lowest and highest weights, so evaluation can't overflow).
- Evaluation of a validated scheme doesn't fail.
- The steps are frozen dataclasses in `threatweaver.rating`. A step object can
  be used several times, as `risk_value` above is used by `level` and `value`.
  Lowering writes it out at each place.

## CVSS

The CVSS schemes rate with the Base metrics of CVSS v3.1 and v4.0. The core
computes the score with the `cvss` crate, maps it to a level and produces the
vector string
([ADR-0028](../adr/0028-cvss-scores-from-the-cvss-crate.md)).

| | CVSS v3.1 | CVSS v4.0 |
|---|---|---|
| Module | `threatweaver.rating.cvss31` | `threatweaver.rating.cvss40` |
| Scheme object and ID | `scheme`, `threatweaver.rating.cvss31` | `scheme`, `threatweaver.rating.cvss40` |
| Classes | `Cvss31Rating`, `Cvss31Residual` | `Cvss40Rating`, `Cvss40Residual` |
| Metrics (spec) | The eight Base metrics (section 2) | The eleven Base metrics (section 2) |
| Score | Base Score (section 7.1) | CVSS-B (sections 1.3 and 8.2) |
| Level | Table 14 (section 5) | Table 22 (section 6) |

`threatweaver.rating` is a package: `rating/__init__.py` holds scales, rating
classes, the vocabulary and the simple and matrix schemes, and each CVSS
version is a submodule of its own. Both versions name their scales alike
(`AttackVector`, `Impact`), so the module keeps them apart, and the generated
files sit apart from hand-written code.

The fields are named after the metrics, the scales after the metric (one
`Impact` scale for the impact metrics), and the members after the metric
values:

- v3.1: `attack_vector` (`AttackVector`: `NETWORK`, `ADJACENT`, `LOCAL`,
  `PHYSICAL`), `attack_complexity` (`AttackComplexity`: `LOW`, `HIGH`),
  `privileges_required` (`PrivilegesRequired`: `NONE`, `LOW`, `HIGH`),
  `user_interaction` (`UserInteraction`: `NONE`, `REQUIRED`), `scope`
  (`Scope`: `UNCHANGED`, `CHANGED`), `confidentiality`, `integrity` and
  `availability` (`Impact`: `HIGH`, `LOW`, `NONE`).
- v4.0: `attack_vector`, `attack_complexity`, `attack_requirements`
  (`AttackRequirements`: `NONE`, `PRESENT`), `privileges_required`,
  `user_interaction` (`UserInteraction`: `NONE`, `PASSIVE`, `ACTIVE`), and
  `vulnerable_confidentiality`, `vulnerable_integrity`,
  `vulnerable_availability`, `subsequent_confidentiality`,
  `subsequent_integrity`, `subsequent_availability` (`Impact`).

```python
from threatweaver.rating.cvss40 import AttackRequirements, AttackVector, Cvss40Rating, Impact, PrivilegesRequired

a.threat(generic.tampering_flow, f_order).rate(Cvss40Rating(
    attack_vector=AttackVector.NETWORK.because("Orders cross the internet."),
    ...,
    vulnerable_integrity=Impact.HIGH.because("An attacker can change any order."),
)).treat(Mitigate(
    "The client signs every order.",
    controls=[order_signing],
    residual=Cvss40Rating.residual(
        privileges_required=PrivilegesRequired.HIGH.because("Changing an order needs the signing key."),
        attack_requirements=AttackRequirements.PRESENT.because("The order must be intercepted in transit."),
    ),
))

# The same rating as a vector string:
Cvss40Rating.from_vector(
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N",
    rationales={"AV": "Orders cross the internet.", "VI": "An attacker can change any order."},
)
Cvss40Rating.residual_from_vector("PR:H/AT:P", rationales={"PR": "..."})
```

- **Score and level.** The score has one decimal. The level follows the
  qualitative severity rating scale of the spec (v3.1 Table 14, v4.0 Table 22,
  the same for both): 0.0 is `NONE`, 0.1 to 3.9 `LOW`, 4.0 to 6.9 `MEDIUM`,
  7.0 to 8.9 `HIGH`, 9.0 to 10.0 `CRITICAL`. The thresholds aren't
  configurable; another mapping is a custom scheme. The level scale is
  `RiskLevel`.
- **Rounding.** v4.0 section 8.2 says only that the score "is rounded to one
  decimal place". The crate adds 10⁻⁶ to the floating-point result and then
  rounds half up, which gives the half-up rounding of the exact value. FIRST's
  web calculator rounds the floating-point result directly. For 522 of the
  104,976 Base vectors that result lies just under the half, and the calculator
  shows 0.1 less, e.g. 8.5 instead of 8.6 for
  `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H`. We use the
  crate as it is and document the difference. None of the 522 vectors gets
  another level. v3.1 rounds up as the spec defines (section 7.1, Appendix A);
  the crate and FIRST's calculator agree on all 2,592 Base vectors.
- **Vector string.** `from_vector` and `residual_from_vector` are class
  methods that return an ordinary rating or residual, with the fields set from
  the vector and the rationales keyed by metric abbreviation. The generated
  module knows the abbreviations, so this is a lookup, not analysis.
  `from_vector` follows the vector string rules of the spec (v3.1 section 6:
  any order; v4.0 section 7: the order of Table 23) and needs every Base
  metric. A metric of another group is accepted with the value `X` (Not
  Defined) and rejected with any other value, since only the Base metrics
  count (see the [roadmap](../roadmap.md)). `residual_from_vector` takes only
  the metrics it changes, without the `CVSS:` prefix. Mistakes raise
  `ModelError` with every problem of the vector, as `Component` does when it
  is created (`CVSS:4.0 vector: metric 'VA' is missing`, `... unknown value
  'Q' of metric 'AV'`, `... metric 'E' isn't supported, only Base metrics
  are`, `... rationale for 'XX', which isn't a Base metric of the vector`).
- **Result.** The core builds the vector string of the factors (in the order of
  the spec), passes it to the crate, and puts the score as the risk value and
  the vector string next to the level in the result. FIRST requires both to be
  published together. The report names CVSS as owned by FIRST and used by
  permission.
- **Residuals** may change any metric. A residual that raises the score is
  reported by `residual-above-rating` (8.8).
- **Generated enums.** The core holds one table per version: metric
  abbreviation, field name, scale name and the values with their abbreviation,
  member name and rank. The checked-in modules `cvss31.py` and `cvss40.py`
  are rendered from it. A Rust test fails if they differ from the rendering
  (`UPDATE_GOLDEN=1` rewrites them, as for the golden IR), and another one
  checks that the crate parses every value of the table. The member values are
  ranks, higher meaning more severe (`AttackVector.NETWORK = 4`); the formula
  constants stay in the crate.
- In the IR, a CVSS scheme is a built-in kind (`cvss-3.1`, `cvss-4.0`) with
  the fixed factors. The core checks that the factors and their scales match
  its table and that the level scale is `RiskLevel` with its names and weights
  (8.10).

## Residuals and eliminations

- A residual starts from the original factors and replaces the ones it gives:
  `SimpleRating.residual()` keeps the level, `residual(level=...)` replaces it.
  The core computes the level and risk value. It marks each supplied factor,
  even if the value is the same as before.
- The residual of `Accept`, and of a `Transfer` without a residual, is the
  original rating.
- The residual of an `Eliminate` without a residual of its own has **no
  factors**, the lowest level of the level scale and no risk value, for every
  scheme. The cause is removed, so there is nothing to rate. Setting every
  factor to its lowest member and computing the level instead would give an
  eliminated threat a residual risk above the lowest level in many matrices.
  An `Eliminate` with a residual is computed like any other residual.
- `residual-above-rating` reports a residual above the rating (8.8). An equal
  result is allowed.

## Typing

`Profile`, `Model`, `Assessment` and the entries are generic over the rating
class of their scheme, and a scheme object over its rating and residual
classes:

```python
generic.profile                                  # Profile[Cvss40Rating]
shop = Profile("shop", rating_scheme=risk)       # Profile[MatrixRating[Likelihood, Impact]]
Model("m", "M")                                  # Model[SimpleRating]
Model("m", "M", profile=shop)                    # Model[MatrixRating[Likelihood, Impact]]
Model("m", "M", profile=shop, rating_scheme=simple)   # Model[SimpleRating]
Assessment(model).threat(...)                    # Entry[R] with rate(rating: R)
```

- `composed_scheme(...)` doesn't tie its residual class to its rating class
  in the type: Python can't bound `X` by `Residual[R]` for another type
  variable. A residual class for the wrong rating class is reported by lowering
  (8.6, custom schemes) and, in the entry, by pyright at `treat`.
- `RatingScheme[R, X]` has `rating: type[R]` and `residual: type[X]`.
  `Residual[R]` names the rating class it modifies. `Mitigate[R]` needs a
  `Residual[R]`; `Transfer` and `Eliminate` take an optional one (their type
  parameter defaults to `Any` without a residual); `Accept` takes none.
  `Entry[R].treat` takes a treatment of `R`. `analyze(model, assessment)`
  requires both to have the same `R`.
- Overloads of `Profile` and `Model` pick `R`: from `rating_scheme` if it's
  given, otherwise from the profile, otherwise `SimpleRating`.
- pyright rejects a rating or residual of another scheme, a factor value from
  another scale (also in a hand-built `MatrixRating`), and a residual passed
  to `rate()`. `test_typing.py` checks each case. Lowering checks the scheme
  at runtime, too.
- The views (8.5) aren't generic: `level` is a `Scale`, factor values are the
  members of their scales.
- pyright (strict) is the type checker we test with. mypy and pyrefly are best
  effort: the typing prototype of the rating classes passes both with the same
  errors as pyright, but neither runs in CI. mypy doesn't report misuse after
  `if FlowProps.encrypted:` (it treats the rest as unreachable). A switch to
  pyrefly is on the [roadmap](../roadmap.md).
