# Check untreated risks in CI

Block a change if a rated threat at high risk or above has no treatment or
triage. Put this in `check.py` beside `quickstart.py`. Run `python check.py`
as a CI step after installing the library.

```python
import threatweaver as tw
from quickstart import assessment, model

policy = tw.LintConfig(
    {tw.Lint.UNTREATED_RISK_ABOVE: tw.LintLevel.DENY},
    untreated_risk_above=tw.RiskLevel.HIGH,
)
try:
    tw.analyze(model, assessment, lints=policy)
except tw.LintError as error:
    for finding in error.findings:
        print(finding)
    raise SystemExit(1) from error
```

```text
deny untreated-risk-above: threat 'reuse@api' is rated HIGH and has no treatment (reported from HIGH)
```

## Set the threshold and the action

The threshold is inclusive. Setting `untreated_risk_above` in
[LintConfig](#threatweaver.LintConfig) alone does not turn the check on.
`ALLOW` skips it, `WARN` reports findings and `DENY` makes them fail analysis.
Both built-in profiles already warn from high risk. The call overrides the
model, which overrides the profile, one lint at a time.

[LintError](#threatweaver.LintError) carries the denied findings and the full
analysis. This script prints the former and exits with code 1. Unrated threats
need a different check, `unassessed-threat`.

## Try the fix

Suppose the service now consumes a code exactly once. Insert this before
`policy =` in `check.py` and run it again.

```python
from quickstart import api, replay
from threatweaver.rating import SimpleResidual

consume = tw.Control("consume", "Consume the code on first use")
api.controls.append(consume)
replay.treat(
    tw.Mitigate(
        "Check and consume the code in one transaction.",
        controls=[consume],
        residual=SimpleResidual(
            level=tw.Rated(tw.RiskLevel.LOW, "Only the first request can succeed.")
        ),
    )
)
```

It now exits with code 0 and prints nothing. The decision still needs
verification. Passing this check does not mean the review is complete. For
this experiment only `check.py` adds the decision. In a project keep it with
the assessment so reports see it too.

## Replace an inherited scheme

Try `python alternate.py` with the following file. The generic profile uses
CVSS v4.0. Pass `rating_scheme` to the model to use simple ratings instead.
Create an assessment for that model. Both schemes use the same risk levels, so
the inherited warning still works. The assertion checks it silently.

```python
import threatweaver as tw
from quickstart import model, reuse
from threatweaver import rating
from threatweaver.profiles import generic

alternate = tw.Model(
    "locker",
    "Parcel locker",
    profile=generic.profile,
    rating_scheme=rating.simple,
    flows=model.flows,
    boundaries=model.boundaries,
    threats=[reuse],
)
review = tw.Assessment(alternate)
review.threat(reuse).rate(
    tw.SimpleRating(level=tw.Rated(tw.RiskLevel.HIGH, "The code works twice."))
)
assert any(
    f.lint == "untreated-risk-above" for f in tw.analyze(alternate, review).lints
)
```

Next: [Create a report](report.md).
