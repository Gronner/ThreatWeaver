# Rate the risk with a matrix

The locker team ranks work by chance and loss. A likely event with major loss
needs urgent action. Choose a [matrix](#threatweaver.rating.matrix) with one
row per chance and columns in order of increasing loss. Use integer weights
for each [scale](#threatweaver.Scale). The lowest priority means no risk.

Reconnect the flows to the new API, keeping the properties of both connections.
Build a fresh assessment because the old ratings use a different scheme.
Append this to `extend.py` and run it again.

```python
class Chance(tw.Scale):
    RARE = 1
    LIKELY = 2


class Loss(tw.Scale):
    MINOR = 1
    MAJOR = 2


class Priority(tw.Scale):
    NONE = 0
    REVIEW = 1
    URGENT = 2


scheme = rating.matrix(
    "locker.matrix",
    likelihood=Chance,
    impact=Loss,
    levels=Priority,
    cells={
        Chance.RARE: (Priority.NONE, Priority.REVIEW),
        Chance.LIKELY: (Priority.REVIEW, Priority.URGENT),
    },
)


def build(lints=None):
    return tw.Model(
        "locker",
        "Parcel locker",
        profile=profile,
        rating_scheme=scheme,
        boundaries=[tw.Boundary("service", "Locker service", [api, database])],
        flows=[
            tw.Flow(
                "unlock", "Request pickup", phone, api, data=[code], props=unlock.props
            ),
            tw.Flow(
                "lookup", "Check code", api, database, data=[code], props=lookup.props
            ),
        ],
        threats=[tw.ManualThreat("reuse", "A code works twice", element=api)],
        lints=lints,
    )


for finding in tw.analyze(build()).lints:
    if finding.lint == "lint-config-not-applicable":
        print(finding.lint.value)

model = build(tw.LintConfig(untreated_risk_above=Priority.URGENT))
review = tw.Assessment(model)
review.threat(guess, api).rate(
    scheme.rating(
        likelihood=Chance.LIKELY.because("No limit on guesses."),
        impact=Loss.MAJOR.because("A stranger can collect a parcel."),
    )
)
checked = tw.analyze(model, review)
assert not any(f.lint == "lint-config-not-applicable" for f in checked.lints)
for finding in checked.lints:
    if finding.lint == "untreated-risk-above":
        print(finding)
```

The new lines are:

```text
lint-config-not-applicable
warn untreated-risk-above: threat 'locker.guess@api' is rated URGENT and has no treatment (reported from URGENT)
```

The first run inherited a warning threshold of `RiskLevel.HIGH`. That member
isn't on `Priority`, so the check didn't run. The second model supplies
`untreated_risk_above` on the new scale. It keeps the profile's warning level.
Now the last cell of the matrix produces an urgent risk and the check finds it.

For cases a matrix can't describe, see the
[rating reference](../reference/rating.md).

Next: [Create your own element types](element-types.md).
