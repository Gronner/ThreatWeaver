# Assess the threats

Rate both risks high. Leave reuse open for the team. For disclosure, suppose
the operator has deployed TLS and tested certificate checks. Record that work
against the original scenario so reviewers can compare the risks. Close one
threat that doesn't apply.

Append this to `quickstart.py` and run it again.

```python
assessment = tw.Assessment(model)
high = tw.RiskLevel.HIGH
replay = assessment.threat(reuse)
replay.rate(tw.SimpleRating(level=tw.Rated(high, "A second pickup opens the locker.")))

leak = assessment.threat(generic.disclosure_flow, lookup)
leak.rate(tw.SimpleRating(level=tw.Rated(high, "A stolen code opens the locker.")))
tls = tw.Control("tls", "Verified TLS to the database")
lookup.controls.append(tls)
leak.treat(
    tw.Mitigate(
        "Require TLS and check the database certificate.",
        controls=[tls],
        residual=rating.SimpleResidual(
            level=tw.Rated(tw.RiskLevel.LOW, "The endpoints still see the code.")
        ),
    )
)
leak.verify(tw.Verification(evidence=["Test DB-7 rejects a wrong certificate."]))

logs = assessment.threat(generic.repudiation_data_store, database)
logs.not_applicable("The database holds pickup codes and no logs.")

result = tw.analyze(model, assessment)
if __name__ == "__main__":
    for threat in result.threats:
        if threat.status is not tw.Status.IDENTIFIED:
            print(threat.id, threat.status.value)
```

```text
reuse@api rated
STRIDE.R.data-store@db triaged
STRIDE.I.flow@lookup verified
```

## Read the decisions

An [assessment](#threatweaver.Assessment) holds one entry per assessed threat.
Select the manual threat directly or supply a rule and its element. The two
built-in profiles share the rules in `generic`. The simple scheme takes one
level. Give the reason with [Rated](#threatweaver.Rated).

A [control](#threatweaver.Control) records a safeguard on an element. It neither
sets a property nor removes a threat. [Mitigate](#threatweaver.Mitigate)
connects the safeguard to a decision and estimates the remaining risk. Here
`encrypted=False` still describes the connection before treatment. For a model
of the deployed system, set the actual properties and review the old entries.

[Verification](#threatweaver.Verification) records evidence. ThreatWeaver does
not run that test. Use your own test records, not the fictional DB-7.

## Close threats that don't apply

Many built-in rules have no condition. They remind you to think about a threat,
and nothing in the model can rule it out. `STRIDE.R.data-store` asks whether
someone can change a log without a trace. This database holds no logs, so
[not_applicable](#threatweaver.Entry.not_applicable) closes the threat without a
rating. The justification is required, and the report shows it.

If another threat already covers the same problem, use
[duplicate_of](#threatweaver.Entry.duplicate_of) with that threat and a
justification. If a reminder never fits your systems, remove its rule in a
[profile of your own](rules.md).

The loop leaves out the threats without a decision. There are 13 of them, and
they still need review.

Next: [Check the untreated risk in CI](lints.md).
