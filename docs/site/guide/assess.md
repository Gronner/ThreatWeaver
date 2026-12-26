# Assess the threats

Rate both risks high. Leave reuse open for the team. For disclosure, suppose
the operator has deployed TLS and tested certificate checks. Record that work
against the original scenario so reviewers can compare the risks.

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
result = tw.analyze(model, assessment)
if __name__ == "__main__":
    for threat in result.threats:
        if threat.rating:
            print(threat.id, threat.status.value)
```

```text
reuse@api rated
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
not run that test. Use your own test records, not the fictional DB-7. The loop
shows only rated threats. The rest still need review.

Next: [Check the untreated risk in CI](lints.md).
