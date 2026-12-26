# Add a rule to the profile

Flag unlimited guesses without losing the built-in checks. Append this to
`extend.py`. Try the new rule on the API alone before reconnecting the flows.
Run `python extend.py`.

```python
guess = tw.Rule(
    id="locker.guess",
    target=LockerAPI,
    title="A visitor can keep guessing pickup codes",
    when=~LockerProps.limited,
)
profile = simple.profile.derive("locker", add=[guess])
for settings in (LockerProps(), LockerProps(limited=False), LockerProps(limited=True)):
    candidate = LockerAPI("api", "Locker API", props=settings)
    trial = tw.Model("trial", "Trial", profile=profile, elements=[candidate])
    matches = [t for t in tw.analyze(trial).threats if t.rule_id == guess.id]
    print(
        "no match" if not matches else "undecided" if matches[0].undecided else "match"
    )
```

```text
undecided
match
no match
```

The [rule](#threatweaver.Rule) targets the type with the property. Use `~`
for negation, `&` for both conditions and `|` for either. Put comparisons in
parentheses. Python's `not`, `and` and `or` would try to decide the result
before analysis.

Read the runs in order. With no value, the rule cannot exclude guessing and
reports an undecided threat. With no limit, the match is definite. With a
limit, this rule finds nothing. It doesn't check whether the limit is effective.

[Profile.derive](#threatweaver.Profile.derive) leaves the parent alone. Use
`add` for a new ID, `replace` for a rule with the same ID and `remove` to drop
a rule. Review old decisions after a change. The ID can stay the same even
when the condition changes.

Next: [Rate the risk with a matrix](rating.md).
