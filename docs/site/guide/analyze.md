# Analyze the flows

Append this to `quickstart.py` and run `python quickstart.py` again. The guard
keeps the prints out of scripts that import your model later.

```python
initial = tw.analyze(model)
if __name__ == "__main__":
    for threat in initial.threats:
        if threat.element_id == "lookup":
            print(threat.id, threat.undecided)
```

```text
STRIDE.D.flow@lookup True
STRIDE.I.flow@lookup False
```

[analyze](#threatweaver.analyze) checks the model and applies the rules. See
[the reference](../reference/index.md) if it reports mistakes. The
[simple profile](#threatweaver.profiles.simple.profile) supplies STRIDE rules.
Without a profile there are no rules to run.

These are just the [threats](#threatweaver.Threat) on the database lookup.
Read the last column as “is the match undecided?”

- `D` means denial of service. We didn't say how important availability is.
  The condition could hold, so the threat stays. Check the requirement.
- `I` means information disclosure. The code is confidential and travels in
  clear text. The condition holds, so `undecided` is false. That doesn't mean
  someone has stolen a code.

The tampering rule looks only at boundary crossings. The lookup stays inside
the service. Disclosure can matter even there.

Next: [Add a manual threat](manual.md).
