# Add a manual threat

What happens if someone submits the same valid code twice? TLS protects bytes
in transit. It doesn't make a code single-use. Record this specific concern on
the API even though no rule asks about it.

Append this to `quickstart.py` and run it again. Each page shows only new lines
of output.

```python
reuse = tw.ManualThreat("reuse", "A code works twice", element=api)
model.threats.append(reuse)
if __name__ == "__main__":
    for threat in tw.analyze(model).threats:
        if threat.manual:
            print(threat.id)
```

```text
reuse@api
```

A [manual threat](#threatweaver.ManualThreat) supplies its own ID in place of
a rule ID. After the `@` comes the element ID, including any component path.
Keep both parts stable. An assessment refers to the resulting ID, not the title.
The earlier analysis is a snapshot, so run the analysis again after a change.

Next: [Assess the threats](assess.md).
