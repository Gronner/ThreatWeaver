# Create a report

Save this as `report.py` and run `python report.py`. It imports the assessment
from `quickstart.py`, not the experiment in `check.py`.

```python
from quickstart import result

result.report("locker.pdf", diagram_risk_colors=True)
```

Open `locker.pdf`. Start with the system overview. The dashed line separates
the phone from the operator's service.

![Phone to Locker API (high), then Check code (low) to the database.](locker.png)

The API is high because the pickup code can be reused. Follow the arrow to
the database. The lookup is low after treatment. In the threat details, find
`STRIDE.I.flow@lookup` to compare its original high risk with the remaining
risk and read the verification evidence.

Colors show the highest rated risk after treatment. White nodes and black
arrows have no rated threats. They are not necessarily safe. Check the lint
findings for work that still needs a decision.

[Analysis.report](#threatweaver.Analysis.report) also returns the PDF as bytes.
Omit the path if you don't need a file. No separate Typst installation or
network connection is needed.

Next: [Build a status report](template.md).
