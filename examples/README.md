# Examples

Start with `python examples/quickstart.py`. It prints selected threats for a
parcel locker and their assessment. The [guide](../docs/site/guide/index.md)
builds the script in four steps. `tests/python/test_guide.py` checks it.

Two larger models have an assessment. Each runs on its own, prints the
threats and the lint findings and writes a PDF report next to the script:

    python examples/locker_shop.py
    python examples/web_shop_cvss.py

| File | Shows |
|------|-------|
| `locker_shop.py` | The `generic` profile (STRIDE per element) derived into a profile of its own, with rules of its own, one replaced and one removed. A component used twice, a request/response pair, assets that no element names, a safety asset with its own properties, controls with kinds and evidence, an assumption, a manual threat, and an assessment on a 4x4 risk matrix (rate, mitigate and verify, accept, transfer, not applicable). `build(...)` changes one detail at a time. |
| `web_shop_cvss.py` | The plain `generic` profile, which rates with CVSS v4.0: vectors with a rationale for every metric, a mitigation with a residual vector, and the `untreated-risk-above` finding of the profile. |

`templates/` has a report template of its own:

| Directory | Shows |
|-----------|-------|
| `templates/status-report/` | A status report of one or two pages: the facts, the progress, the risk before and after treatment and the details of the open threats with a high risk. It is built from the blocks of the default report. |

A template is a directory with a `main.typ`, which `Analysis.report` takes as
`template=`. To use it with one of the models, run this in `examples/`:

```python
from locker_shop import assessment, model
from threatweaver import analyze

analysis = analyze(model, assessment)
analysis.report("status-report.pdf", template="templates/status-report")
```

The assessments of the models are partial on purpose: their output says how many
threats have no entry yet and lists the other findings.

The examples are repository material. They aren't part of the wheel, and the
tests in `tests/python/test_v1_examples.py` check their threats, statuses,
lint findings and reports, so they stay correct.
