# Examples

Two complete models with an assessment. Each runs on its own, prints the
threats and the lint findings and writes a PDF report next to the script:

    python examples/locker_shop.py
    python examples/web_shop_cvss.py

| File | Shows |
|------|-------|
| `locker_shop.py` | The `generic` profile (STRIDE per element) derived into a profile of its own, with rules of its own, one replaced and one removed. A component used twice, a request/response pair, assets that no element names, a safety asset with its own properties, controls with kinds and evidence, an assumption, a manual threat, and an assessment on a 4x4 risk matrix (rate, mitigate and verify, accept, transfer, not applicable). `build(...)` changes one detail at a time. |
| `web_shop_cvss.py` | The plain `generic` profile, which rates with CVSS v4.0: vectors with a rationale for every metric, a mitigation with a residual vector, and the `untreated-risk-above` finding of the profile. |

Their assessments are partial on purpose: the output says how many threats have
no entry yet and lists the other findings.

The examples are repository material. They aren't part of the wheel, and the
tests in `tests/python/test_v1_examples.py` check their threats, statuses,
lint findings and reports, so they stay correct. Their design is in
`docs/milestones/v1/profiles.md`.
