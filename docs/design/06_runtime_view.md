# 6. Runtime View

<!-- arc42: Concrete behavior and interactions of the building blocks in the form of scenarios. -->

## 6.1 Analyze a model and generate the report

The main scenario: the user runs `python model.py`, and the script ends with
`analyze(model, assessment).report("report.pdf")`.

```text
User script        Python front end             Native core
───────────        ────────────────             ───────────
build elements,
model, assessment
      │
      ├─ analyze(model, assessment)─▶ collect reachable elements,
      │                               resolve component namespaces,
      │                               lower model, profile, rules,
      │                               rating scheme, assessment to IR
      │                                     │
      │                                     ├──── analyze(ir) ───────▶ release interpreter lock
      │                                     │                          1. validate schemas, IDs, references
      │                                     │                          2. derive boundary crossings, type chains
      │                                     │                          3. evaluate rules per element (parallel)
      │                                     │                          4. instantiate threats with canonical IDs,
      │                                     │                             attach existing controls and assets
      │                                     │                          5. add manual threats
      │                                     │                          6. merge assessment: status, orphans,
      │                                     │                             eliminations
      │                                     │                          7. compute ratings and residual risk
      │                                     │                          8. run lints
      │                                     │◀──── analysis result ────┘
      │◀────────── Analysis ───────────────┤
      │
      ├─ analysis.lints / raise on deny ─▶ (findings with IDs)
      │
      └─ analysis.report("report.pdf") ─────────────────────────────▶ build report data, generate DOT,
                                                                       compile Typst template
                                                                       (diagraph lays out graphs),
                                                                       return the PDF as bytes
      │◀────────── bytes, written to report.pdf by the front end
```

Notes:

- Validation errors (e.g. duplicate IDs, wrong property types) stop the analysis
  and are raised as Python exceptions that list all problems found, not just the
  first.
- Lint findings don't stop the analysis. Lints configured as `deny` make
  `analyze` raise `LintError` by default, so a CI run fails (SR-CHK-04). The
  exception carries all findings at level `deny`, and the complete analysis,
  so a report can still be written. `analyze(..., raise_on_deny=False)`
  returns the analysis instead.

## 6.2 A threat is eliminated by a model change

1. The modeler decides to eliminate `STRIDE.I.flow@f-debug-port` by
   removing the debug interface, and records
   `Eliminate(rationale, change_reference="ADR-12")`.
2. As long as the flow still exists, the threat is generated, and the lint
   `eliminated-threat-still-present` reports it.
3. Once `f-debug-port` is removed from the model, the threat is no longer
   generated. Because the assessment entry is an elimination, the core doesn't
   report it as orphaned. The report lists it in the section on eliminated
   threats.

## 6.3 An assumption is invalidated

1. A treatment for `STRIDE.S.external-entity@backend` references assumption
   `asm-vpn-only` ("The backend is only reachable through the corporate VPN").
2. The modeler sets the assumption's status to *invalid*.
3. On the next analysis, every treatment that references `asm-vpn-only` is
   flagged, and the lint `treatment-relies-on-invalid-assumption` reports the
   affected threats.
