# 31. A performance target that is checked by hand

Date: 2026-12-23

## Status

Accepted

## Context

SR-PERF-01 asks for an analysis that is fast enough for interactive use, and
scenario P1 describes a large model. Without a number, nobody can tell whether a
change made the library too slow. Without a fixed machine and method, the number
means nothing.

CI runs on shared runners, whose speed varies too much between runs. A limit
that never fails there by accident would be too loose to find a real slowdown.

## Decision

We will set a numerical target for P1 and check it by hand before each release,
on one reference machine. Chapter 10
([Measuring P1](../design/10_quality_requirements.md#measuring-p1)) has the
target, the machine and the method.

- **What counts** is the public call `analyze(model, assessment)` with its
  defaults, as users make it. Phases of the analysis are measured to explain the
  result. They overlap, so they are never added up to get P1.
- **The target** comes from a measurement with a margin of 50% for the variation
  between runs, rounded up. If that were no longer interactive, the goal would
  stay and the gap would be reviewed.
- **No benchmark runs in CI or in `just test`**, and no test asserts a time. The
  tests check the workloads and the measuring code on small inputs.
- **The report has no target.** Its time is measured, but P1 doesn't cover it.
- **The benchmarks use Criterion** for both languages. A Rust program embeds the
  Python interpreter and calls the installed release wheel, so it measures what
  users install.

## Consequences

- The target means the same thing for every release.
- A slowdown is found before a release, not in the pull request that causes it.
- The check depends on one machine and on somebody doing it. It is a step of the
  release process (chapter 7.2).
- The result says nothing about other machines. The reference machine is a
  desktop and not a laptop, which the goal is about.
- If the reference machine is replaced, the target has to be measured again.
