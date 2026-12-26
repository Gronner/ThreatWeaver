# 9. Separate model and assessment layers

Date: 2026-12-15

## Status

Accepted

## Context

The model describes the system. The assessment captures judgements about its
threats: triage, ratings, treatments. They change at different rates and may be
maintained by different people. Users still want to write both in Python, often
in the same project or even the same file.

## Decision

We will keep the assessment as a separate `Assessment` object, written in Python
and keyed by threat ID, which is passed to the analysis together with the model.
Model elements never contain assessment data. The library doesn't prescribe
where users put the assessment code.

## Alternatives considered

Three shapes of the assessment API were compared when the first milestone
tried them:

| | A: chained entries | B: entry values | C: mapping by threat ID |
|-|--------------------|-----------------|-------------------------|
| Example | `a.threat(rule, element).rate(...).treat(...)` | `Assessment(model, [Entry(rule, element, rating=..., treatment=...)])` | `Assessment(model, {"rule@element": Rated(...)})` |
| Reads like | The decisions, in the order they are made | One record per threat | A lookup table |
| Typed threat reference | Overloads of `threat` | Overloads of `Entry` | Keys are strings. Tuple keys `(rule, element)` can't type-check the pair |
| Two entries for one threat | Reported as a problem | Reported as a problem | A dict literal keeps the last value silently. ruff (F601) only catches literal duplicate keys |

We chose A. It keeps the typed threat reference in one place, each method
checks its argument, and it reads naturally. Its weakness is that invalid
sequences, such as verifying an `Accept`, are problems at analysis time and
not type errors. Overloads that make `treat(Accept(...))` return an entry
without `verify` could catch that one, but add API surface for little gain. B
is the fallback if chaining turns out awkward under pyright or ruff format.

A threat is referenced by rule and element objects where possible: a typo
becomes an unknown name, and pyright checks the element against the rule's
target type. Object references use the current IDs even after a rename. A
string keeps the ID as written, so it can also name a threat on a removed
element. If no threat matches the ID, the entry is an orphan unless its
treatment is `Eliminate`. In that case the analysis records an eliminated
threat and can't distinguish a typo from an intentional elimination.

## Consequences

- Models can be reused or analyzed without an assessment, e.g. to see the
  generated threats.
- Assessment entries can be checked against the current threats, e.g. to find
  orphaned entries.
- Users can keep model and assessment in one file or split them freely.
- Threats are referenced by ID strings (checked by lints) or by rule and
  element objects (checked by type checkers).
