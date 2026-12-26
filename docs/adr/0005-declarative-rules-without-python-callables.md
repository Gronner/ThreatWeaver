# 5. Declarative rules without Python callables

Date: 2026-12-15

## Status

Accepted

## Context

Threat generation evaluates every rule against every candidate element. If rules
were Python callables, the Rust core would have to call back into the
interpreter for each check. That forfeits the performance benefit of Rust and
prevents parallel evaluation while holding the interpreter lock. pytm's
string-based conditions evaluated with `eval` are slow and unchecked.

## Decision

We will define rules as declarative expression trees built in Python with typed
builders (comparisons, boolean logic, collection predicates, type tests,
boundary crossings), similar to the expression API of Polars. The front end
lowers them into the IR, and the core evaluates them in Rust. Rule title and
description templates are rendered in Rust as well.

A property can be *unset*: it has no value and no default, e.g. an optional
property the user left out, or a required one that's still missing in a draft.
Conditions are evaluated in three-valued logic. A comparison with an unset
property, a bare unset boolean property and its negation are *unknown*.
Membership in an empty list is false even if the value sought is unset.
`and`, `or` and `not` follow the usual rules: `false and unknown` is false,
`true or unknown` is true, and every other combination with *unknown* stays
unknown. A rule produces a threat unless its condition is false. So an unset
property never hides a threat. A rule that asks whether a flow is encrypted
matches a flow without a value for `encrypted`, as long as the rest of the
condition holds. Rules that don't use the property aren't affected. Conditions
can test explicitly whether a property is set. That test is always true or
false, so it can exclude draft elements.

Python callables in rules are not supported in v1. An escape hatch for them is
on the roadmap.

## Consequences

- Rule evaluation is fast and can run in parallel.
- Rules are type-checked when they're written and can be inspected, e.g. to
  list them in the report.
- Built-in, profile and user rules all use one format and one language.
- Models can be incomplete or leave properties out. A missing value leads to
  more threats, not fewer, because the analysis can't rule the threat out.
  The `missing-required-property` lint (ADR-0021) reports required properties
  that are missing.
- Conditions the expression vocabulary can't express can't be written as rules
  until the vocabulary is extended. Manual threats remain an option for such
  cases.
