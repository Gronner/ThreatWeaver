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
Comparisons with an unset property are false, whatever the operator, so a rule
that needs a value doesn't match. Rules that don't use the property aren't
affected, and conditions can test explicitly whether a property is set.

Python callables in rules are not supported in v1. An escape hatch for them is
on the roadmap.

## Consequences

- Rule evaluation is fast and can run in parallel.
- Rules are type-checked when they're written and can be inspected, e.g. to
  list them in the report.
- Built-in, profile and user rules all use one format and one language.
- Models can be incomplete or leave properties out as long as no rule needs
  them. A rule that silently doesn't match because of an unset property is
  reported by the `missing-required-property` lint (ADR-0021) if the property
  is required.
- Conditions the expression vocabulary can't express can't be written as rules
  until the vocabulary is extended. Manual threats remain an option for such
  cases.
