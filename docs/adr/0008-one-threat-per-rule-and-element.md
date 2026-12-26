# 8. One threat per rule and element

Date: 2026-12-15

## Status

Accepted

## Context

A rule can match an element for several reasons, e.g. a flow carrying three
confidential assets. Creating one threat per rule, element and asset would
multiply the number of threats and complicate IDs. The typical STRIDE analysis
on a data flow diagram works per element.

## Decision

We will generate at most one threat per rule and element. The affected assets
are attached to the threat. Its description may mention them but need not.

## Consequences

- Threat lists stay concise and follow the usual STRIDE-per-element practice.
- Threat IDs need only the rule and element ID (ADR-0007).
- Assets with different criticality share one threat and one rating. If that's
  too coarse, users can split the element or add manual threats. Standards that
  rate per asset (e.g. ISO/SAE 21434) rely on users splitting elements.
