# 18. Nested trust boundaries

Date: 2026-12-15

## Status

Accepted

## Context

Trust boundaries separate areas with different trust or privilege, e.g.
internet vs. data center, or user vs. kernel space. Drawing them as lines makes
it hard to derive which flows cross them. Real systems have nested trust zones.

## Decision

We will model trust boundaries as nested containers. A boundary lists its
children, which are elements and other boundaries. This is the only place that
records membership. Elements don't reference their boundary. Each element
belongs to at most one innermost boundary, so listing an element in two
boundaries is a validation error. Component instances don't imply boundaries.
The core derives from the boundary tree whether a flow crosses a boundary (the
innermost boundaries of its endpoints differ), and rules can match on that.
Diagrams render boundaries as nested clusters.

## Consequences

- Boundary crossings are computed, not declared, so they stay consistent with
  the model.
- Membership is stated in one place, the boundary.
- Boundaries are passed to the model explicitly (ADR-0003). A boundary that
  isn't passed is not part of the model, and its children lose that membership.
- Nesting maps directly to Graphviz clusters.
- Overlapping, non-nested boundaries can't be expressed.
