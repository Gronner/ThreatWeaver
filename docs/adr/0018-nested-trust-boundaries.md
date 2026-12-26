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
children: nodes, components and other boundaries, not flows. Listing a component
includes its nodes. Component instances don't imply boundaries of their own.
Nodes don't reference their boundary. Several boundaries can list the same
node if they lie on one ancestor chain. The deepest one is its innermost
boundary. Membership in unrelated boundaries is a validation error.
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
