# 19. One-way flows with request/response pairing

Date: 2026-12-15

## Status

Accepted

## Context

Information flows are directional, and threats often depend on direction (e.g.
tampering with a response vs. a request). Bidirectional flows hide that. Many
interactions are request/response pairs that readers expect to see together.

## Decision

We will model flows as strictly one-way. A flow can reference its counterpart as
a request/response pair, and a helper creates both flows at once. Each flow keeps
its own ID, properties and threats. The pair link is used for presentation (e.g.
grouping in the report). Rule conditions can also navigate from a flow to its
counterpart (`Flow.pair.where(...)`). For an unpaired flow, the counterpart is
unset, so the condition is unknown (ADR-0005).

## Consequences

- Direction-dependent threats can be expressed and generated precisely.
- Request/response interactions remain recognizable.
- Rules can express conditions that relate a response to its request.
- Interactions need two flows and two IDs, which roughly doubles the number of
  flow threats.
