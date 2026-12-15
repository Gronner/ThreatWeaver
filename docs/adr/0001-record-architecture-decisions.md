# 1. Record architecture decisions

Date: 2026-12-15

## Status

Accepted

## Context

ThreatWeaver is at the start of its design. Many fundamental decisions were made
in early discussions (language split, identifiers, assessment model, reporting).
Without a record, their rationale is lost, and future contributors may reopen
settled questions or unknowingly break assumptions the design relies on.

## Decision

We will record architecture decisions as architecture decision records (ADRs)
in `docs/adr`, using Michael Nygard's template (title, status, context,
decision, consequences). ADRs are numbered sequentially and never renumbered.
Until version 1.0 is released, accepted ADRs may be amended in place, because
the design is still taking shape. From version 1.0 on, accepted ADRs are
superseded rather than edited. Chapter 9 of the arc42
architecture documentation links to them.

## Consequences

- Every significant decision has a short, reviewable document stating its
  rationale.
- Contributors can see why the design is the way it is before proposing
  changes.
- Writing an ADR adds a small amount of overhead to significant changes.
