# Architecture Decision Records

This directory contains ThreatWeaver's architecture decision records (ADRs).
They use the format described by Michael Nygard in
[Documenting Architecture Decisions](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions).
[Chapter 9](../design/09_architecture_decisions.md) of the architecture
documentation gives an overview.

## Writing a new ADR

1. Copy [`template.md`](template.md) to `NNNN-short-title.md`, using the next
   free number.
2. Fill in context, decision and consequences, and set the status to
   *Proposed*.
3. Add the ADR to the index below and to chapter 9 of the architecture
   documentation.
4. Once agreed, set the status to *Accepted*.

ADRs are immutable once accepted. To change a decision, write a new ADR and set
the old one's status to *Superseded by ...*.

## Index

| ADR | Title | Status |
|-----|-------|--------|
