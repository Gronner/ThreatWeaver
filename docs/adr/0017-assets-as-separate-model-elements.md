# 17. Assets as separate model elements

Date: 2026-12-15

## Status

Accepted

## Context

Threats matter in relation to what they endanger. Some assets are data that
flows through the system. Others never appear in a data flow diagram, e.g. user
safety, firmware IP or reputation. Asset-centric standards (e.g. ISO/SAE 21434
damage scenarios) need assets as anchors for impact ratings.

## Decision

We will model assets as separate elements. `Asset` is the base type, and
`DataAsset` is the subtype for data, which flows can carry and data stores can
store. Elements can reference the assets they affect or protect. Threats record
the affected assets of their target (carried data and referenced assets).
Profiles can extend assets, e.g. with damage scenarios.

## Consequences

- Threat descriptions, ratings and reports can name what's at stake.
- Assets outside the diagram can be represented and rated.
- Users have to declare and link assets, which adds modeling effort.
