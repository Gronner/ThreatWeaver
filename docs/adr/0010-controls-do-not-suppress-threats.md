# 10. Controls do not suppress threats

Date: 2026-12-15

## Status

Accepted

## Context

Controls (e.g. mutual TLS on a flow) address certain threats. Some tools let
controls suppress the matching threats entirely, which removes them from the
report and hides the reasoning about why they're considered handled.

## Decision

We will never suppress a threat because a control exists. Controls are attached
to elements. Rules may declare which control kinds address them, and
the report shows matching existing controls next to the threat. The core ships
six control kinds, the security properties authentication, integrity,
non-repudiation, confidentiality, availability and authorization. They are
coarse on purpose, so that controls stay free-form, and a profile may use
members of its own enum. A rule or manual threat with a STRIDE category gets the
kind of the violated property unless it names its own. A threat is only treated
once the assessment records a treatment, typically `Mitigate` referencing the
control.

## Consequences

- The report documents every threat, including those handled by existing
  controls.
- Every treatment remains an explicit, reviewable decision.
- Models with many controls need more assessment entries, because threats
  handled by controls still have to be assessed. Bulk assessment (roadmap) will
  help with that.
