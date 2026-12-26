# From a model to a decision

Start with a question about a system. Can someone else collect my parcel?
Keep what you know about the system separate from what you decide to do.

## Describe the system

A [model](model.md) says where data goes. An external entity such as a phone
sends it to a process. A data store keeps it. Flows show direction and carry
assets. A trust boundary marks a change in whom you trust. A component groups
parts for reuse and gives their IDs a common path. It isn't a trust boundary.

Properties describe facts that a rule can read. A control records a safeguard.
An [assumption](#threatweaver.Assumption) records something a decision relies
on, such as who can reach the database. Check it before relying on it.

## Identify threats

A [rule](rules.md) asks the same question of every element of its target type.
One rule produces at most one threat per element. A rule without a condition
is a reminder to review that element. An unknown condition keeps the threat
visible. A [manual threat](manual.md) captures a concern specific to the design.
Neither source proves a vulnerability exists.

A [profile](../reference/profiles.md) selects rules and defaults for rating,
checks and the report template. Its Python package can also supply element
types and property schemas. Import those types when building the model.

## Decide and check

An [assessment](assess.md) records decisions by threat ID. Explain why a
threat doesn't apply or is a duplicate. For a real risk, rate it and decide
whether to mitigate, transfer, eliminate or accept it. Record evidence when
you verify a treatment. Acceptance is a decision, not a verification.

A [rating scheme](rating.md) turns factors into a risk level. The simple scheme
asks for the level itself. A matrix uses two factors. Residual risk describes
what remains after treatment.

[Lints](lints.md) flag work such as an untreated high risk or an entry that
no longer has a threat. A clean run cannot tell you that every flow is in the
model. Read the [report](report.md) with the people who operate the system.
Start by checking the diagram against what they actually run.

For larger models, compare the [locker shop](repo:examples/locker_shop.py)
with the [web shop using CVSS](repo:examples/web_shop_cvss.py).
