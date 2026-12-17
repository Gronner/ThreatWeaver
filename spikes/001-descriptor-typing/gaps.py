"""Mistakes that the plain design (positive.py) does NOT catch statically.

pyright reports nothing for this file, so these are caught at lowering
(ADR-0023) or at runtime, or not at all. `scoped_experiment.py` shows what
closes the first two.
"""

from __future__ import annotations

from positive import WebAppProps
from tw_model import ExternalEntity, Flow, FlowProps, Rule

# G1: a property of another schema in a rule (ADR-0023 says lowering fails).
Rule(
    id="g1",
    target=ExternalEntity,
    when=WebAppProps.audit_logging.is_(False),
    title="t",
)

# G2: same, with an element-level term of another element type.
Rule(id="g2", target=Flow, when=WebAppProps.audit_logging.is_(False), title="t")

# G3: `==` is not type-checked, pyright falls back to the reflected comparison.
_ = FlowProps.encrypted == "yes"

# G4: a predicate over the wrong object (flow property inside a data predicate).
Rule(
    id="g4",
    target=Flow,
    when=Flow.data.any(FlowProps.encrypted.is_(False)),
    title="t",
)

# G5: `and` / `or` (and `not`) call `__bool__` too, but pyright accepts them.
# Only the runtime TypeError from `Expr.__bool__` catches this one.
try:
    _ = FlowProps.encrypted.is_(False) and FlowProps.authenticated.is_(True)
except TypeError as error:
    print("G5 caught at runtime:", error)

